package com.resqnet.app.mesh.ingress

import android.util.Log
import com.resqnet.app.dtn.ingress.DtnIngressResult
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.security.integration.RelayVerificationDecision
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext

enum class MeshIngressStage {
    FRAME_REASSEMBLY,
    WIRE_PARSING,
    STRUCTURAL_VALIDATION,
    SECURITY_VERIFICATION,
    DTN_PERSISTENCE,
}

sealed interface MeshIngressOutcome {
    data class AwaitingMoreChunks(
        val receivedChunks: Int,
        val totalChunks: Int,
    ) : MeshIngressOutcome

    data class Enqueued(
        val envelope: DtnEnvelope,
        val decision: RelayVerificationDecision,
    ) : MeshIngressOutcome

    data class Rejected(
        val stage: MeshIngressStage,
        val safeReason: String,
        val decision: RelayVerificationDecision? = null,
    ) : MeshIngressOutcome

    data class Failed(
        val stage: MeshIngressStage,
        val safeReason: String,
    ) : MeshIngressOutcome
}

/**
 * Production bridge routing inbound mesh transport frames strictly through:
 * [TransportFrameReassembler] -> [WireEnvelopeParser] -> [InboundEnvelopeValidator] -> [SecureDtnIngress].
 *
 * Guarantees:
 * - Never bypasses [SecureDtnIngress] / `SecurityVerificationCoordinator` and never inserts directly
 *   into `DtnQueueManager`.
 * - Executes verification and Room persistence on [ioDispatcher] (never blocks the main thread).
 * - Never logs keys, private credentials, raw payload bytes, or GPS coordinates.
 * - Propagates [CancellationException] and fatal [Error]s cleanly.
 */
class MeshToDtnIngressBridge(
    private val secureDtnIngress: SecureDtnIngress,
    private val wireEnvelopeParser: WireEnvelopeParser,
    private val frameReassembler: TransportFrameReassembler = TransportFrameReassembler(),
    private val validator: InboundEnvelopeValidator = InboundEnvelopeValidator(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val safeLogger: (String) -> Unit = { msg -> Log.i("RESQNET_BLE", msg) },
) {
    @Volatile
    internal var onEnvelopeEnqueuedListener: ((MeshIngressOutcome.Enqueued) -> Unit)? = null

    suspend fun onIncomingFrameChunk(
        peerSessionKey: String,
        rawChunkFrame: ByteArray,
    ): MeshIngressOutcome = withContext(ioDispatcher) {
        when (val frameResult = frameReassembler.onChunkReceived(peerSessionKey, rawChunkFrame)) {
            is FrameProcessResult.AwaitingMoreChunks -> MeshIngressOutcome.AwaitingMoreChunks(
                receivedChunks = frameResult.receivedChunks,
                totalChunks = frameResult.totalChunks,
            )

            is FrameProcessResult.Rejected -> {
                safeLogger("event=MESH_INGRESS_REJECTED stage=FRAME_REASSEMBLY code=${frameResult.code}")
                MeshIngressOutcome.Rejected(
                    stage = MeshIngressStage.FRAME_REASSEMBLY,
                    safeReason = frameResult.safeReason,
                )
            }

            is FrameProcessResult.CompleteMessage -> ingestValidatedEnvelopeBytes(frameResult.rawEnvelopeBytes)
        }
    }

    suspend fun onCompleteEnvelopeBytes(
        rawEnvelopeBytes: ByteArray,
    ): MeshIngressOutcome = withContext(ioDispatcher) {
        ingestValidatedEnvelopeBytes(rawEnvelopeBytes)
    }

    fun onPeerDisconnected(peerSessionKey: String) {
        frameReassembler.onPeerDisconnected(peerSessionKey)
    }

    private suspend fun ingestValidatedEnvelopeBytes(
        rawEnvelopeBytes: ByteArray,
    ): MeshIngressOutcome {
        val parsed = when (
            val parseResult = try {
                wireEnvelopeParser.parse(rawEnvelopeBytes.copyOf())
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
                WireEnvelopeParseResult.Malformed(
                    code = WireParseFailureCode.MALFORMED_WIRE_FORMAT,
                    safeReason = "Wire envelope parser failed on incoming bytes",
                )
            }
        ) {
            is WireEnvelopeParseResult.Parsed -> parseResult.envelope
            is WireEnvelopeParseResult.Malformed -> {
                safeLogger("event=MESH_INGRESS_REJECTED stage=WIRE_PARSING code=${parseResult.code}")
                return MeshIngressOutcome.Rejected(
                    stage = MeshIngressStage.WIRE_PARSING,
                    safeReason = parseResult.safeReason,
                )
            }
        }

        val validated = when (val validation = validator.validateAndBuild(parsed, rawEnvelopeBytes)) {
            is InboundValidationResult.Valid -> validation.validated
            is InboundValidationResult.Invalid -> {
                safeLogger("event=MESH_INGRESS_REJECTED stage=STRUCTURAL_VALIDATION code=${validation.code}")
                return MeshIngressOutcome.Rejected(
                    stage = MeshIngressStage.STRUCTURAL_VALIDATION,
                    safeReason = validation.safeReason,
                )
            }
        }

        return when (
            val ingressResult = secureDtnIngress.processIncomingEnvelope(
                envelope = validated.dtnEnvelope,
                verificationRequest = validated.verificationRequest,
            )
        ) {
            is DtnIngressResult.Enqueued -> {
                safeLogger(
                    "event=ENVELOPE_STORED stage=DTN_PERSISTENCE messageId=${validated.dtnEnvelope.messageId} sizeBytes=${rawEnvelopeBytes.size}",
                )
                val outcome = MeshIngressOutcome.Enqueued(
                    envelope = ingressResult.envelope,
                    decision = ingressResult.decision,
                )
                onEnvelopeEnqueuedListener?.invoke(outcome)
                outcome
            }

            is DtnIngressResult.Rejected -> {
                val safeCode = ingressResult.decision.securityReport.uiMessageCode
                safeLogger(
                    "event=MESH_INGRESS_REJECTED stage=SECURITY_VERIFICATION messageId=${validated.dtnEnvelope.messageId} uiCode=$safeCode",
                )
                MeshIngressOutcome.Rejected(
                    stage = MeshIngressStage.SECURITY_VERIFICATION,
                    safeReason = ingressResult.decision.securityReport.sanitizedMessage
                        ?: "Security verification rejected incoming envelope",
                    decision = ingressResult.decision,
                )
            }

            is DtnIngressResult.Failed -> {
                safeLogger(
                    "event=MESH_INGRESS_FAILED stage=DTN_PERSISTENCE messageId=${validated.dtnEnvelope.messageId}",
                )
                MeshIngressOutcome.Failed(
                    stage = MeshIngressStage.DTN_PERSISTENCE,
                    safeReason = "DTN ingress persistence failed",
                )
            }
        }
    }
}
