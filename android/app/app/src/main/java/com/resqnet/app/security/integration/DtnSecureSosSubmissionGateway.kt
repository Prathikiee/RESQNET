package com.resqnet.app.security.integration

import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosSubmissionGateway
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.dtn.queue.DtnOutboundEnqueueResult
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.security.crypto.CanonicalPriority
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.replay.ProposedDtnFreshnessPolicies
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONObject

/**
 * Fail-closed fallback [SosSubmissionGateway] used only when application DTN/security startup
 * failed; never reports success and never stores or transmits plaintext SOS drafts.
 */
class FailClosedSosSubmissionGateway : SosSubmissionGateway {
    override suspend fun submit(draft: SosDraft): SosSubmissionResult =
        SosSubmissionResult.Failed(
            messageId = draft.messageId,
            deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
            isRetryable = true,
        )
}

/**
 * Production outbound SOS security gateway implementing the complete cryptographic sealing and
 * persistent DTN queueing pipeline:
 * `SosDraft` -> plaintext JSON payload -> DEK + AES-256-GCM (`DEC-03-AAD-V1`) ->
 * HPKE DEK encapsulation -> `DEC-03-SIG-V1` -> Ed25519 sign -> `DEC-06` binary wire packet ->
 * `DtnQueueManager.enqueueOutboundEnvelope` (`QUEUED_OFFLINE`).
 *
 * Guarantees:
 * - Never transmits plaintext SOS descriptions or coordinates over mesh/DTN.
 * - Fails closed (`SosSubmissionResult.Failed`, never `LocalOnly` or `Delivered`) when no trusted
 *   gateway encryption key is provisioned (`DEC-02`) or when signing/encryption/persistence fails.
 * - Never logs SOS coordinates, descriptions, keys, or DEKs.
 * - Wipes transient serialized plaintext buffers in `finally` and rethrows [CancellationException].
 */
class DtnSecureSosSubmissionGateway(
    private val sealer: OutboundSosSecuritySealer,
    private val dtnQueueManager: DtnQueueManager,
    private val wireCodec: Dec06BinaryWireEnvelopeCodec = Dec06BinaryWireEnvelopeCodec(),
    private val signingKeyHandle: SigningKeyHandle = SigningKeyHandle(KeyAlias(DEFAULT_DEVICE_SIGNING_ALIAS)),
    private val preferredRecipientKeyId: KeyId? = null,
    private val defaultTtlMillis: Long = DEFAULT_SOS_TTL_MILLIS,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val safeLogger: (String) -> Unit = {},
) : SosSubmissionGateway {

    init {
        require(defaultTtlMillis in 1L..ProposedDtnFreshnessPolicies.PROPOSED_MAX_MESSAGE_AGE_MILLIS) {
            "defaultTtlMillis must be within 1..${ProposedDtnFreshnessPolicies.PROPOSED_MAX_MESSAGE_AGE_MILLIS} ms"
        }
    }

    override suspend fun submit(draft: SosDraft): SosSubmissionResult = withContext(ioDispatcher) {
        if (draft.messageId.isBlank() || draft.description.isBlank() || draft.creationTimeMillis < 0L) {
            safeLogger("event=OUTBOUND_SOS_REJECTED reason=INVALID_DRAFT")
            return@withContext SosSubmissionResult.Failed(
                messageId = draft.messageId.ifBlank { "invalid" },
                deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                isRetryable = false,
            )
        }

        val plaintextBytes = serializeInnerPlaintextJson(draft)
        val sealRequest = OutboundSosSealRequest(
            draft = draft,
            plaintextPayload = plaintextBytes,
            ttlExpiryMillis = draft.creationTimeMillis + defaultTtlMillis,
            priority = mapCanonicalPriority(draft.category),
            coarseCategory = 0, // DEC-14 Option B provisional: keep emergency category encrypted in payload only
            signingKeyHandle = signingKeyHandle,
            preferredRecipientKeyId = preferredRecipientKeyId,
            hpkeContextInfo = OUTBOUND_HPKE_CONTEXT_INFO,
        )

        try {
            val sealedOutcome = sealer.sealAndSign(sealRequest)
            if (sealedOutcome is SecurityOutcome.Failure) {
                safeLogger(
                    "event=OUTBOUND_SOS_FAILED stage=SEALING code=${sealedOutcome.failure.code}",
                )
                return@withContext SosSubmissionResult.Failed(
                    messageId = draft.messageId,
                    deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                    isRetryable = true,
                )
            }
            val sealed = (sealedOutcome as SecurityOutcome.Success).value

            val wireOutcome = wireCodec.encodeFromSealed(sealed)
            if (wireOutcome is SecurityOutcome.Failure) {
                safeLogger(
                    "event=OUTBOUND_SOS_FAILED stage=WIRE_ENCODE code=${wireOutcome.failure.code}",
                )
                return@withContext SosSubmissionResult.Failed(
                    messageId = draft.messageId,
                    deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                    isRetryable = false,
                )
            }
            val rawWireBytes = (wireOutcome as SecurityOutcome.Success).value

            val senderRawPubOutcome = Ed25519PublicKeyCodec.extractValidatedRawBytes(sealed.senderKeyDescriptor.publicKey)
            if (senderRawPubOutcome is SecurityOutcome.Failure) {
                return@withContext SosSubmissionResult.Failed(
                    messageId = draft.messageId,
                    deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                    isRetryable = false,
                )
            }
            val senderIdentityHex = (senderRawPubOutcome as SecurityOutcome.Success).value
                .joinToString(separator = "") { "%02x".format(it.toInt() and 0xFF) }

            val dtnPriority = when (sealed.header.priority) {
                CanonicalPriority.CRITICAL.wireCode -> DtnPriority.CRITICAL
                CanonicalPriority.URGENT.wireCode -> DtnPriority.URGENT
                else -> DtnPriority.ROUTINE
            }

            val dtnEnvelope = DtnEnvelope(
                messageId = sealed.header.messageId,
                protocolVersion = sealed.header.protocolVersion,
                senderIdentity = senderIdentityHex,
                creationTime = sealed.header.creationTimeMillis,
                ttlExpiry = sealed.header.ttlExpiryMillis,
                priority = dtnPriority,
                coarseCategory = sealed.header.coarseCategory,
                locationFlag = sealed.header.locationFlag,
                nonceIv = sealed.sealedPayload.nonceBytes(),
                authTag = sealed.sealedPayload.authenticationTagBytes(),
                signature = sealed.signature.toByteArray(),
                encryptedPayload = sealed.sealedPayload.ciphertextBytes(),
                rawEnvelopeBytes = rawWireBytes,
                deliveryState = DtnDeliveryState.QUEUED_OFFLINE,
                recipientKeyId = sealed.recipientKeyDescriptor.keyId.value,
                encapsulatedDek = sealed.encapsulatedDek.toByteArray(),
            )

            when (val enqueueResult = dtnQueueManager.enqueueOutboundEnvelope(dtnEnvelope)) {
                is DtnOutboundEnqueueResult.Enqueued -> {
                    safeLogger("event=OUTBOUND_SOS_QUEUED priority=${dtnPriority.name}")
                    SosSubmissionResult.QueuedOffline(messageId = draft.messageId)
                }

                is DtnOutboundEnqueueResult.Duplicate -> {
                    safeLogger("event=OUTBOUND_SOS_DUPLICATE")
                    SosSubmissionResult.Failed(
                        messageId = draft.messageId,
                        deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                        isRetryable = false,
                    )
                }

                is DtnOutboundEnqueueResult.CapacityExhausted -> {
                    safeLogger("event=OUTBOUND_SOS_QUEUE_FULL")
                    SosSubmissionResult.Failed(
                        messageId = draft.messageId,
                        deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                        isRetryable = true,
                    )
                }

                is DtnOutboundEnqueueResult.Failed -> {
                    safeLogger("event=OUTBOUND_SOS_PERSIST_FAILED")
                    SosSubmissionResult.Failed(
                        messageId = draft.messageId,
                        deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                        isRetryable = true,
                    )
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            safeLogger("event=OUTBOUND_SOS_FAILED stage=UNEXPECTED_EXCEPTION")
            SosSubmissionResult.Failed(
                messageId = draft.messageId,
                deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                isRetryable = true,
            )
        } finally {
            plaintextBytes.fill(0)
            sealRequest.wipeSensitiveBuffers()
        }
    }

    private fun mapCanonicalPriority(category: EmergencyCategory): CanonicalPriority = when (category) {
        EmergencyCategory.MEDICAL,
        EmergencyCategory.FIRE,
        -> CanonicalPriority.CRITICAL

        EmergencyCategory.FLOOD -> CanonicalPriority.URGENT
        EmergencyCategory.OTHER -> CanonicalPriority.ROUTINE
    }

    private fun serializeInnerPlaintextJson(draft: SosDraft): ByteArray {
        val locationJson = JSONObject().apply {
            put("status", draft.location.status.name)
            if (draft.location.status == LocationStatus.AVAILABLE) {
                put("latitude", draft.location.latitude)
                put("longitude", draft.location.longitude)
                draft.location.altitudeMeters?.let { put("altitude_meters", it) }
                draft.location.accuracyMeters?.let { put("accuracy_meters", it) }
                draft.location.fixTimestampMillis?.let { put("fix_timestamp", it) }
            }
        }
        val payloadJson = JSONObject().apply {
            put("schema_version", 1)
            put("message_id", draft.messageId)
            put("emergency_category", draft.category.name)
            put("incident_description", draft.description)
            put("creation_time", draft.creationTimeMillis)
            put("location", locationJson)
            draft.batteryLevelPercent?.let { put("battery_level_percent", it) }
        }
        return payloadJson.toString().toByteArray(Charsets.UTF_8)
    }

    companion object {
        const val DEFAULT_DEVICE_SIGNING_ALIAS: String = "resqnet.device.sos.ed25519"
        const val DEFAULT_SOS_TTL_MILLIS: Long = 24L * 3600_000L // 24 hours (within proposed 72h DEC-04 bound)
        private val OUTBOUND_HPKE_CONTEXT_INFO: ByteArray = "RESQNET-SOS-HPKE-V1".toByteArray(Charsets.US_ASCII)

        fun outboundHpkeContextInfoBytes(): ByteArray = OUTBOUND_HPKE_CONTEXT_INFO.copyOf()
    }
}
