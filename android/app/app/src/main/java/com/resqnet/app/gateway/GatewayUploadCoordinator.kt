package com.resqnet.app.gateway

import com.resqnet.app.dtn.queue.DtnTransportBridge
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext

data class GatewayUploadBatchReport(
    val attemptedCount: Int,
    val deliveredCount: Int,
    val failedCount: Int,
    val skippedCount: Int,
    val lastErrorSafeReason: String? = null,
)

/**
 * Coordinates transactional upload of queued DTN SOS envelopes from [DtnTransportBridge] to
 * either a remote HTTP Gateway ([HttpGatewayClient]) or an embedded [LocalGatewayIngestionProcessor],
 * marking `DELIVERED_TO_GATEWAY` strictly on validated `DELIVERED_TO_DASHBOARD` acknowledgements
 * and rolling back via `onTransmissionFailed` on any rejection or network failure.
 */
class GatewayUploadCoordinator(
    private val dtnTransportBridge: DtnTransportBridge,
    private val httpClient: HttpGatewayClient = HttpGatewayClient(),
    private val localProcessor: LocalGatewayIngestionProcessor? = null,
    private val onEnvelopeAcknowledged: (suspend (GatewayIngestAck) -> Unit)? = null,
) {
    private val uploadMutex = Mutex()

    suspend fun flushPendingToHttpGateway(
        baseUrl: String,
        maxBatchCount: Int = DEFAULT_MAX_BATCH_COUNT,
    ): GatewayUploadBatchReport = uploadMutex.withLock {
        val pending = dtnTransportBridge.getPendingEnvelopesForTransmission(maxBatchCount)
        if (pending.isEmpty()) {
            return@withLock GatewayUploadBatchReport(0, 0, 0, 0)
        }
        var attempted = 0
        var delivered = 0
        var failed = 0
        var skipped = 0
        var lastError: String? = null

        for (envelope in pending) {
            val claimed = dtnTransportBridge.onTransmissionStarted(envelope.messageId)
            if (!claimed) {
                skipped++
                continue
            }
            attempted++
            try {
                when (val result = httpClient.uploadEnvelope(baseUrl, envelope)) {
                    is GatewayIngestResult.Accepted -> {
                        dtnTransportBridge.onTransmissionSuccess(
                            messageId = envelope.messageId,
                            reachedGateway = true,
                        )
                        onEnvelopeAcknowledged?.invoke(result.ack)
                        delivered++
                    }

                    is GatewayIngestResult.Rejected -> {
                        withContext(NonCancellable) {
                            dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                        }
                        failed++
                        lastError = "${result.code}: ${result.safeMessage}"
                    }

                    is GatewayIngestResult.NetworkFailure -> {
                        withContext(NonCancellable) {
                            dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                        }
                        failed++
                        lastError = result.safeMessage
                        break
                    }
                }
            } catch (cancelled: CancellationException) {
                withContext(NonCancellable) {
                    dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                }
                throw cancelled
            } catch (ex: Exception) {
                withContext(NonCancellable) {
                    dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                }
                failed++
                lastError = "Upload error: ${ex.javaClass.simpleName}"
            }
        }
        GatewayUploadBatchReport(
            attemptedCount = attempted,
            deliveredCount = delivered,
            failedCount = failed,
            skippedCount = skipped,
            lastErrorSafeReason = lastError,
        )
    }

    suspend fun flushPendingToLocalGateway(
        maxBatchCount: Int = DEFAULT_MAX_BATCH_COUNT,
    ): GatewayUploadBatchReport = uploadMutex.withLock {
        val processor = localProcessor
            ?: return@withLock GatewayUploadBatchReport(0, 0, 0, 0, "Local gateway processor unavailable")
        val pending = dtnTransportBridge.getPendingEnvelopesForTransmission(maxBatchCount)
        if (pending.isEmpty()) {
            return@withLock GatewayUploadBatchReport(0, 0, 0, 0)
        }
        var attempted = 0
        var delivered = 0
        var failed = 0
        var skipped = 0
        var lastError: String? = null

        for (envelope in pending) {
            val claimed = dtnTransportBridge.onTransmissionStarted(envelope.messageId)
            if (!claimed) {
                skipped++
                continue
            }
            attempted++
            try {
                when (
                    val res = processor.ingestWireEnvelope(
                        rawWireBytes = envelope.rawEnvelopeBytes,
                        expectedMessageId = envelope.messageId,
                        expectedProtocolVersion = envelope.protocolVersion,
                    )
                ) {
                    is LocalGatewayProcessResult.Accepted -> {
                        dtnTransportBridge.onTransmissionSuccess(
                            messageId = envelope.messageId,
                            reachedGateway = true,
                        )
                        onEnvelopeAcknowledged?.invoke(res.ack)
                        delivered++
                    }

                    is LocalGatewayProcessResult.Rejected -> {
                        withContext(NonCancellable) {
                            dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                        }
                        failed++
                        lastError = "${res.code}: ${res.safeMessage}"
                    }
                }
            } catch (cancelled: CancellationException) {
                withContext(NonCancellable) {
                    dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                }
                throw cancelled
            } catch (ex: Exception) {
                withContext(NonCancellable) {
                    dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                }
                failed++
                lastError = "Local gateway processing error: ${ex.javaClass.simpleName}"
            }
        }
        GatewayUploadBatchReport(
            attemptedCount = attempted,
            deliveredCount = delivered,
            failedCount = failed,
            skippedCount = skipped,
            lastErrorSafeReason = lastError,
        )
    }

    companion object {
        const val DEFAULT_MAX_BATCH_COUNT: Int = 20
    }
}
