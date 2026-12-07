package com.resqnet.app.dtn.queue

import androidx.room.withTransaction
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.db.DtnDedupEntity
import com.resqnet.app.dtn.db.DtnEnvelopeEntity
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.gateway.GatewayDtnQueueTelemetry
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.flow.Flow
import kotlin.math.min
import kotlin.math.pow
import kotlin.random.Random

data class DtnQueueStats(
    val totalEnvelopes: Int,
    val activeEnvelopes: Int,
    val dedupCacheEntries: Int,
    val maxCapacity: Int,
)

sealed interface DtnOutboundEnqueueResult {
    data class Enqueued(
        val envelope: DtnEnvelope,
    ) : DtnOutboundEnqueueResult

    data class Duplicate(
        val messageId: String,
        val reason: String,
    ) : DtnOutboundEnqueueResult

    data class CapacityExhausted(
        val messageId: String,
        val activeCount: Int,
        val maxCapacity: Int,
    ) : DtnOutboundEnqueueResult

    data class Failed(
        val cause: Throwable,
    ) : DtnOutboundEnqueueResult
}

private class OutboundPersistenceException(message: String) : Exception(message)

/**
 * Manages DTN message lifecycle, priority queueing, capacity enforcement, TTL purging,
 * retry backoff, and transport layer notifications.
 *
 * **TTL Retention & Cleanup Behavior Documentation:**
 * Successfully delivered ([DtnDeliveryState.DELIVERED_TO_GATEWAY]) and forwarded
 * ([DtnDeliveryState.FORWARDED_TO_PEER]) messages are intentionally retained in persistent
 * SQLite storage for audit trail and delivery verification until their absolute Time-to-Live
 * expires (`ttl_expiry <= nowMillis`). Once expired, [purgeExpiredEnvelopes] deletes them
 * alongside expired envelopes to bound SQLite storage usage.
 */
class DtnQueueManager(
    private val database: DtnDatabase,
    val maxCapacity: Int = DEFAULT_MAX_CAPACITY,
    val maxRetries: Int = DEFAULT_MAX_RETRIES,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
) : DtnTransportBridge {

    /**
     * Recovers stuck queued messages after application restart by resetting any state
     * left in [DtnDeliveryState.TRANSMITTING] back to [DtnDeliveryState.QUEUED_OFFLINE].
     */
    suspend fun initializeOnStartup(): Int {
        return database.envelopeDao().resetTransmittingToQueued()
    }

    /**
     * Atomically validates, enforces capacity, persists an outbound [DtnEnvelope], and records
     * its originating-node deduplication entry within a single Room transaction.
     *
     * Does not encrypt, sign, or modify [envelope]; callers must supply a valid envelope in
     * [DtnDeliveryState.QUEUED_OFFLINE] state with a non-expired [DtnEnvelope.ttlExpiry].
     */
    suspend fun enqueueOutboundEnvelope(envelope: DtnEnvelope): DtnOutboundEnqueueResult {
        return try {
            database.withTransaction {
                val now = currentTimeMillis()
                if (envelope.messageId.isBlank()) {
                    return@withTransaction DtnOutboundEnqueueResult.Failed(
                        IllegalArgumentException("Envelope messageId must not be blank"),
                    )
                }
                if (envelope.deliveryState != DtnDeliveryState.QUEUED_OFFLINE) {
                    return@withTransaction DtnOutboundEnqueueResult.Failed(
                        IllegalArgumentException(
                            "Outbound enqueue requires QUEUED_OFFLINE state, got ${envelope.deliveryState}",
                        ),
                    )
                }
                if (envelope.ttlExpiry <= now) {
                    return@withTransaction DtnOutboundEnqueueResult.Failed(
                        IllegalArgumentException(
                            "Cannot enqueue already-expired envelope messageId=${envelope.messageId}",
                        ),
                    )
                }

                purgeExpiredMessagesInternal(now)

                val existingEnvelope = database.envelopeDao().getEnvelopeById(envelope.messageId)
                if (existingEnvelope != null) {
                    return@withTransaction DtnOutboundEnqueueResult.Duplicate(
                        messageId = envelope.messageId,
                        reason = "Envelope already exists in DTN queue",
                    )
                }

                val existingDedup = database.dedupDao().getRecordById(envelope.messageId)
                if (existingDedup != null &&
                    (existingDedup.expiresAt == null || existingDedup.expiresAt > now)
                ) {
                    return@withTransaction DtnOutboundEnqueueResult.Duplicate(
                        messageId = envelope.messageId,
                        reason = "Message ID already exists in deduplication cache",
                    )
                }

                if (maxCapacity <= 0) {
                    return@withTransaction DtnOutboundEnqueueResult.CapacityExhausted(
                        messageId = envelope.messageId,
                        activeCount = database.envelopeDao().countActiveEnvelopes(now),
                        maxCapacity = maxCapacity,
                    )
                }

                val activeCount = database.envelopeDao().countActiveEnvelopes(now)
                if (activeCount >= maxCapacity) {
                    val slotsNeeded = (activeCount - maxCapacity) + 1
                    val candidates = database.envelopeDao().getLowestPriorityEvictionCandidates(slotsNeeded)
                    if (candidates.size < slotsNeeded) {
                        return@withTransaction DtnOutboundEnqueueResult.CapacityExhausted(
                            messageId = envelope.messageId,
                            activeCount = activeCount,
                            maxCapacity = maxCapacity,
                        )
                    }

                    database.envelopeDao().deleteEnvelopesByIds(candidates.map { it.messageId })

                    val remainingActive = database.envelopeDao().countActiveEnvelopes(now)
                    if (remainingActive >= maxCapacity) {
                        return@withTransaction DtnOutboundEnqueueResult.CapacityExhausted(
                            messageId = envelope.messageId,
                            activeCount = remainingActive,
                            maxCapacity = maxCapacity,
                        )
                    }
                }

                val envelopeRowId = database.envelopeDao().insertEnvelope(envelope.toEntity())
                if (envelopeRowId == -1L) {
                    throw OutboundPersistenceException(
                        "Failed to insert outbound envelope for messageId=${envelope.messageId}",
                    )
                }

                val dedupRowId = database.dedupDao().insertRecord(
                    DtnDedupEntity(
                        messageId = envelope.messageId,
                        firstSeenTime = now,
                        expiresAt = envelope.ttlExpiry,
                    ),
                )
                if (dedupRowId == -1L) {
                    throw OutboundPersistenceException(
                        "Failed to insert deduplication record for messageId=${envelope.messageId}",
                    )
                }

                DtnOutboundEnqueueResult.Enqueued(envelope = envelope)
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (e: Exception) {
            DtnOutboundEnqueueResult.Failed(e)
        }
    }

    override suspend fun getPendingEnvelopesForTransmission(limit: Int): List<DtnEnvelope> {
        val now = currentTimeMillis()
        purgeExpiredMessages(now)
        if (limit <= 0) return emptyList()
        return database.envelopeDao()
            .getPendingEnvelopes(nowMillis = now, limit = limit)
            .map { DtnEnvelope.fromEntity(it) }
    }

    override suspend fun onTransmissionStarted(messageId: String): Boolean {
        val now = currentTimeMillis()
        val rowsAffected = database.envelopeDao().claimEnvelopeForTransmission(
            messageId = messageId,
            lastAttemptTime = now,
        )
        return rowsAffected > 0
    }

    override suspend fun onTransmissionSuccess(messageId: String, reachedGateway: Boolean) {
        val now = currentTimeMillis()
        val newState = if (reachedGateway) {
            DtnDeliveryState.DELIVERED_TO_GATEWAY
        } else {
            DtnDeliveryState.FORWARDED_TO_PEER
        }
        database.envelopeDao().updateDeliveryStateIfTransmitting(
            messageId = messageId,
            newState = newState.name,
            lastAttemptTime = now,
        )
    }

    override suspend fun onTransmissionFailed(messageId: String) {
        val now = currentTimeMillis()
        database.withTransaction {
            val existing = database.envelopeDao().getEnvelopeById(messageId) ?: return@withTransaction
            if (existing.deliveryState != DtnDeliveryState.TRANSMITTING.name) {
                return@withTransaction
            }
            val newRetryCount = existing.retryCount + 1
            val (newState, nextRetryTime) = when {
                existing.ttlExpiry <= now -> Pair(DtnDeliveryState.EXPIRED.name, null)
                newRetryCount >= maxRetries -> Pair(DtnDeliveryState.FAILED.name, null)
                else -> {
                    val backoff = calculateBackoffDelayMillis(newRetryCount)
                    Pair(DtnDeliveryState.QUEUED_OFFLINE.name, now + backoff)
                }
            }

            val rowsAffected = database.envelopeDao().updateDeliveryStateRetryAndNextRetry(
                messageId = messageId,
                newState = newState,
                retryCount = newRetryCount,
                lastAttemptTime = now,
                nextRetryTime = nextRetryTime,
            )
            if (rowsAffected == 0) {
                // Safe zero-row update handling if state changed concurrently
            }
        }
    }

    /**
     * Enforces queue capacity bounds transaction-safely. Expired items are purged first. If active messages still
     * meet or exceed capacity, lowest-priority non-critical messages ([DtnPriority.ROUTINE] and
     * [DtnPriority.URGENT]) in state [DtnDeliveryState.QUEUED_OFFLINE] are evicted in order of oldest creation time.
     * [DtnPriority.CRITICAL] messages and messages in [DtnDeliveryState.TRANSMITTING] state are never evicted.
     *
     * @return true if capacity is within limits or sufficient items were successfully evicted; false if
     * capacity is exhausted and target capacity could not be met.
     */
    suspend fun enforceQueueCapacity(): Boolean {
        val now = currentTimeMillis()
        return database.withTransaction {
            purgeExpiredMessagesInternal(now)

            val activeCount = database.envelopeDao().countActiveEnvelopes(now)
            if (activeCount < maxCapacity) {
                return@withTransaction true
            }

            val excess = activeCount - maxCapacity
            if (excess <= 0) {
                return@withTransaction true
            }

            // Never evict CRITICAL messages or TRANSMITTING messages
            val candidates = database.envelopeDao().getLowestPriorityEvictionCandidates(excess)
            if (candidates.isEmpty()) {
                return@withTransaction false
            }

            val idsToDelete = candidates.map { it.messageId }
            database.envelopeDao().deleteEnvelopesByIds(idsToDelete)

            // Verify that enough messages were removed before reporting successful capacity enforcement
            val newActiveCount = database.envelopeDao().countActiveEnvelopes(now)
            newActiveCount <= maxCapacity
        }
    }

    /**
     * Purges expired envelopes and deduplication entries.
     */
    suspend fun purgeExpiredMessages(nowMillis: Long = currentTimeMillis()): Int {
        var purgedCount = 0
        database.withTransaction {
            purgedCount = purgeExpiredMessagesInternal(nowMillis)
        }
        return purgedCount
    }

    private suspend fun purgeExpiredMessagesInternal(nowMillis: Long): Int {
        database.envelopeDao().markExpiredEnvelopes(nowMillis)
        val purgedCount = database.envelopeDao().purgeExpiredEnvelopes(nowMillis)
        database.dedupDao().purgeExpiredRecords(nowMillis)
        return purgedCount
    }

    fun observeEnvelopes(): Flow<List<DtnEnvelopeEntity>> =
        database.envelopeDao().observeAllEnvelopes()

    suspend fun getAllEnvelopes(): List<DtnEnvelopeEntity> =
        database.envelopeDao().getAllEnvelopes()

    suspend fun getDeliveryTelemetry(): GatewayDtnQueueTelemetry =
        computeDeliveryTelemetry(database.envelopeDao().getAllEnvelopes())

    fun computeDeliveryTelemetry(envelopes: List<DtnEnvelopeEntity>): GatewayDtnQueueTelemetry {
        var queued = 0
        var transmitting = 0
        var forwarded = 0
        var delivered = 0
        var expired = 0
        var failed = 0
        for (entity in envelopes) {
            when (DtnDeliveryState.fromString(entity.deliveryState)) {
                DtnDeliveryState.QUEUED_OFFLINE -> queued++
                DtnDeliveryState.TRANSMITTING -> transmitting++
                DtnDeliveryState.FORWARDED_TO_PEER -> forwarded++
                DtnDeliveryState.DELIVERED_TO_GATEWAY -> delivered++
                DtnDeliveryState.EXPIRED -> expired++
                DtnDeliveryState.FAILED -> failed++
            }
        }
        return GatewayDtnQueueTelemetry(
            totalEnvelopes = envelopes.size,
            queuedOfflineCount = queued,
            transmittingCount = transmitting,
            forwardedToPeerCount = forwarded,
            deliveredToGatewayCount = delivered,
            expiredCount = expired,
            failedCount = failed,
        )
    }

    suspend fun getQueueStats(): DtnQueueStats {
        val now = currentTimeMillis()
        val total = database.envelopeDao().countEnvelopes()
        val active = database.envelopeDao().countActiveEnvelopes(now)
        val dedupCount = database.dedupDao().countRecords()
        return DtnQueueStats(
            totalEnvelopes = total,
            activeEnvelopes = active,
            dedupCacheEntries = dedupCount,
            maxCapacity = maxCapacity,
        )
    }

    /**
     * Calculates truncated exponential backoff delay with jitter in milliseconds.
     */
    fun calculateBackoffDelayMillis(
        retryCount: Int,
        baseDelayMillis: Long = BASE_BACKOFF_DELAY_MILLIS,
        maxDelayMillis: Long = MAX_BACKOFF_DELAY_MILLIS,
    ): Long {
        if (retryCount <= 0) return 0L
        val exponential = baseDelayMillis * (2.0.pow(min(retryCount - 1, 10).toDouble())).toLong()
        val capped = min(maxDelayMillis, exponential)
        val jitter = Random.nextLong(0, (capped * 0.1).toLong().coerceAtLeast(1L))
        return min(maxDelayMillis, capped + jitter)
    }

    companion object {
        const val DEFAULT_MAX_CAPACITY: Int = 500
        const val DEFAULT_MAX_RETRIES: Int = 5
        const val BASE_BACKOFF_DELAY_MILLIS: Long = 1000L
        const val MAX_BACKOFF_DELAY_MILLIS: Long = 60000L
    }
}
