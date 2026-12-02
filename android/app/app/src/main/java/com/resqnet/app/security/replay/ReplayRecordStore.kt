package com.resqnet.app.security.replay

import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import java.util.concurrent.ConcurrentHashMap

/**
 * Dedup cache entry aligned with planned DTN storage fields (`message_id`, `first_seen_time`, `expires_at`)
 * without coupling security logic directly to Room or SQLite implementations.
 */
data class ReplayEntry(
    val messageId: String,
    val firstSeenTimeMillis: Long,
    val expiresAtMillis: Long? = null,
) {
    init {
        require(messageId.isNotBlank()) { "ReplayEntry messageId must not be blank" }
        require(firstSeenTimeMillis >= 0L) { "ReplayEntry firstSeenTimeMillis must be >= 0" }
    }
}

sealed interface ReplayStoreRecordOutcome {
    data object RecordedAsNew : ReplayStoreRecordOutcome
    data class AlreadySeen(val existingEntry: ReplayEntry) : ReplayStoreRecordOutcome
}

/**
 * Persistence abstraction for atomic duplicate detection across in-memory test doubles and
 * future Room/SQLite DTN deduplication storage.
 *
 * **DTN Transactional Integration Requirement (Pooja — DTN Engine):**
 * Callers MUST NOT assume [InMemoryReplayRecordStore] is transactional with future Room DTN
 * queue persistence (`dtn_envelopes`). Once Pooja's Room database and `dtn_dedup_cache` DAO exist,
 * Pooja's [ReplayRecordStore] implementation and DTN enqueue operation MUST execute inside one
 * atomic database transaction (`db.withTransaction { ... }`) so a DTN enqueue failure rolls back
 * the recorded replay entry rather than permanently blocking valid peer retransmissions, while
 * keeping check-and-insert atomic inside the transaction to prevent concurrent TOCTOU races.
 */
interface ReplayRecordStore {
    suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome>

    suspend fun purgeExpired(nowMillis: Long): SecurityOutcome<Int> = SecurityOutcome.Success(0)
}

/**
 * Thread-safe in-memory [ReplayRecordStore] for local verification and integration tests.
 * Uses atomic map updates so concurrent requests with the same message ID race safely.
 */
class InMemoryReplayRecordStore(
    private val maxCapacity: Int? = null,
) : ReplayRecordStore {
    private val entries = ConcurrentHashMap<String, ReplayEntry>()

    init {
        maxCapacity?.let { require(it > 0) { "maxCapacity must be > 0 when specified" } }
    }

    fun size(): Int = entries.size

    override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> {
        var result: ReplayStoreRecordOutcome? = null
        var capacityExceeded = false

        entries.compute(entry.messageId) { _, existing ->
            if (existing != null && !isEntryExpired(existing, entry.firstSeenTimeMillis)) {
                result = ReplayStoreRecordOutcome.AlreadySeen(existing)
                existing
            } else {
                if (maxCapacity != null && entries.size >= maxCapacity && existing == null) {
                    purgeExpiredInternal(entry.firstSeenTimeMillis)
                }
                if (maxCapacity != null && existing == null && entries.size >= maxCapacity) {
                    capacityExceeded = true
                    null
                } else {
                    result = ReplayStoreRecordOutcome.RecordedAsNew
                    entry
                }
            }
        }

        if (capacityExceeded) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Replay tracking store capacity limit reached",
                ),
            )
        }
        return SecurityOutcome.Success(result ?: ReplayStoreRecordOutcome.RecordedAsNew)
    }

    override suspend fun purgeExpired(nowMillis: Long): SecurityOutcome<Int> =
        SecurityOutcome.Success(purgeExpiredInternal(nowMillis))

    private fun purgeExpiredInternal(nowMillis: Long): Int {
        var removed = 0
        val iterator = entries.entries.iterator()
        while (iterator.hasNext()) {
            val current = iterator.next().value
            if (isEntryExpired(current, nowMillis) && entries.remove(current.messageId, current)) {
                removed++
            }
        }
        return removed
    }

    private fun isEntryExpired(entry: ReplayEntry, nowMillis: Long): Boolean =
        entry.expiresAtMillis != null && entry.expiresAtMillis <= nowMillis
}
