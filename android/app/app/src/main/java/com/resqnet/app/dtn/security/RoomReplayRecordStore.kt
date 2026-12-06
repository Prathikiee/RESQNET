package com.resqnet.app.dtn.security

import androidx.room.RoomDatabase
import androidx.room.withTransaction
import com.resqnet.app.dtn.db.DtnDedupDao
import com.resqnet.app.dtn.db.DtnDedupEntity
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.replay.ReplayEntry
import com.resqnet.app.security.replay.ReplayRecordStore
import com.resqnet.app.security.replay.ReplayStoreRecordOutcome
import kotlinx.coroutines.CancellationException

/**
 * Room SQLite implementation of [ReplayRecordStore].
 *
 * Integrates directly with [DtnDedupDao] and Room transactions for atomic check-and-insert
 * deduplication persistence. Concurrent duplicate insertions are prevented, expired records are
 * safely replaced, and insert conflicts (`rowId == -1L`) are correctly classified as `AlreadySeen`.
 * Any unhandled database or SQLite error fails closed safely without leaking database details.
 */
class RoomReplayRecordStore(
    private val database: RoomDatabase,
    private val dedupDao: DtnDedupDao,
) : ReplayRecordStore {

    override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> =
        try {
            database.withTransaction {
                val existing = dedupDao.getRecordById(entry.messageId)
                val now = entry.firstSeenTimeMillis

                if (existing != null && !isRecordExpired(existing, now)) {
                    SecurityOutcome.Success(
                        ReplayStoreRecordOutcome.AlreadySeen(
                            ReplayEntry(
                                messageId = existing.messageId,
                                firstSeenTimeMillis = existing.firstSeenTime,
                                expiresAtMillis = existing.expiresAt,
                            ),
                        ),
                    )
                } else {
                    if (existing != null) {
                        dedupDao.deleteRecordById(entry.messageId)
                    }
                    val entity = DtnDedupEntity(
                        messageId = entry.messageId,
                        firstSeenTime = entry.firstSeenTimeMillis,
                        expiresAt = entry.expiresAtMillis,
                    )
                    val rowId = dedupDao.insertRecord(entity)
                    if (rowId == -1L) {
                        val rechecked = dedupDao.getRecordById(entry.messageId)
                        if (rechecked != null && !isRecordExpired(rechecked, now)) {
                            SecurityOutcome.Success(
                                ReplayStoreRecordOutcome.AlreadySeen(
                                    ReplayEntry(
                                        messageId = rechecked.messageId,
                                        firstSeenTimeMillis = rechecked.firstSeenTime,
                                        expiresAtMillis = rechecked.expiresAt,
                                    ),
                                ),
                            )
                        } else {
                            dedupDao.deleteRecordById(entry.messageId)
                            val retryRowId = dedupDao.insertRecord(entity)
                            if (retryRowId == -1L) {
                                SecurityOutcome.Failure(
                                    CryptographicOperationFailure(
                                        code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                                        safeMessage = "DTN replay persistence store failed to persist deduplication record",
                                    ),
                                )
                            } else {
                                SecurityOutcome.Success(ReplayStoreRecordOutcome.RecordedAsNew)
                            }
                        }
                    } else {
                        SecurityOutcome.Success(ReplayStoreRecordOutcome.RecordedAsNew)
                    }
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "DTN replay persistence store failed during duplicate check",
                ),
            )
        }

    override suspend fun purgeExpired(nowMillis: Long): SecurityOutcome<Int> {
        if (nowMillis < 0L) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Invalid negative timestamp supplied to replay purge",
                ),
            )
        }
        return try {
            val count = database.withTransaction {
                dedupDao.purgeExpiredRecords(nowMillis)
            }
            SecurityOutcome.Success(count)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "DTN replay persistence store failed during expiration purge",
                ),
            )
        }
    }

    private fun isRecordExpired(record: DtnDedupEntity, nowMillis: Long): Boolean =
        record.expiresAt != null && record.expiresAt <= nowMillis
}
