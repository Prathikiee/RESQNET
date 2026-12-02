package com.resqnet.app.security.integration

import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.replay.ReplayEntry
import com.resqnet.app.security.replay.ReplayRecordStore
import com.resqnet.app.security.replay.ReplayStoreRecordOutcome
import kotlinx.coroutines.CancellationException

/**
 * Integration boundary wrapping future Room/SQLite DTN deduplication stores (Pooja's module)
 * so any unhandled storage, transaction, or SQLite exception fails closed and never leaks raw
 * database paths or SQL details across security boundaries.
 */
class FailClosedReplayRecordStoreAdapter(
    private val delegate: ReplayRecordStore,
) : ReplayRecordStore {

    override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> =
        try {
            delegate.recordIfAbsent(entry)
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
            val outcome = delegate.purgeExpired(nowMillis)
            if (outcome is SecurityOutcome.Success && outcome.value < 0) {
                SecurityOutcome.Failure(
                    CryptographicOperationFailure(
                        code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                        safeMessage = "DTN replay persistence store returned invalid negative purge count",
                    ),
                )
            } else {
                outcome
            }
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
}
