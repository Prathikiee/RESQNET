package com.resqnet.app.security.replay

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.ReplayFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import kotlinx.coroutines.CancellationException

/**
 * Evaluates duplicate and freshness state without deciding final DEC-04 retention windows,
 * clock-skew bounds, or DTN database schemas.
 *
 * Security callers MUST evaluate sender signature verification AND sender trust/authorization
 * before invoking [checkAndRecord] so unauthorized, revoked, or expired senders cannot reserve
 * message identifiers in [ReplayRecordStore].
 */
interface ReplayDetector {
    suspend fun checkAndRecord(request: ReplayCheckRequest): SecurityOutcome<ReplayDetectionResult>
}

class DefaultReplayDetector(
    private val replayStore: ReplayRecordStore,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
    private val freshnessPolicy: ReplayFreshnessPolicy? = null,
) : ReplayDetector {

    override suspend fun checkAndRecord(request: ReplayCheckRequest): SecurityOutcome<ReplayDetectionResult> {
        val messageId = validateMessageId(request.messageId)
            ?: return malformedFailure("Missing or malformed replay message identifier")

        val nowMillis = currentTimeMillis()
        if (nowMillis < 0L) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Invalid local clock reading during replay check",
                ),
            )
        }

        val timestamp = request.messageTimestampMillis
        val expiration = request.expirationTimeMillis
        if ((timestamp != null && timestamp < 0L) || (expiration != null && expiration < 0L)) {
            return malformedFailure("Message timestamp and expiration must be non-negative")
        }
        if (timestamp != null && expiration != null && expiration <= timestamp) {
            return malformedFailure("Message expiration must be later than creation timestamp")
        }

        if (expiration != null && expiration <= nowMillis) {
            return SecurityOutcome.Success(
                ReplayDetectionResult(
                    outcome = ReplayOutcome.NOT_CHECKED,
                    failure = ReplayFailure(
                        code = SecurityFailureCode.MESSAGE_EXPIRED,
                        safeMessage = "Message TTL has expired",
                    ),
                ),
            )
        }

        if (freshnessPolicy != null) {
            if (freshnessPolicy.requireCreationTimestamp && timestamp == null) {
                return malformedFailure("Message creation timestamp is required by freshness policy")
            }
            if (freshnessPolicy.requireExpirationTimestamp && expiration == null) {
                return malformedFailure("Message expiration timestamp is required by freshness policy")
            }
            if (timestamp != null) {
                val maxSkew = freshnessPolicy.maxFutureClockSkewMillis
                if (maxSkew != null && timestamp - nowMillis > maxSkew) {
                    return malformedFailure("Message creation timestamp exceeds allowed future skew")
                }
                val maxAge = freshnessPolicy.maxMessageAgeMillis
                if (maxAge != null && nowMillis - timestamp > maxAge) {
                    return SecurityOutcome.Success(
                        ReplayDetectionResult(
                            outcome = ReplayOutcome.NOT_CHECKED,
                            failure = ReplayFailure(
                                code = SecurityFailureCode.MESSAGE_EXPIRED,
                                safeMessage = "Message exceeded allowed freshness window",
                            ),
                        ),
                    )
                }
            }
        }

        val storeOutcome = try {
            replayStore.recordIfAbsent(
                ReplayEntry(
                    messageId = messageId,
                    firstSeenTimeMillis = nowMillis,
                    expiresAtMillis = expiration,
                ),
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Replay persistence check failed",
                ),
            )
        }

        return when (storeOutcome) {
            is SecurityOutcome.Failure -> storeOutcome
            is SecurityOutcome.Success -> when (storeOutcome.value) {
                ReplayStoreRecordOutcome.RecordedAsNew -> SecurityOutcome.Success(
                    ReplayDetectionResult(
                        outcome = ReplayOutcome.CLEAR,
                        failure = null,
                    ),
                )

                is ReplayStoreRecordOutcome.AlreadySeen -> SecurityOutcome.Success(
                    ReplayDetectionResult(
                        outcome = ReplayOutcome.REPLAY_DETECTED,
                        failure = ReplayFailure(
                            code = SecurityFailureCode.REPLAY_DETECTED,
                            safeMessage = "Duplicate replayed message detected",
                        ),
                    ),
                )
            }
        }
    }

    private fun validateMessageId(candidate: String?): String? {
        if (candidate == null || candidate.isBlank()) {
            return null
        }
        if (candidate.length > MAX_MESSAGE_ID_LENGTH ||
            candidate.trim() != candidate ||
            candidate.first().isWhitespace() ||
            candidate.last().isWhitespace()
        ) {
            return null
        }
        if (candidate.any { it.isISOControl() || it == '\uFEFF' }) {
            return null
        }
        return candidate
    }

    private fun malformedFailure(safeMessage: String): SecurityOutcome.Failure =
        SecurityOutcome.Failure(
            AuthenticationFailure(
                code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                safeMessage = safeMessage,
            ),
        )

    companion object {
        const val MAX_MESSAGE_ID_LENGTH: Int = 256
    }
}
