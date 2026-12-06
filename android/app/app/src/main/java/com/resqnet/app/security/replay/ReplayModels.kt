package com.resqnet.app.security.replay

import com.resqnet.app.security.failure.ReplayFailure
import com.resqnet.app.security.verification.ReplayOutcome

/**
 * Unvalidated input metadata for duplicate and freshness/replay checks, allowing
 * [ReplayDetector] to map missing or malformed identifiers safely to sanitized failures.
 */
data class ReplayCheckRequest(
    val messageId: String?,
    val messageTimestampMillis: Long? = null,
    val expirationTimeMillis: Long? = null,
)

/**
 * Injectable DEC-04 freshness and skew constraints. Null fields leave time-window policy
 * disabled rather than hardcoding unapproved production defaults.
 */
data class ReplayFreshnessPolicy(
    val maxMessageAgeMillis: Long? = null,
    val maxFutureClockSkewMillis: Long? = null,
    val requireCreationTimestamp: Boolean = false,
    val requireExpirationTimestamp: Boolean = false,
) {
    init {
        maxMessageAgeMillis?.let {
            require(it > 0L) { "maxMessageAgeMillis must be > 0" }
        }
        maxFutureClockSkewMillis?.let {
            require(it >= 0L) { "maxFutureClockSkewMillis must be >= 0" }
        }
    }
}

/**
 * Proposed concrete DEC-04 freshness parameters pending formal team review and sign-off:
 * - 72-hour maximum message age supports multi-day disconnected DTN relay survivability while bounding
 *   deduplication cache growth.
 * - 5-minute maximum future clock skew tolerates realistic offline Android RTC drift while blocking
 *   far-future timestamp attacks that attempt to pin dedup cache rows past real TTL expiry.
 */
object ProposedDtnFreshnessPolicies {
    const val PROPOSED_MAX_MESSAGE_AGE_MILLIS: Long = 72L * 3600_000L
    const val PROPOSED_MAX_FUTURE_CLOCK_SKEW_MILLIS: Long = 5L * 60_000L

    val RECOMMENDED_DTN_FRESHNESS_POLICY: ReplayFreshnessPolicy = ReplayFreshnessPolicy(
        maxMessageAgeMillis = PROPOSED_MAX_MESSAGE_AGE_MILLIS,
        maxFutureClockSkewMillis = PROPOSED_MAX_FUTURE_CLOCK_SKEW_MILLIS,
        requireCreationTimestamp = true,
        requireExpirationTimestamp = true,
    )
}

/**
 * Replay check outcome aligning directly with [ReplayOutcome] and [ReplayFailure] invariants.
 */
data class ReplayDetectionResult(
    val outcome: ReplayOutcome,
    val failure: ReplayFailure? = null,
) {
    val isClear: Boolean
        get() = outcome == ReplayOutcome.CLEAR && failure == null

    init {
        when (outcome) {
            ReplayOutcome.CLEAR -> {
                require(failure == null) { "ReplayOutcome.CLEAR must not carry a ReplayFailure" }
            }

            ReplayOutcome.REPLAY_DETECTED -> {
                require(failure != null) { "ReplayOutcome.REPLAY_DETECTED requires a ReplayFailure" }
            }

            ReplayOutcome.NOT_CHECKED -> Unit
        }
    }
}
