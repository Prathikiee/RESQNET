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
