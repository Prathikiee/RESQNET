package com.resqnet.app.security.integration

import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.AuthorizationOutcome
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationOutcome
import com.resqnet.app.security.verification.SignatureOutcome

/**
 * Coarse UI/audit status classification allowing UI, Gateway, and Dashboard layers to
 * render safe verification errors without parsing crypto internals or exposing secrets.
 */
enum class SecurityUiMessageCode {
    NONE,
    INVALID_INPUT_OR_SIGNATURE,
    SENDER_UNAUTHORIZED,
    CREDENTIAL_EXPIRED_OR_REVOKED,
    REPLAY_REJECTED,
    MESSAGE_EXPIRED,
    DECRYPTION_FAILED,
    KEY_OR_STORAGE_UNAVAILABLE,
}

/**
 * Sanitized security verification and failure projection suitable for UI state mapping,
 * gateway logging boundaries, and audit event pipelines.
 * Never carries private keys, DEKs, plaintext payloads, coordinates, or raw stack traces.
 */
data class SanitizedSecurityReport(
    val signatureOutcome: SignatureOutcome,
    val authorizationOutcome: AuthorizationOutcome,
    val payloadDecryptionOutcome: PayloadDecryptionOutcome,
    val replayOutcome: ReplayOutcome,
    val senderCategory: SenderCategory,
    val uiMessageCode: SecurityUiMessageCode,
    val failureCategory: SecurityFailureCategory? = null,
    val failureCode: SecurityFailureCode? = null,
    val sanitizedMessage: String? = null,
    val suggestedFailureDeliveryState: SosDeliveryState? = null,
)

/**
 * Projects [SecurityVerificationOutcome] and [SecurityFailure] instances into redacted,
 * control-character-free [SanitizedSecurityReport] values for UI and gateway boundaries.
 */
object SecurityFailureSanitizer {

    fun toReport(outcome: SecurityVerificationOutcome): SanitizedSecurityReport {
        val failure = outcome.failure
        return SanitizedSecurityReport(
            signatureOutcome = outcome.signatureOutcome,
            authorizationOutcome = outcome.authorizationOutcome,
            payloadDecryptionOutcome = outcome.payloadDecryptionOutcome,
            replayOutcome = outcome.replayOutcome,
            senderCategory = outcome.senderCategory,
            uiMessageCode = mapUiMessageCode(outcome, failure),
            failureCategory = failure?.category,
            failureCode = failure?.code,
            sanitizedMessage = failure?.let { normalizeSafeMessage(it.safeMessage) },
            suggestedFailureDeliveryState = mapSuggestedFailureState(outcome, failure),
        )
    }

    fun fromFailure(failure: SecurityFailure): SanitizedSecurityReport {
        val code = mapFailureToUiCode(failure.code)
        val deliveryState = if (failure.code == SecurityFailureCode.MESSAGE_EXPIRED) {
            SosDeliveryState.EXPIRED
        } else {
            SosDeliveryState.REJECTED_OR_FAILED
        }
        return SanitizedSecurityReport(
            signatureOutcome = if (failure.code == SecurityFailureCode.INVALID_SIGNATURE) {
                SignatureOutcome.SIGNATURE_INVALID
            } else {
                SignatureOutcome.UNVERIFIED
            },
            authorizationOutcome = if (failure.category == SecurityFailureCategory.AUTHORIZATION) {
                AuthorizationOutcome.UNAUTHORIZED_SENDER
            } else {
                AuthorizationOutcome.NOT_EVALUATED
            },
            payloadDecryptionOutcome = if (
                failure.code == SecurityFailureCode.DECRYPTION_FAILED ||
                failure.code == SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH
            ) {
                PayloadDecryptionOutcome.DECRYPTION_FAILED
            } else {
                PayloadDecryptionOutcome.NOT_ATTEMPTED
            },
            replayOutcome = if (failure.code == SecurityFailureCode.REPLAY_DETECTED) {
                ReplayOutcome.REPLAY_DETECTED
            } else {
                ReplayOutcome.NOT_CHECKED
            },
            senderCategory = SenderCategory.UNKNOWN,
            uiMessageCode = code,
            failureCategory = failure.category,
            failureCode = failure.code,
            sanitizedMessage = normalizeSafeMessage(failure.safeMessage),
            suggestedFailureDeliveryState = deliveryState,
        )
    }

    private fun mapUiMessageCode(
        outcome: SecurityVerificationOutcome,
        failure: SecurityFailure?,
    ): SecurityUiMessageCode {
        if (failure != null) {
            return mapFailureToUiCode(failure.code)
        }
        if (outcome.signatureOutcome == SignatureOutcome.SIGNATURE_INVALID) {
            return SecurityUiMessageCode.INVALID_INPUT_OR_SIGNATURE
        }
        if (outcome.replayOutcome == ReplayOutcome.REPLAY_DETECTED) {
            return SecurityUiMessageCode.REPLAY_REJECTED
        }
        if (outcome.authorizationOutcome == AuthorizationOutcome.UNAUTHORIZED_SENDER) {
            return SecurityUiMessageCode.SENDER_UNAUTHORIZED
        }
        if (outcome.payloadDecryptionOutcome == PayloadDecryptionOutcome.DECRYPTION_FAILED) {
            return SecurityUiMessageCode.DECRYPTION_FAILED
        }
        return SecurityUiMessageCode.NONE
    }

    private fun mapFailureToUiCode(code: SecurityFailureCode): SecurityUiMessageCode =
        when (code) {
            SecurityFailureCode.INVALID_SIGNATURE,
            SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            -> SecurityUiMessageCode.INVALID_INPUT_OR_SIGNATURE

            SecurityFailureCode.UNAUTHORIZED_SENDER,
            SecurityFailureCode.INSUFFICIENT_PRIVILEGE,
            -> SecurityUiMessageCode.SENDER_UNAUTHORIZED

            SecurityFailureCode.CREDENTIAL_EXPIRED,
            SecurityFailureCode.CREDENTIAL_REVOKED,
            -> SecurityUiMessageCode.CREDENTIAL_EXPIRED_OR_REVOKED

            SecurityFailureCode.REPLAY_DETECTED -> SecurityUiMessageCode.REPLAY_REJECTED
            SecurityFailureCode.MESSAGE_EXPIRED -> SecurityUiMessageCode.MESSAGE_EXPIRED

            SecurityFailureCode.DECRYPTION_FAILED,
            SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
            -> SecurityUiMessageCode.DECRYPTION_FAILED

            SecurityFailureCode.KEY_NOT_FOUND,
            SecurityFailureCode.KEY_PURPOSE_MISMATCH,
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            SecurityFailureCode.ENCRYPTION_FAILED,
            SecurityFailureCode.SIGNING_FAILED,
            SecurityFailureCode.UNSUPPORTED_OPERATION,
            -> SecurityUiMessageCode.KEY_OR_STORAGE_UNAVAILABLE
        }

    private fun mapSuggestedFailureState(
        outcome: SecurityVerificationOutcome,
        failure: SecurityFailure?,
    ): SosDeliveryState? {
        if (failure?.code == SecurityFailureCode.MESSAGE_EXPIRED) {
            return SosDeliveryState.EXPIRED
        }
        if (failure != null ||
            outcome.signatureOutcome == SignatureOutcome.SIGNATURE_INVALID ||
            outcome.authorizationOutcome == AuthorizationOutcome.UNAUTHORIZED_SENDER ||
            outcome.replayOutcome == ReplayOutcome.REPLAY_DETECTED ||
            outcome.payloadDecryptionOutcome == PayloadDecryptionOutcome.DECRYPTION_FAILED
        ) {
            return SosDeliveryState.REJECTED_OR_FAILED
        }
        return null
    }

    private fun normalizeSafeMessage(raw: String): String =
        raw.filterNot { it.isISOControl() }
            .trim()
            .take(MAX_UI_MESSAGE_LENGTH)
            .ifBlank { "Security verification failed" }

    private const val MAX_UI_MESSAGE_LENGTH = 200
}
