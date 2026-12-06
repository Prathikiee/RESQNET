package com.resqnet.app.security.verification

import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.trust.SenderCategory

/**
 * Signature verification stage outcome (relays, gateways, and backend).
 */
enum class SignatureOutcome {
    UNVERIFIED,
    SIGNATURE_VERIFIED,
    SIGNATURE_INVALID,
}

/**
 * Sender authorization stage outcome, strictly orthogonal to [SignatureOutcome].
 */
enum class AuthorizationOutcome {
    NOT_EVALUATED,
    SENDER_AUTHORIZED,
    UNAUTHORIZED_SENDER,
}

/**
 * Payload decryption stage outcome (authorized decryptors only).
 */
enum class PayloadDecryptionOutcome {
    NOT_ATTEMPTED,
    DECRYPTED_SUCCESS,
    DECRYPTION_FAILED,
}

/**
 * Replay and duplicate detection stage outcome.
 */
enum class ReplayOutcome {
    NOT_CHECKED,
    CLEAR,
    REPLAY_DETECTED,
}

/**
 * Composite, non-conflated security verification outcome aligning with RESQNET's
 * security verification state machine and trust boundary invariants.
 */
data class SecurityVerificationOutcome(
    val signatureOutcome: SignatureOutcome,
    val authorizationOutcome: AuthorizationOutcome,
    val payloadDecryptionOutcome: PayloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
    val replayOutcome: ReplayOutcome = ReplayOutcome.NOT_CHECKED,
    val senderCategory: SenderCategory = SenderCategory.UNKNOWN,
    val responderPrivilegesGranted: Boolean = false,
    val provesRealWorldIdentity: Boolean = false,
    val failure: SecurityFailure? = null,
) {
    val isSignatureValid: Boolean
        get() = signatureOutcome == SignatureOutcome.SIGNATURE_VERIFIED

    val isSenderAuthorized: Boolean
        get() = authorizationOutcome == AuthorizationOutcome.SENDER_AUTHORIZED

    /**
     * Relays require a verified signature, explicit [AuthorizationOutcome.SENDER_AUTHORIZED]
     * authorization, an explicit [ReplayOutcome.CLEAR] check, and no active [failure].
     * Ordinary citizen SOS messages do not require responder privileges to be forwarded.
     */
    val isEligibleForRelayForwarding: Boolean
        get() = signatureOutcome == SignatureOutcome.SIGNATURE_VERIFIED &&
            authorizationOutcome == AuthorizationOutcome.SENDER_AUTHORIZED &&
            replayOutcome == ReplayOutcome.CLEAR &&
            failure == null

    init {
        if (senderCategory.isCitizenCategory || senderCategory == SenderCategory.UNKNOWN) {
            require(!responderPrivilegesGranted) {
                "$senderCategory cannot hold responder privileges"
            }
            require(!provesRealWorldIdentity) {
                "$senderCategory cannot establish verified real-world identity"
            }
        }

        if (authorizationOutcome == AuthorizationOutcome.SENDER_AUTHORIZED) {
            require(signatureOutcome == SignatureOutcome.SIGNATURE_VERIFIED) {
                "SENDER_AUTHORIZED requires SIGNATURE_VERIFIED, got $signatureOutcome"
            }
            require(senderCategory != SenderCategory.UNKNOWN) {
                "SENDER_AUTHORIZED cannot resolve to UNKNOWN sender category"
            }
            require(failure?.category != SecurityFailureCategory.AUTHORIZATION) {
                "SENDER_AUTHORIZED cannot carry an AUTHORIZATION failure"
            }
        }

        if (payloadDecryptionOutcome == PayloadDecryptionOutcome.DECRYPTED_SUCCESS) {
            require(signatureOutcome == SignatureOutcome.SIGNATURE_VERIFIED) {
                "DECRYPTED_SUCCESS requires SIGNATURE_VERIFIED, got $signatureOutcome"
            }
            require(
                failure?.category != SecurityFailureCategory.AUTHENTICATION &&
                    failure?.category != SecurityFailureCategory.CRYPTOGRAPHIC_OPERATION &&
                    failure?.category != SecurityFailureCategory.KEY_MANAGEMENT,
            ) {
                "DECRYPTED_SUCCESS cannot carry a cryptographic/authentication/key failure"
            }
        }

        if (responderPrivilegesGranted) {
            require(signatureOutcome == SignatureOutcome.SIGNATURE_VERIFIED) {
                "Responder privileges require SIGNATURE_VERIFIED"
            }
            require(authorizationOutcome == AuthorizationOutcome.SENDER_AUTHORIZED) {
                "Responder privileges require SENDER_AUTHORIZED"
            }
            require(senderCategory == SenderCategory.AUTHORIZED_RESPONDER) {
                "Responder privileges require AUTHORIZED_RESPONDER category"
            }
        }

        if (signatureOutcome == SignatureOutcome.SIGNATURE_INVALID) {
            require(authorizationOutcome != AuthorizationOutcome.SENDER_AUTHORIZED) {
                "Invalid signature cannot yield SENDER_AUTHORIZED"
            }
            require(payloadDecryptionOutcome != PayloadDecryptionOutcome.DECRYPTED_SUCCESS) {
                "Invalid signature cannot yield DECRYPTED_SUCCESS"
            }
            require(failure != null) {
                "SIGNATURE_INVALID outcome requires a SecurityFailure"
            }
            require(failure.category == SecurityFailureCategory.AUTHENTICATION) {
                "SIGNATURE_INVALID requires an AUTHENTICATION failure, got ${failure.category}"
            }
        }

        if (authorizationOutcome == AuthorizationOutcome.UNAUTHORIZED_SENDER) {
            require(!provesRealWorldIdentity) {
                "UNAUTHORIZED_SENDER cannot establish verified real-world identity"
            }
            require(failure != null) {
                "UNAUTHORIZED_SENDER outcome requires a SecurityFailure"
            }
            require(
                failure.category == SecurityFailureCategory.AUTHORIZATION ||
                    failure.category == SecurityFailureCategory.AUTHENTICATION,
            ) {
                "UNAUTHORIZED_SENDER requires an AUTHORIZATION or AUTHENTICATION failure, got ${failure.category}"
            }
        }

        if (payloadDecryptionOutcome == PayloadDecryptionOutcome.DECRYPTION_FAILED) {
            require(failure != null) {
                "DECRYPTION_FAILED outcome requires a SecurityFailure"
            }
            require(
                failure.category == SecurityFailureCategory.CRYPTOGRAPHIC_OPERATION ||
                    failure.category == SecurityFailureCategory.AUTHENTICATION ||
                    failure.category == SecurityFailureCategory.KEY_MANAGEMENT,
            ) {
                "DECRYPTION_FAILED requires a CRYPTOGRAPHIC_OPERATION, AUTHENTICATION, or KEY_MANAGEMENT failure, got ${failure.category}"
            }
        }

        if (replayOutcome == ReplayOutcome.REPLAY_DETECTED) {
            require(failure != null) {
                "REPLAY_DETECTED outcome requires a SecurityFailure"
            }
            require(failure.category == SecurityFailureCategory.REPLAY_OR_FRESHNESS) {
                "REPLAY_DETECTED requires a REPLAY_OR_FRESHNESS failure, got ${failure.category}"
            }
        }

        if (authorizationOutcome == AuthorizationOutcome.NOT_EVALUATED) {
            require(failure?.category != SecurityFailureCategory.AUTHORIZATION) {
                "NOT_EVALUATED authorization cannot carry an AUTHORIZATION failure"
            }
        }

        if (replayOutcome == ReplayOutcome.CLEAR) {
            require(failure?.category != SecurityFailureCategory.REPLAY_OR_FRESHNESS) {
                "ReplayOutcome.CLEAR cannot carry a REPLAY_OR_FRESHNESS failure"
            }
        }

        if (signatureOutcome == SignatureOutcome.SIGNATURE_VERIFIED &&
            authorizationOutcome != AuthorizationOutcome.UNAUTHORIZED_SENDER &&
            payloadDecryptionOutcome != PayloadDecryptionOutcome.DECRYPTION_FAILED
        ) {
            require(failure?.category != SecurityFailureCategory.AUTHENTICATION) {
                "Verified signature without decryption/authorization error cannot carry an AUTHENTICATION failure"
            }
        }

        if (signatureOutcome == SignatureOutcome.SIGNATURE_VERIFIED &&
            authorizationOutcome == AuthorizationOutcome.SENDER_AUTHORIZED &&
            replayOutcome == ReplayOutcome.CLEAR &&
            payloadDecryptionOutcome != PayloadDecryptionOutcome.DECRYPTION_FAILED
        ) {
            require(failure == null) {
                "Successful verification outcome cannot carry a failure: ${failure?.code}"
            }
        }
    }
}
