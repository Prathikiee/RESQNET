package com.resqnet.app.security.trust

import com.resqnet.app.security.crypto.SignatureVerificationResult
import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.key.SigningPublicKey

/**
 * Sender trust categories defined under the proposed DEC-01 policy.
 */
enum class SenderCategory {
    ANONYMOUS_CITIZEN,
    REGISTERED_CITIZEN,
    AUTHORIZED_RESPONDER,
    UNKNOWN,
    ;

    val isCitizenCategory: Boolean
        get() = this == ANONYMOUS_CITIZEN || this == REGISTERED_CITIZEN
}

/**
 * Coarse operation classification separating citizen SOS origination from responder-only actions.
 */
enum class SecurityOperation {
    SEND_SOS,
    RESPONDER_ONLY_OPERATION,
}

/**
 * Authorization evaluation result distinct from cryptographic signature verification.
 */
enum class AuthorizationStatus {
    AUTHORIZED,
    DENIED,
}

/**
 * Input context for evaluating sender authorization separately from signature verification.
 */
class SenderAuthorizationRequest(
    val senderPublicKey: SigningPublicKey,
    val signatureVerification: SignatureVerificationResult,
    val claimedCategory: SenderCategory,
    val requestedOperation: SecurityOperation,
    rawCredentialEvidence: ByteArray? = null,
) {
    private val encodedEvidence: ByteArray? = rawCredentialEvidence?.copyOf()

    val hasCredentialEvidence: Boolean
        get() = encodedEvidence != null

    init {
        require(senderPublicKey == signatureVerification.signerPublicKey) {
            "senderPublicKey must match signatureVerification.signerPublicKey"
        }
        encodedEvidence?.let {
            require(it.isNotEmpty()) {
                "rawCredentialEvidence must not be empty when provided"
            }
        }
    }

    fun toCredentialEvidenceByteArray(): ByteArray? = encodedEvidence?.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is SenderAuthorizationRequest &&
                senderPublicKey == other.senderPublicKey &&
                signatureVerification == other.signatureVerification &&
                claimedCategory == other.claimedCategory &&
                requestedOperation == other.requestedOperation &&
                nullableBytesEqual(encodedEvidence, other.encodedEvidence)
            )

    override fun hashCode(): Int {
        var result = senderPublicKey.hashCode()
        result = 31 * result + signatureVerification.hashCode()
        result = 31 * result + claimedCategory.hashCode()
        result = 31 * result + requestedOperation.hashCode()
        result = 31 * result + (encodedEvidence?.contentHashCode() ?: 0)
        return result
    }

    override fun toString(): String =
        "SenderAuthorizationRequest(claimedCategory=$claimedCategory, requestedOperation=$requestedOperation, signatureValid=${signatureVerification.isCryptographicallyValid}, hasEvidence=${encodedEvidence != null})"

    private fun nullableBytesEqual(a: ByteArray?, b: ByteArray?): Boolean = when {
        a == null && b == null -> true
        a != null && b != null -> a.contentEquals(b)
        else -> false
    }
}

/**
 * Enforces the trust-policy invariants separating signature validity from identity and privilege:
 * - Anonymous and registered citizens never receive responder privileges.
 * - Authorized responder-only operations require [SenderCategory.AUTHORIZED_RESPONDER] with
 *   [responderPrivilegesGranted] = true.
 * - [provesRealWorldIdentity] remains false by default because a valid signature or device
 *   credential does not automatically prove real-world human identity unless a separately
 *   verified identity policy establishes it.
 */
data class SenderAuthorizationDecision(
    val status: AuthorizationStatus,
    val resolvedCategory: SenderCategory,
    val requestedOperation: SecurityOperation,
    val responderPrivilegesGranted: Boolean = false,
    val provesRealWorldIdentity: Boolean = false,
    val failure: SecurityFailure? = null,
) {
    val isAuthorized: Boolean
        get() = status == AuthorizationStatus.AUTHORIZED

    init {
        if (resolvedCategory.isCitizenCategory || resolvedCategory == SenderCategory.UNKNOWN) {
            require(!responderPrivilegesGranted) {
                "$resolvedCategory cannot be granted responder privileges"
            }
            require(!provesRealWorldIdentity) {
                "$resolvedCategory cannot establish verified real-world identity"
            }
        }

        when (status) {
            AuthorizationStatus.AUTHORIZED -> {
                require(failure == null) {
                    "Authorized decision must not carry a failure"
                }
                require(resolvedCategory != SenderCategory.UNKNOWN) {
                    "Authorized decision cannot resolve to UNKNOWN sender category"
                }
                if (requestedOperation == SecurityOperation.RESPONDER_ONLY_OPERATION) {
                    require(resolvedCategory == SenderCategory.AUTHORIZED_RESPONDER) {
                        "Authorized RESPONDER_ONLY_OPERATION requires AUTHORIZED_RESPONDER, got $resolvedCategory"
                    }
                    require(responderPrivilegesGranted) {
                        "Authorized RESPONDER_ONLY_OPERATION requires responderPrivilegesGranted=true"
                    }
                }
                if (responderPrivilegesGranted) {
                    require(resolvedCategory == SenderCategory.AUTHORIZED_RESPONDER) {
                        "Only AUTHORIZED_RESPONDER may hold responder privileges"
                    }
                }
            }

            AuthorizationStatus.DENIED -> {
                require(!responderPrivilegesGranted) {
                    "Denied decision must not grant responder privileges"
                }
                require(!provesRealWorldIdentity) {
                    "Denied decision cannot claim verified real-world identity"
                }
                require(failure != null) {
                    "Denied decision requires a SecurityFailure"
                }
                require(
                    failure.category == SecurityFailureCategory.AUTHORIZATION ||
                        failure.category == SecurityFailureCategory.AUTHENTICATION,
                ) {
                    "Denied decision requires an AUTHORIZATION or AUTHENTICATION failure, got ${failure.category}"
                }
            }
        }
    }
}
