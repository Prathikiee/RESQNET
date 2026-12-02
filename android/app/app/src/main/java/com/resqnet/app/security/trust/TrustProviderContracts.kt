package com.resqnet.app.security.trust

import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SigningPublicKey
import java.util.concurrent.ConcurrentHashMap

/**
 * Result state of validating offline authority credential evidence (DEC-01).
 */
enum class CredentialValidationStatus {
    VALID,
    MISSING,
    INVALID,
    EXPIRED,
    REVOKED,
}

/**
 * Strongly invariant outcome returned by a [ResponderCredentialValidator].
 * Validating credential evidence is completely separate from Ed25519 signature verification.
 */
data class CredentialValidationResult(
    val status: CredentialValidationStatus,
    val verifiedCategory: SenderCategory = SenderCategory.UNKNOWN,
    val responderPrivilegesGranted: Boolean = false,
    val provesRealWorldIdentity: Boolean = false,
    val failure: SecurityFailure? = null,
) {
    val isValid: Boolean
        get() = status == CredentialValidationStatus.VALID

    init {
        if (verifiedCategory.isCitizenCategory || verifiedCategory == SenderCategory.UNKNOWN) {
            require(!responderPrivilegesGranted) {
                "$verifiedCategory cannot hold responder privileges"
            }
            require(!provesRealWorldIdentity) {
                "$verifiedCategory cannot establish verified real-world identity"
            }
        }
        when (status) {
            CredentialValidationStatus.VALID -> {
                require(failure == null) { "Valid credential result must not carry a failure" }
                require(verifiedCategory != SenderCategory.UNKNOWN) {
                    "Valid credential result cannot resolve to UNKNOWN"
                }
                if (responderPrivilegesGranted) {
                    require(verifiedCategory == SenderCategory.AUTHORIZED_RESPONDER) {
                        "Only AUTHORIZED_RESPONDER may be granted responder privileges"
                    }
                }
            }

            CredentialValidationStatus.MISSING,
            CredentialValidationStatus.INVALID,
            CredentialValidationStatus.EXPIRED,
            CredentialValidationStatus.REVOKED,
            -> {
                require(!responderPrivilegesGranted) {
                    "Non-valid credential result cannot grant responder privileges"
                }
                require(!provesRealWorldIdentity) {
                    "Non-valid credential result cannot prove real-world identity"
                }
                require(failure != null) { "Non-valid credential result requires a SecurityFailure" }
                require(
                    failure.category == SecurityFailureCategory.AUTHORIZATION ||
                        failure.category == SecurityFailureCategory.AUTHENTICATION,
                ) {
                    "Credential failure must belong to AUTHORIZATION or AUTHENTICATION"
                }
            }
        }
    }
}

/**
 * DEC-01 extension point for validating offline responder/authority credential bytes.
 * Implementations must not grant responder privileges without an approved DEC-01 authority format.
 */
interface ResponderCredentialValidator {
    suspend fun validate(
        senderPublicKey: SigningPublicKey,
        rawCredentialEvidence: ByteArray?,
        requestedOperation: SecurityOperation,
    ): CredentialValidationResult
}

/**
 * Fail-closed placeholder validator used while DEC-01 credential formats, signing authorities,
 * and enrollment provisioning remain unresolved.
 */
class UnprovisionedResponderCredentialValidator : ResponderCredentialValidator {
    override suspend fun validate(
        senderPublicKey: SigningPublicKey,
        rawCredentialEvidence: ByteArray?,
        requestedOperation: SecurityOperation,
    ): CredentialValidationResult {
        if (rawCredentialEvidence == null || rawCredentialEvidence.isEmpty()) {
            return CredentialValidationResult(
                status = CredentialValidationStatus.MISSING,
                verifiedCategory = SenderCategory.UNKNOWN,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Offline responder credential evidence is missing",
                ),
            )
        }
        return CredentialValidationResult(
            status = CredentialValidationStatus.INVALID,
            verifiedCategory = SenderCategory.UNKNOWN,
            failure = AuthorizationFailure(
                code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                safeMessage = "Offline responder credential authority is not yet provisioned (DEC-01)",
            ),
        )
    }
}

/**
 * Local binding state associating an Ed25519 [SigningPublicKey] with a sender classification.
 */
enum class KeyBindingStatus {
    BOUND,
    UNBOUND,
    REVOKED,
}

data class SenderKeyBinding(
    val publicKey: SigningPublicKey,
    val boundCategory: SenderCategory,
    val responderPrivilegesPermitted: Boolean = false,
    val status: KeyBindingStatus = KeyBindingStatus.BOUND,
) {
    init {
        if (boundCategory.isCitizenCategory || boundCategory == SenderCategory.UNKNOWN) {
            require(!responderPrivilegesPermitted) {
                "$boundCategory binding cannot permit responder privileges"
            }
        }
        if (status != KeyBindingStatus.BOUND) {
            require(!responderPrivilegesPermitted) {
                "Unbound or revoked key binding cannot permit responder privileges"
            }
        }
    }
}

/**
 * Resolves locally known public-key-to-sender bindings without assuming TOFU or unapproved discovery rules.
 */
interface SenderPublicKeyBindingResolver {
    suspend fun resolveBinding(publicKey: SigningPublicKey): SecurityOutcome<SenderKeyBinding>
}

class InMemorySenderPublicKeyBindingResolver : SenderPublicKeyBindingResolver {
    private val bindings = ConcurrentHashMap<KeyDigest, SenderKeyBinding>()

    fun putBinding(binding: SenderKeyBinding) {
        bindings[KeyDigest.from(binding.publicKey)] = binding
    }

    fun markRevoked(publicKey: SigningPublicKey) {
        bindings.compute(KeyDigest.from(publicKey)) { _, existing ->
            SenderKeyBinding(
                publicKey = publicKey,
                boundCategory = existing?.boundCategory ?: SenderCategory.UNKNOWN,
                responderPrivilegesPermitted = false,
                status = KeyBindingStatus.REVOKED,
            )
        }
    }

    fun removeBinding(publicKey: SigningPublicKey) {
        bindings.remove(KeyDigest.from(publicKey))
    }

    override suspend fun resolveBinding(publicKey: SigningPublicKey): SecurityOutcome<SenderKeyBinding> {
        if (publicKey.sizeBytes != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Expected 32-byte Ed25519 public key for binding lookup",
                ),
            )
        }
        val binding = bindings[KeyDigest.from(publicKey)] ?: SenderKeyBinding(
            publicKey = publicKey,
            boundCategory = SenderCategory.UNKNOWN,
            responderPrivilegesPermitted = false,
            status = KeyBindingStatus.UNBOUND,
        )
        return SecurityOutcome.Success(binding)
    }
}

/**
 * Offline key revocation lookup status (DEC-05).
 */
enum class RevocationCheckStatus {
    NOT_REVOKED,
    REVOKED,
    STATUS_UNAVAILABLE,
}

data class RevocationCheckOutcome(
    val status: RevocationCheckStatus,
    val failure: AuthorizationFailure? = null,
) {
    init {
        when (status) {
            RevocationCheckStatus.NOT_REVOKED -> {
                require(failure == null) { "NOT_REVOKED outcome must not carry a failure" }
            }

            RevocationCheckStatus.REVOKED -> {
                require(failure != null && failure.code == SecurityFailureCode.CREDENTIAL_REVOKED) {
                    "REVOKED outcome requires AuthorizationFailure(CREDENTIAL_REVOKED)"
                }
            }

            RevocationCheckStatus.STATUS_UNAVAILABLE -> {
                require(failure != null && failure.category == SecurityFailureCategory.AUTHORIZATION) {
                    "STATUS_UNAVAILABLE outcome requires an AUTHORIZATION failure"
                }
            }
        }
    }
}

/**
 * Offline revocation readiness abstraction aligned with DEC-05 without assuming gossip protocol,
 * synchronization cadence, or authority signature formats.
 */
interface OfflineRevocationChecker {
    suspend fun checkPublicKeyRevocation(publicKey: SigningPublicKey): RevocationCheckOutcome
}

class InMemoryOfflineRevocationChecker(
    @Volatile var revocationStateAvailable: Boolean = true,
) : OfflineRevocationChecker {
    private val revokedKeys = ConcurrentHashMap.newKeySet<KeyDigest>()

    fun revokeKey(publicKey: SigningPublicKey) {
        revokedKeys.add(KeyDigest.from(publicKey))
    }

    fun clearRevocation(publicKey: SigningPublicKey) {
        revokedKeys.remove(KeyDigest.from(publicKey))
    }

    override suspend fun checkPublicKeyRevocation(publicKey: SigningPublicKey): RevocationCheckOutcome {
        if (!revocationStateAvailable) {
            return RevocationCheckOutcome(
                status = RevocationCheckStatus.STATUS_UNAVAILABLE,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Offline revocation state is unavailable",
                ),
            )
        }
        return if (KeyDigest.from(publicKey) in revokedKeys) {
            RevocationCheckOutcome(
                status = RevocationCheckStatus.REVOKED,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.CREDENTIAL_REVOKED,
                    safeMessage = "Sender public key has been revoked",
                ),
            )
        } else {
            RevocationCheckOutcome(status = RevocationCheckStatus.NOT_REVOKED)
        }
    }
}

internal data class KeyDigest(private val bytes: ByteArray) {
    override fun equals(other: Any?): Boolean =
        this === other || (other is KeyDigest && bytes.contentEquals(other.bytes))

    override fun hashCode(): Int = bytes.contentHashCode()

    companion object {
        fun from(publicKey: SigningPublicKey): KeyDigest = KeyDigest(publicKey.toByteArray())
    }
}
