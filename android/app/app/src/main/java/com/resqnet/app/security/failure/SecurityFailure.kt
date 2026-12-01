package com.resqnet.app.security.failure

import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.trust.SenderCategory

/**
 * High-level classification distinguishing cryptographic authentication failures,
 * trust-policy authorization failures, key lifecycle errors, replay/freshness rejections,
 * and low-level cryptographic execution errors.
 */
enum class SecurityFailureCategory {
    AUTHENTICATION,
    AUTHORIZATION,
    KEY_MANAGEMENT,
    REPLAY_OR_FRESHNESS,
    CRYPTOGRAPHIC_OPERATION,
}

/**
 * Safe, machine-readable failure codes that never expose key bytes, tokens,
 * or confidential payload contents.
 */
enum class SecurityFailureCode(val category: SecurityFailureCategory) {
    INVALID_SIGNATURE(SecurityFailureCategory.AUTHENTICATION),
    AUTHENTICATION_TAG_MISMATCH(SecurityFailureCategory.AUTHENTICATION),
    MALFORMED_CRYPTOGRAPHIC_INPUT(SecurityFailureCategory.AUTHENTICATION),
    UNAUTHORIZED_SENDER(SecurityFailureCategory.AUTHORIZATION),
    INSUFFICIENT_PRIVILEGE(SecurityFailureCategory.AUTHORIZATION),
    CREDENTIAL_EXPIRED(SecurityFailureCategory.AUTHORIZATION),
    CREDENTIAL_REVOKED(SecurityFailureCategory.AUTHORIZATION),
    KEY_NOT_FOUND(SecurityFailureCategory.KEY_MANAGEMENT),
    KEY_PURPOSE_MISMATCH(SecurityFailureCategory.KEY_MANAGEMENT),
    KEY_PROTECTION_UNAVAILABLE(SecurityFailureCategory.KEY_MANAGEMENT),
    REPLAY_DETECTED(SecurityFailureCategory.REPLAY_OR_FRESHNESS),
    MESSAGE_EXPIRED(SecurityFailureCategory.REPLAY_OR_FRESHNESS),
    ENCRYPTION_FAILED(SecurityFailureCategory.CRYPTOGRAPHIC_OPERATION),
    DECRYPTION_FAILED(SecurityFailureCategory.CRYPTOGRAPHIC_OPERATION),
    SIGNING_FAILED(SecurityFailureCategory.CRYPTOGRAPHIC_OPERATION),
    UNSUPPORTED_OPERATION(SecurityFailureCategory.CRYPTOGRAPHIC_OPERATION),
}

/**
 * Redacted representation of a security failure safe for audit logging and subsystem boundaries.
 * Implementations must never carry secret key material, raw private bytes, or plaintext payloads.
 */
sealed interface SecurityFailure {
    val category: SecurityFailureCategory
    val code: SecurityFailureCode
    val safeMessage: String
}

data class AuthenticationFailure(
    override val code: SecurityFailureCode,
    override val safeMessage: String,
) : SecurityFailure {
    override val category: SecurityFailureCategory = SecurityFailureCategory.AUTHENTICATION

    init {
        require(code.category == SecurityFailureCategory.AUTHENTICATION) {
            "AuthenticationFailure requires an AUTHENTICATION failure code, got $code"
        }
        require(safeMessage.isNotBlank()) { "safeMessage must not be blank" }
    }
}

data class AuthorizationFailure(
    override val code: SecurityFailureCode,
    override val safeMessage: String,
    val senderCategory: SenderCategory? = null,
) : SecurityFailure {
    override val category: SecurityFailureCategory = SecurityFailureCategory.AUTHORIZATION

    init {
        require(code.category == SecurityFailureCategory.AUTHORIZATION) {
            "AuthorizationFailure requires an AUTHORIZATION failure code, got $code"
        }
        require(safeMessage.isNotBlank()) { "safeMessage must not be blank" }
    }
}

data class KeyManagementFailure(
    override val code: SecurityFailureCode,
    override val safeMessage: String,
    val keyAlias: KeyAlias? = null,
    val keyRole: KeyRole? = null,
) : SecurityFailure {
    override val category: SecurityFailureCategory = SecurityFailureCategory.KEY_MANAGEMENT

    init {
        require(code.category == SecurityFailureCategory.KEY_MANAGEMENT) {
            "KeyManagementFailure requires a KEY_MANAGEMENT failure code, got $code"
        }
        require(safeMessage.isNotBlank()) { "safeMessage must not be blank" }
    }
}

data class ReplayFailure(
    override val code: SecurityFailureCode,
    override val safeMessage: String,
) : SecurityFailure {
    override val category: SecurityFailureCategory = SecurityFailureCategory.REPLAY_OR_FRESHNESS

    init {
        require(code.category == SecurityFailureCategory.REPLAY_OR_FRESHNESS) {
            "ReplayFailure requires a REPLAY_OR_FRESHNESS failure code, got $code"
        }
        require(safeMessage.isNotBlank()) { "safeMessage must not be blank" }
    }
}

data class CryptographicOperationFailure(
    override val code: SecurityFailureCode,
    override val safeMessage: String,
) : SecurityFailure {
    override val category: SecurityFailureCategory = SecurityFailureCategory.CRYPTOGRAPHIC_OPERATION

    init {
        require(code.category == SecurityFailureCategory.CRYPTOGRAPHIC_OPERATION) {
            "CryptographicOperationFailure requires a CRYPTOGRAPHIC_OPERATION failure code, got $code"
        }
        require(safeMessage.isNotBlank()) { "safeMessage must not be blank" }
    }
}

/**
 * Explicit outcome wrapper for security operations so callers must handle failures
 * without relying on raw cryptographic exceptions.
 */
sealed interface SecurityOutcome<out T> {
    data class Success<out T>(val value: T) : SecurityOutcome<T>
    data class Failure(val failure: SecurityFailure) : SecurityOutcome<Nothing>
}
