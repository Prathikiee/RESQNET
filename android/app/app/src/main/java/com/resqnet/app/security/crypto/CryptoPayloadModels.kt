package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.SigningPublicKey

/**
 * Immutable wrapper for raw digital signature bytes.
 */
class SignatureBytes(bytes: ByteArray) {
    private val encoded: ByteArray = bytes.copyOf()

    val sizeBytes: Int
        get() = encoded.size

    init {
        require(encoded.isNotEmpty()) { "SignatureBytes must not be empty" }
    }

    fun toByteArray(): ByteArray = encoded.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (other is SignatureBytes && encoded.contentEquals(other.encoded))

    override fun hashCode(): Int = encoded.contentHashCode()

    override fun toString(): String = "SignatureBytes(sizeBytes=${encoded.size})"
}

/**
 * Represents purely cryptographic signature validity, intentionally separate from
 * sender identity verification or authorization.
 */
enum class SignatureVerificationStatus {
    VALID,
    INVALID,
}

/**
 * Outcome of verifying a digital signature over canonical message bytes.
 * A [SignatureVerificationStatus.VALID] result proves key possession and message integrity only;
 * it does not grant responder privileges or prove real-world identity.
 */
data class SignatureVerificationResult(
    val status: SignatureVerificationStatus,
    val signerPublicKey: SigningPublicKey,
    val failure: SecurityFailure? = null,
) {
    val isCryptographicallyValid: Boolean
        get() = status == SignatureVerificationStatus.VALID

    init {
        when (status) {
            SignatureVerificationStatus.VALID -> {
                require(failure == null) { "Valid signature verification must not carry a failure" }
            }

            SignatureVerificationStatus.INVALID -> {
                require(failure != null) { "Invalid signature verification requires a failure" }
                require(failure.category == SecurityFailureCategory.AUTHENTICATION) {
                    "Invalid signature verification requires an AUTHENTICATION failure, got ${failure.category}"
                }
            }
        }
    }
}

/**
 * Immutable plaintext wrapper whose [toString] redacts confidential content.
 */
class PlaintextPayload(bytes: ByteArray) {
    private val raw: ByteArray = bytes.copyOf()

    val sizeBytes: Int
        get() = raw.size

    init {
        require(raw.isNotEmpty()) { "PlaintextPayload must not be empty" }
    }

    fun toByteArray(): ByteArray = raw.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (other is PlaintextPayload && raw.contentEquals(other.raw))

    override fun hashCode(): Int = raw.contentHashCode()

    override fun toString(): String = "PlaintextPayload(sizeBytes=${raw.size})"
}

/**
 * Immutable Additional Authenticated Data (AAD) bound to an authenticated ciphertext.
 */
class AssociatedData(bytes: ByteArray) {
    private val raw: ByteArray = bytes.copyOf()

    val sizeBytes: Int
        get() = raw.size

    init {
        require(raw.isNotEmpty()) { "AssociatedData must not be empty" }
    }

    fun toByteArray(): ByteArray = raw.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (other is AssociatedData && raw.contentEquals(other.raw))

    override fun hashCode(): Int = raw.contentHashCode()

    override fun toString(): String = "AssociatedData(sizeBytes=${raw.size})"
}

/**
 * Immutable representation of an encrypted payload supporting both explicit-nonce AEAD
 * layouts and self-contained hybrid encryption (e.g., HPKE) layouts without fixing wire framing prematurely.
 */
class EncryptedPayload(
    ciphertext: ByteArray,
    nonce: ByteArray? = null,
    authenticationTag: ByteArray? = null,
    val recipientKeyId: KeyId? = null,
) {
    private val encodedCiphertext: ByteArray = ciphertext.copyOf()
    private val encodedNonce: ByteArray? = nonce?.copyOf()
    private val encodedTag: ByteArray? = authenticationTag?.copyOf()

    val ciphertextSizeBytes: Int
        get() = encodedCiphertext.size

    init {
        require(encodedCiphertext.isNotEmpty()) { "EncryptedPayload ciphertext must not be empty" }
        encodedNonce?.let {
            require(it.isNotEmpty()) { "EncryptedPayload nonce must not be empty when provided" }
        }
        encodedTag?.let {
            require(it.isNotEmpty()) {
                "EncryptedPayload authenticationTag must not be empty when provided"
            }
        }
    }

    fun ciphertextBytes(): ByteArray = encodedCiphertext.copyOf()

    fun nonceBytes(): ByteArray? = encodedNonce?.copyOf()

    fun authenticationTagBytes(): ByteArray? = encodedTag?.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is EncryptedPayload &&
                encodedCiphertext.contentEquals(other.encodedCiphertext) &&
                nullableBytesEqual(encodedNonce, other.encodedNonce) &&
                nullableBytesEqual(encodedTag, other.encodedTag) &&
                recipientKeyId == other.recipientKeyId
            )

    override fun hashCode(): Int {
        var result = encodedCiphertext.contentHashCode()
        result = 31 * result + (encodedNonce?.contentHashCode() ?: 0)
        result = 31 * result + (encodedTag?.contentHashCode() ?: 0)
        result = 31 * result + (recipientKeyId?.hashCode() ?: 0)
        return result
    }

    override fun toString(): String =
        "EncryptedPayload(ciphertextBytes=${encodedCiphertext.size}, hasNonce=${encodedNonce != null}, hasTag=${encodedTag != null}, recipientKeyId=$recipientKeyId)"

    private fun nullableBytesEqual(a: ByteArray?, b: ByteArray?): Boolean = when {
        a == null && b == null -> true
        a != null && b != null -> a.contentEquals(b)
        else -> false
    }
}
