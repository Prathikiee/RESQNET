package com.resqnet.app.security.crypto

/**
 * Symmetric cipher identifier for per-payload AES-256-GCM authenticated encryption.
 */
enum class SymmetricPayloadAlgorithm {
    AES_256_GCM_NO_PREFIX,
}

/**
 * Security-specific authenticated encryption output binding a 96-bit GCM nonce,
 * ciphertext bytes, 128-bit authentication tag, and non-secret algorithm/version metadata.
 *
 * Kept intentionally independent of unresolved wire envelope formats (DEC-03) and
 * recipient key-distribution formats (DEC-02). Never stores DEK bytes.
 *
 * Note: Unlike Phase 1 [EncryptedPayload], [ciphertextBytes] may be empty (0 bytes) so
 * empty payloads remain supported cleanly. Input validation is enforced by
 * [TinkAesGcmPayloadCipher] so malformed instances produce sanitized [com.resqnet.app.security.failure.SecurityOutcome.Failure]
 * results rather than raw constructor exceptions.
 */
class AesGcmSealedPayload(
    nonce: ByteArray,
    ciphertext: ByteArray,
    authenticationTag: ByteArray,
    val algorithm: SymmetricPayloadAlgorithm = SymmetricPayloadAlgorithm.AES_256_GCM_NO_PREFIX,
    val formatVersion: Int = CURRENT_FORMAT_VERSION,
) {
    private val encodedNonce: ByteArray = nonce.copyOf()
    private val encodedCiphertext: ByteArray = ciphertext.copyOf()
    private val encodedTag: ByteArray = authenticationTag.copyOf()

    val nonceSizeBytes: Int
        get() = encodedNonce.size

    val ciphertextSizeBytes: Int
        get() = encodedCiphertext.size

    val tagSizeBytes: Int
        get() = encodedTag.size

    fun nonceBytes(): ByteArray = encodedNonce.copyOf()

    fun ciphertextBytes(): ByteArray = encodedCiphertext.copyOf()

    fun authenticationTagBytes(): ByteArray = encodedTag.copyOf()

    fun ciphertextWithTagBytes(): ByteArray {
        val combined = ByteArray(encodedCiphertext.size + encodedTag.size)
        encodedCiphertext.copyInto(combined, destinationOffset = 0)
        encodedTag.copyInto(combined, destinationOffset = encodedCiphertext.size)
        return combined
    }

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is AesGcmSealedPayload &&
                encodedNonce.contentEquals(other.encodedNonce) &&
                encodedCiphertext.contentEquals(other.encodedCiphertext) &&
                encodedTag.contentEquals(other.encodedTag) &&
                algorithm == other.algorithm &&
                formatVersion == other.formatVersion
            )

    override fun hashCode(): Int {
        var result = encodedNonce.contentHashCode()
        result = 31 * result + encodedCiphertext.contentHashCode()
        result = 31 * result + encodedTag.contentHashCode()
        result = 31 * result + algorithm.hashCode()
        result = 31 * result + formatVersion
        return result
    }

    override fun toString(): String =
        "AesGcmSealedPayload(algorithm=$algorithm, formatVersion=$formatVersion, " +
            "nonceBytes=${encodedNonce.size}, ciphertextBytes=${encodedCiphertext.size}, " +
            "tagBytes=${encodedTag.size})"

    companion object {
        const val CURRENT_FORMAT_VERSION: Int = 1
    }
}
