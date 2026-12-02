package com.resqnet.app.security.crypto

/**
 * RFC 9180 HPKE cipher-suite identifier supported by RESQNET Phase 3B.
 */
enum class HpkeCipherSuite {
    DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_NO_PREFIX,
}

/**
 * Immutable holder for an HPKE-encapsulated DEK (`enc || encrypted_dek_with_tag`).
 * Never contains plaintext DEKs, recipient identifiers (DEC-02), or wire packet headers (DEC-03).
 *
 * Parameter validation is performed cleanly in [TinkHpkeDekCipher.decapsulateDek] so malformed
 * instances map to sanitized [com.resqnet.app.security.failure.SecurityOutcome.Failure] values.
 */
class HpkeEncapsulatedDek(
    encapsulatedBytes: ByteArray,
    val suite: HpkeCipherSuite = HpkeCipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_NO_PREFIX,
    val formatVersion: Int = CURRENT_FORMAT_VERSION,
) {
    private val encoded: ByteArray = encapsulatedBytes.copyOf()

    val sizeBytes: Int
        get() = encoded.size

    fun toByteArray(): ByteArray = encoded.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is HpkeEncapsulatedDek &&
                encoded.contentEquals(other.encoded) &&
                suite == other.suite &&
                formatVersion == other.formatVersion
            )

    override fun hashCode(): Int {
        var result = encoded.contentHashCode()
        result = 31 * result + suite.hashCode()
        result = 31 * result + formatVersion
        return result
    }

    override fun toString(): String =
        "HpkeEncapsulatedDek(suite=$suite, formatVersion=$formatVersion, sizeBytes=${encoded.size})"

    companion object {
        const val CURRENT_FORMAT_VERSION: Int = 1
    }
}
