package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SigningPublicKey

/**
 * Strict interoperability codec between canonical 32-byte raw Ed25519 public keys
 * (used by Google Tink `NO_PREFIX` / RFC 8032 / wire identities) and 44-byte X.509
 * `SubjectPublicKeyInfo` (SPKI) DER encodings produced by Android Keystore on API 33+.
 */
object Ed25519PublicKeyCodec {
    const val RAW_PUBLIC_KEY_SIZE_BYTES: Int = 32
    const val ED25519_SEED_SIZE_BYTES: Int = 32
    const val ED25519_SIGNATURE_SIZE_BYTES: Int = 64
    const val SPKI_HEADER_SIZE_BYTES: Int = 12
    const val SPKI_PUBLIC_KEY_SIZE_BYTES: Int = SPKI_HEADER_SIZE_BYTES + RAW_PUBLIC_KEY_SIZE_BYTES

    /**
     * RFC 8410 ASN.1 DER SubjectPublicKeyInfo header for Ed25519 (OID 1.3.101.112):
     * SEQUENCE (42) { SEQUENCE (5) { OID 1.3.101.112 } BIT STRING (33, 0 unused bits) }
     */
    private val ED25519_SPKI_PREFIX: ByteArray = byteArrayOf(
        0x30,
        0x2A,
        0x30,
        0x05,
        0x06,
        0x03,
        0x2B,
        0x65,
        0x70,
        0x03,
        0x21,
        0x00,
    )

    /**
     * Validates a 44-byte X.509 SPKI DER encoding for Ed25519 and extracts the 32-byte raw public key.
     * Rejects any length mismatch, non-Ed25519 OID, or malformed DER header.
     */
    fun extractRawFromSpki(spkiEncoded: ByteArray): SecurityOutcome<SigningPublicKey> {
        if (spkiEncoded.size != SPKI_PUBLIC_KEY_SIZE_BYTES) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Expected $SPKI_PUBLIC_KEY_SIZE_BYTES-byte Ed25519 SPKI public key, got ${spkiEncoded.size} bytes",
                ),
            )
        }
        for (index in ED25519_SPKI_PREFIX.indices) {
            if (spkiEncoded[index] != ED25519_SPKI_PREFIX[index]) {
                return SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                        safeMessage = "Invalid Ed25519 X.509 SPKI header",
                    ),
                )
            }
        }
        val raw = spkiEncoded.copyOfRange(SPKI_HEADER_SIZE_BYTES, SPKI_PUBLIC_KEY_SIZE_BYTES)
        return SecurityOutcome.Success(SigningPublicKey(raw))
    }

    /**
     * Validates a 32-byte raw [SigningPublicKey] and returns a fresh defensive copy of its raw bytes.
     */
    fun extractValidatedRawBytes(publicKey: SigningPublicKey): SecurityOutcome<ByteArray> {
        val raw = publicKey.toByteArray()
        if (raw.size != RAW_PUBLIC_KEY_SIZE_BYTES) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Expected $RAW_PUBLIC_KEY_SIZE_BYTES-byte raw Ed25519 public key, got ${raw.size} bytes",
                ),
            )
        }
        return SecurityOutcome.Success(raw)
    }

    /**
     * Wraps a validated 32-byte raw [SigningPublicKey] into a 44-byte RFC 8410 X.509 SPKI encoding.
     */
    fun encodeSpkiFromRaw(publicKey: SigningPublicKey): SecurityOutcome<ByteArray> {
        return when (val rawOutcome = extractValidatedRawBytes(publicKey)) {
            is SecurityOutcome.Failure -> rawOutcome
            is SecurityOutcome.Success -> {
                val spki = ByteArray(SPKI_PUBLIC_KEY_SIZE_BYTES)
                ED25519_SPKI_PREFIX.copyInto(spki, destinationOffset = 0)
                rawOutcome.value.copyInto(spki, destinationOffset = SPKI_HEADER_SIZE_BYTES)
                SecurityOutcome.Success(spki)
            }
        }
    }
}
