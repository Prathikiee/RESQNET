package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SigningPublicKey

sealed interface SpkiParseOutcome {
    data class Valid(val publicKey: SigningPublicKey) : SpkiParseOutcome
    data class UnsupportedAlgorithmOid(val safeMessage: String) : SpkiParseOutcome
    data class MalformedDer(val safeMessage: String) : SpkiParseOutcome
}

/**
 * Strict interoperability codec between canonical 32-byte raw Ed25519 public keys
 * (used by Google Tink `NO_PREFIX` / RFC 8032 / wire identities) and X.509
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

    // RFC 8410 id-Ed25519 OID 1.3.101.112
    private val ED25519_OID_VALUE_BYTES: ByteArray = byteArrayOf(0x2B, 0x65, 0x70)

    private const val DER_TAG_SEQUENCE = 0x30
    private const val DER_TAG_OID = 0x06
    private const val DER_TAG_NULL = 0x05
    private const val DER_TAG_BIT_STRING = 0x03
    private const val MAX_SPKI_BYTES = 1024

    /**
     * Parses X.509 `SubjectPublicKeyInfo` DER strictly while allowing optional explicit ASN.1 NULL
     * algorithm parameters if emitted by an OEM Keystore/KeyMint provider, and distinguishes
     * non-Ed25519 algorithm OIDs ([SpkiParseOutcome.UnsupportedAlgorithmOid]) from malformed DER
     * structures ([SpkiParseOutcome.MalformedDer]).
     */
    fun extractRawFromSpkiDetailed(spkiEncoded: ByteArray): SpkiParseOutcome {
        if (spkiEncoded.isEmpty() || spkiEncoded.size > MAX_SPKI_BYTES) {
            return SpkiParseOutcome.MalformedDer(
                "Ed25519 SPKI public key size (${spkiEncoded.size} bytes) is invalid",
            )
        }

        val root = readDerTlv(spkiEncoded, offset = 0, limit = spkiEncoded.size, expectedTag = DER_TAG_SEQUENCE)
            ?: return SpkiParseOutcome.MalformedDer("Invalid outer SubjectPublicKeyInfo DER SEQUENCE")
        if (root.nextOffset != spkiEncoded.size) {
            return SpkiParseOutcome.MalformedDer("Unexpected trailing bytes after SubjectPublicKeyInfo DER SEQUENCE")
        }

        val algId = readDerTlv(
            spkiEncoded,
            offset = root.valueStart,
            limit = root.valueEnd,
            expectedTag = DER_TAG_SEQUENCE,
        ) ?: return SpkiParseOutcome.MalformedDer("Invalid AlgorithmIdentifier DER SEQUENCE in SPKI")

        val oidTlv = readDerTlv(
            spkiEncoded,
            offset = algId.valueStart,
            limit = algId.valueEnd,
            expectedTag = DER_TAG_OID,
        ) ?: return SpkiParseOutcome.MalformedDer("Missing AlgorithmIdentifier OID in SPKI")
        if (oidTlv.valueLength == 0) {
            return SpkiParseOutcome.MalformedDer("Empty AlgorithmIdentifier OID in SPKI")
        }
        val oidBytes = spkiEncoded.copyOfRange(oidTlv.valueStart, oidTlv.valueEnd)

        if (!oidBytes.contentEquals(ED25519_OID_VALUE_BYTES)) {
            // Confirm remaining SPKI has valid BIT STRING structure before classifying as wrong algorithm OID.
            val bitString = readDerTlv(
                spkiEncoded,
                offset = algId.nextOffset,
                limit = root.valueEnd,
                expectedTag = DER_TAG_BIT_STRING,
            )
            return if (bitString != null && bitString.nextOffset == root.valueEnd && bitString.valueLength >= 1) {
                SpkiParseOutcome.UnsupportedAlgorithmOid(
                    "SPKI AlgorithmIdentifier OID is not Ed25519 (1.3.101.112)",
                )
            } else {
                SpkiParseOutcome.MalformedDer("Malformed SPKI BIT STRING with unrecognized algorithm OID")
            }
        }

        // Ed25519 AlgorithmIdentifier allows absent parameters (RFC 8410) or an explicit ASN.1 NULL (05 00).
        if (oidTlv.nextOffset != algId.valueEnd) {
            val nullParam = readDerTlv(
                spkiEncoded,
                offset = oidTlv.nextOffset,
                limit = algId.valueEnd,
                expectedTag = DER_TAG_NULL,
            ) ?: return SpkiParseOutcome.MalformedDer("Unsupported AlgorithmIdentifier parameters for Ed25519")
            if (nullParam.valueLength != 0 || nullParam.nextOffset != algId.valueEnd) {
                return SpkiParseOutcome.MalformedDer("Non-canonical AlgorithmIdentifier parameters for Ed25519")
            }
        }

        val bitString = readDerTlv(
            spkiEncoded,
            offset = algId.nextOffset,
            limit = root.valueEnd,
            expectedTag = DER_TAG_BIT_STRING,
        ) ?: return SpkiParseOutcome.MalformedDer("Missing subjectPublicKey BIT STRING in Ed25519 SPKI")
        if (bitString.nextOffset != root.valueEnd) {
            return SpkiParseOutcome.MalformedDer("Unexpected trailing fields after subjectPublicKey BIT STRING")
        }
        if (bitString.valueLength != RAW_PUBLIC_KEY_SIZE_BYTES + 1) {
            return SpkiParseOutcome.MalformedDer(
                "Expected ${RAW_PUBLIC_KEY_SIZE_BYTES + 1}-byte Ed25519 BIT STRING payload, got ${bitString.valueLength} bytes",
            )
        }
        val unusedBits = spkiEncoded[bitString.valueStart].toInt() and 0xFF
        if (unusedBits != 0) {
            return SpkiParseOutcome.MalformedDer("Invalid unused-bit count ($unusedBits) in Ed25519 SPKI BIT STRING")
        }

        val raw = spkiEncoded.copyOfRange(bitString.valueStart + 1, bitString.valueEnd)
        return SpkiParseOutcome.Valid(SigningPublicKey(raw))
    }

    /**
     * Validates an X.509 SPKI DER encoding for Ed25519 and extracts the 32-byte raw public key.
     * Rejects any length mismatch, non-Ed25519 OID, or malformed DER header.
     */
    fun extractRawFromSpki(spkiEncoded: ByteArray): SecurityOutcome<SigningPublicKey> =
        when (val detailed = extractRawFromSpkiDetailed(spkiEncoded)) {
            is SpkiParseOutcome.Valid -> SecurityOutcome.Success(detailed.publicKey)
            is SpkiParseOutcome.UnsupportedAlgorithmOid -> SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = detailed.safeMessage,
                ),
            )
            is SpkiParseOutcome.MalformedDer -> SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = detailed.safeMessage,
                ),
            )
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

    private data class DerTlv(
        val valueStart: Int,
        val valueEnd: Int,
    ) {
        val valueLength: Int get() = valueEnd - valueStart
        val nextOffset: Int get() = valueEnd
    }

    private fun readDerTlv(
        bytes: ByteArray,
        offset: Int,
        limit: Int,
        expectedTag: Int,
    ): DerTlv? {
        if (offset < 0 || limit > bytes.size || offset + 2 > limit) {
            return null
        }
        val tag = bytes[offset].toInt() and 0xFF
        if (tag != expectedTag) {
            return null
        }
        var cursor = offset + 1
        val firstLen = bytes[cursor++].toInt() and 0xFF
        val length = if ((firstLen and 0x80) == 0) {
            firstLen
        } else {
            val numOctets = firstLen and 0x7F
            if (numOctets == 0 || numOctets > 3 || cursor + numOctets > limit) {
                return null
            }
            if ((bytes[cursor].toInt() and 0xFF) == 0) {
                // Non-minimal DER length encoding
                return null
            }
            var acc = 0
            repeat(numOctets) {
                acc = (acc shl 8) or (bytes[cursor++].toInt() and 0xFF)
            }
            if (acc < 128) {
                // Length < 128 must use short form in strict DER
                return null
            }
            acc
        }
        if (length < 0 || cursor > limit - length) {
            return null
        }
        return DerTlv(valueStart = cursor, valueEnd = cursor + length)
    }
}
