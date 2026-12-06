package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SigningPublicKey
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class Ed25519PublicKeyCodecTest {

    private val expectedPrefix = byteArrayOf(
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

    @Test
    fun roundTripBetweenRaw32AndSpki44Succeeds() {
        val raw = ByteArray(32) { index -> (index + 1).toByte() }
        val publicKey = SigningPublicKey(raw)

        val encodeOutcome = Ed25519PublicKeyCodec.encodeSpkiFromRaw(publicKey)
        assertTrue(encodeOutcome is SecurityOutcome.Success)
        val spki = (encodeOutcome as SecurityOutcome.Success).value
        assertEquals(44, spki.size)
        assertArrayEquals(expectedPrefix, spki.copyOfRange(0, 12))
        assertArrayEquals(raw, spki.copyOfRange(12, 44))

        val decodeOutcome = Ed25519PublicKeyCodec.extractRawFromSpki(spki)
        assertTrue(decodeOutcome is SecurityOutcome.Success)
        val decoded = (decodeOutcome as SecurityOutcome.Success).value
        assertEquals(publicKey, decoded)
        assertArrayEquals(raw, decoded.toByteArray())
    }

    @Test
    fun extractRawFromSpkiRejectsTruncatedAndOversizedInputs() {
        val valid = (Ed25519PublicKeyCodec.encodeSpkiFromRaw(SigningPublicKey(ByteArray(32) { 0x42 })) as SecurityOutcome.Success).value

        for (badLength in listOf(0, 12, 32, 43, 45, 64)) {
            val candidate = if (badLength <= valid.size) {
                valid.copyOf(badLength)
            } else {
                valid + ByteArray(badLength - valid.size)
            }
            val outcome = Ed25519PublicKeyCodec.extractRawFromSpki(candidate)
            assertTrue("Expected failure for length $badLength", outcome is SecurityOutcome.Failure)
            val failure = (outcome as SecurityOutcome.Failure).failure
            assertTrue(failure is AuthenticationFailure)
            assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, failure.code)
        }
    }

    @Test
    fun extractRawFromSpkiRejectsWrongOidOrCorruptedHeaderBytes() {
        val valid = (Ed25519PublicKeyCodec.encodeSpkiFromRaw(SigningPublicKey(ByteArray(32) { 0x11 })) as SecurityOutcome.Success).value

        // Mutate OID from Ed25519 (0x70 = 112) to X25519 (0x6E = 110)
        val x25519Spki = valid.copyOf().apply { this[8] = 0x6E }
        val x25519Outcome = Ed25519PublicKeyCodec.extractRawFromSpki(x25519Spki)
        assertTrue(x25519Outcome is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (x25519Outcome as SecurityOutcome.Failure).failure.code)

        // Flip every byte of the 12-byte header one at a time
        for (index in 0 until 12) {
            val mutated = valid.copyOf().apply { this[index] = (this[index].toInt() xor 0x01).toByte() }
            val outcome = Ed25519PublicKeyCodec.extractRawFromSpki(mutated)
            assertTrue("Expected failure mutating header index $index", outcome is SecurityOutcome.Failure)
            assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (outcome as SecurityOutcome.Failure).failure.code)
        }
    }

    @Test
    fun validateRawAndEncodeRejectNon32BytePublicKeys() {
        for (badSize in listOf(1, 31, 33, 44, 64)) {
            val badKey = SigningPublicKey(ByteArray(badSize) { 0x22 })
            val rawOutcome = Ed25519PublicKeyCodec.extractValidatedRawBytes(badKey)
            val encodeOutcome = Ed25519PublicKeyCodec.encodeSpkiFromRaw(badKey)

            assertTrue(rawOutcome is SecurityOutcome.Failure)
            assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (rawOutcome as SecurityOutcome.Failure).failure.code)
            assertTrue(encodeOutcome is SecurityOutcome.Failure)
            assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (encodeOutcome as SecurityOutcome.Failure).failure.code)
        }
    }

    @Test
    fun extractRawFromSpkiDetailedAcceptsNullParameterVariantAndDistinguishesWrongOidVsMalformedDer() {
        val raw = ByteArray(32) { (it + 7).toByte() }
        val expected = SigningPublicKey(raw)

        // Variant A: RFC 8410 standard 44-byte SPKI (absent parameters)
        val standardSpki = (Ed25519PublicKeyCodec.encodeSpkiFromRaw(expected) as SecurityOutcome.Success).value
        val standardDetailed = Ed25519PublicKeyCodec.extractRawFromSpkiDetailed(standardSpki)
        assertTrue(standardDetailed is SpkiParseOutcome.Valid)
        assertEquals(expected, (standardDetailed as SpkiParseOutcome.Valid).publicKey)

        // Variant B: Valid ASN.1 DER Ed25519 SPKI with explicit ASN.1 NULL (05 00) parameters
        val spkiWithNullParam = byteArrayOf(
            0x30, 0x2C,
            0x30, 0x07,
            0x06, 0x03, 0x2B, 0x65, 0x70,
            0x05, 0x00,
            0x03, 0x21, 0x00,
        ) + raw
        val nullParamDetailed = Ed25519PublicKeyCodec.extractRawFromSpkiDetailed(spkiWithNullParam)
        assertTrue(nullParamDetailed is SpkiParseOutcome.Valid)
        assertEquals(expected, (nullParamDetailed as SpkiParseOutcome.Valid).publicKey)
        assertEquals(SecurityOutcome.Success(expected), Ed25519PublicKeyCodec.extractRawFromSpki(spkiWithNullParam))

        // Variant C: Valid SPKI structure with wrong algorithm OID (e.g., X25519 OID 1.3.101.110)
        val wrongOidSpki = standardSpki.copyOf().apply { this[8] = 0x6E }
        assertTrue(Ed25519PublicKeyCodec.extractRawFromSpkiDetailed(wrongOidSpki) is SpkiParseOutcome.UnsupportedAlgorithmOid)

        // Variant D: Malformed ASN.1 DER (trailing byte or non-zero unused bits in BIT STRING)
        val nonZeroUnusedBits = standardSpki.copyOf().apply { this[11] = 0x01 }
        assertTrue(Ed25519PublicKeyCodec.extractRawFromSpkiDetailed(nonZeroUnusedBits) is SpkiParseOutcome.MalformedDer)
        val trailingByte = standardSpki + byteArrayOf(0x00)
        assertTrue(Ed25519PublicKeyCodec.extractRawFromSpkiDetailed(trailingByte) is SpkiParseOutcome.MalformedDer)
    }
}
