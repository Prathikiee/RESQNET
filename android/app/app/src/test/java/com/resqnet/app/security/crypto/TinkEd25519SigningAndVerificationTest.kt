package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.key.SigningPublicKey
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class TinkEd25519SigningAndVerificationTest {

    private val verifier = TinkEd25519SignatureVerifier()

    @Test
    fun rfc8032Section7TestVectorsSignAndVerifyDeterministically() = runBlocking {
        // RFC 8032 Section 7.1 TEST 1 (empty message)
        assertRfc8032Vector(
            secretHex = "9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60",
            publicHex = "d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a",
            messageHex = "",
            expectedSignatureHex = "e5564300c360ac729086e2cc806e828a84877f1eb8e5d974d873e06522490155" +
                "5fb8821590a33bacc61e39701cf9b46bd25bf5f0595bbe24655141438e7a100b",
        )

        // RFC 8032 Section 7.1 TEST 2 (1-byte message 0x72)
        assertRfc8032Vector(
            secretHex = "4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb",
            publicHex = "3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c",
            messageHex = "72",
            expectedSignatureHex = "92a009a9f0d4cab8720e820b5f642540a2b27b5416503f8fb3762223ebdb69da" +
                "085ac1e43e15996e458f3613d0f11d8c387b2eaeb4302aeeb00d291612bb0c00",
        )

        // RFC 8032 Section 7.1 TEST 3 (2-byte message 0xaf82)
        assertRfc8032Vector(
            secretHex = "c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7",
            publicHex = "fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025",
            messageHex = "af82",
            expectedSignatureHex = "6291d657deec24024827e69c3abe01a30ce548a284743a445e3680d7db5ac3ac" +
                "18ff9b538d16f290ae67f760984dc6594a7c15e9716ed28dc027beceea1ec40a",
        )
    }

    @Test
    fun verifyRejectsTamperedPayloadAndWrongPublicKey() = runBlocking {
        val keyPair1 = TinkEd25519Support.generateRawKeyPair()
        val keyPair2 = TinkEd25519Support.generateRawKeyPair()
        try {
            val payload = "RESQNET:SOS:V1:canon".encodeToByteArray()
            val sigBytes = TinkEd25519Support.signRaw(
                privateSeedBytes = keyPair1.privateSeedBytes,
                rawPublicKeyBytes = keyPair1.rawPublicKeyBytes,
                payload = payload,
            )
            val publicKey1 = SigningPublicKey(keyPair1.rawPublicKeyBytes)
            val publicKey2 = SigningPublicKey(keyPair2.rawPublicKeyBytes)
            val signature = SignatureBytes(sigBytes)

            val validResult = verifier.verify(publicKey1, payload, signature)
            assertEquals(SignatureVerificationStatus.VALID, validResult.status)
            assertNull(validResult.failure)
            assertEquals(publicKey1, validResult.signerPublicKey)

            val tamperedPayload = payload.copyOf().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
            val tamperedResult = verifier.verify(publicKey1, tamperedPayload, signature)
            assertEquals(SignatureVerificationStatus.INVALID, tamperedResult.status)
            assertTrue(tamperedResult.failure is AuthenticationFailure)
            assertEquals(SecurityFailureCategory.AUTHENTICATION, tamperedResult.failure?.category)
            assertEquals(SecurityFailureCode.INVALID_SIGNATURE, tamperedResult.failure?.code)

            val wrongKeyResult = verifier.verify(publicKey2, payload, signature)
            assertEquals(SignatureVerificationStatus.INVALID, wrongKeyResult.status)
            assertTrue(wrongKeyResult.failure is AuthenticationFailure)
            assertEquals(SecurityFailureCode.INVALID_SIGNATURE, wrongKeyResult.failure?.code)

            val mutatedSig = SignatureBytes(sigBytes.copyOf().apply { this[32] = (this[32].toInt() xor 0x80).toByte() })
            val badSigResult = verifier.verify(publicKey1, payload, mutatedSig)
            assertEquals(SignatureVerificationStatus.INVALID, badSigResult.status)
            assertEquals(SecurityFailureCode.INVALID_SIGNATURE, badSigResult.failure?.code)
        } finally {
            keyPair1.privateSeedBytes.fill(0)
            keyPair2.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun verifyRejectsMalformedSignatureLengthsAndTinkPrefixedInputs() = runBlocking {
        val keyPair = TinkEd25519Support.generateRawKeyPair()
        try {
            val payload = "RESQNET".encodeToByteArray()
            val sigBytes = TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, payload)
            val publicKey = SigningPublicKey(keyPair.rawPublicKeyBytes)

            // Short, long, and 5-byte Tink-prefixed (69-byte) signatures must all fail cleanly
            val tinkPrefixedSig = byteArrayOf(0x01, 0x11, 0x22, 0x33, 0x44) + sigBytes
            for (badSig in listOf(sigBytes.copyOf(63), sigBytes + byteArrayOf(0x00), tinkPrefixedSig)) {
                val res = verifier.verify(publicKey, payload, SignatureBytes(badSig))
                assertEquals(SignatureVerificationStatus.INVALID, res.status)
                assertTrue(res.failure is AuthenticationFailure)
                assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, res.failure?.code)
            }

            // SPKI 44-byte public key passed directly instead of raw 32-byte SigningPublicKey must fail cleanly
            val spkiBytes = (Ed25519PublicKeyCodec.encodeSpkiFromRaw(publicKey) as com.resqnet.app.security.failure.SecurityOutcome.Success).value
            val spkiResult = verifier.verify(SigningPublicKey(spkiBytes), payload, SignatureBytes(sigBytes))
            assertEquals(SignatureVerificationStatus.INVALID, spkiResult.status)
            assertNotNull(spkiResult.failure)
            assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, spkiResult.failure?.code)
        } finally {
            keyPair.privateSeedBytes.fill(0)
        }
    }

    private suspend fun assertRfc8032Vector(
        secretHex: String,
        publicHex: String,
        messageHex: String,
        expectedSignatureHex: String,
    ) {
        val secret = hexToBytes(secretHex)
        val publicBytes = hexToBytes(publicHex)
        val message = hexToBytes(messageHex)
        val expectedSignature = hexToBytes(expectedSignatureHex)

        val actualSignature = TinkEd25519Support.signRaw(
            privateSeedBytes = secret,
            rawPublicKeyBytes = publicBytes,
            payload = message,
        )
        assertArrayEquals(expectedSignature, actualSignature)

        val verificationResult = verifier.verify(
            publicKey = SigningPublicKey(publicBytes),
            canonicalPayload = message,
            signature = SignatureBytes(actualSignature),
        )
        assertEquals(SignatureVerificationStatus.VALID, verificationResult.status)
        assertNull(verificationResult.failure)
    }

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { index ->
            hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }
}
