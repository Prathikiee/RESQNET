package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.SigningPublicKey
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class CryptoPayloadModelsTest {

    @Test
    fun signatureVerificationResult_validDoesNotImplyAuthorizationAndRejectsFailures() {
        val pubKey = SigningPublicKey(ByteArray(32) { 0x05 })
        val valid = SignatureVerificationResult(
            status = SignatureVerificationStatus.VALID,
            signerPublicKey = pubKey,
            failure = null,
        )

        assertTrue(valid.isCryptographicallyValid)
        assertNull(valid.failure)

        assertThrows(IllegalArgumentException::class.java) {
            SignatureVerificationResult(
                status = SignatureVerificationStatus.VALID,
                signerPublicKey = pubKey,
                failure = AuthenticationFailure(
                    code = SecurityFailureCode.INVALID_SIGNATURE,
                    safeMessage = "Should not exist on valid result",
                ),
            )
        }
    }

    @Test
    fun signatureVerificationResult_invalidRequiresAuthenticationFailure() {
        val pubKey = SigningPublicKey(ByteArray(32) { 0x07 })

        assertThrows(IllegalArgumentException::class.java) {
            SignatureVerificationResult(
                status = SignatureVerificationStatus.INVALID,
                signerPublicKey = pubKey,
                failure = null,
            )
        }

        assertThrows(IllegalArgumentException::class.java) {
            SignatureVerificationResult(
                status = SignatureVerificationStatus.INVALID,
                signerPublicKey = pubKey,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Authorization failure is not a signature failure",
                ),
            )
        }

        val invalid = SignatureVerificationResult(
            status = SignatureVerificationStatus.INVALID,
            signerPublicKey = pubKey,
            failure = AuthenticationFailure(
                code = SecurityFailureCode.INVALID_SIGNATURE,
                safeMessage = "Signature mismatch",
            ),
        )
        assertFalse(invalid.isCryptographicallyValid)
    }

    @Test
    fun payloadWrappers_rejectEmptyBytesDefensivelyCopyRedactAndCheckEquality() {
        assertThrows(IllegalArgumentException::class.java) {
            SignatureBytes(ByteArray(0))
        }
        assertThrows(IllegalArgumentException::class.java) {
            PlaintextPayload(ByteArray(0))
        }
        assertThrows(IllegalArgumentException::class.java) {
            AssociatedData(ByteArray(0))
        }
        assertThrows(IllegalArgumentException::class.java) {
            EncryptedPayload(ciphertext = ByteArray(0))
        }
        assertThrows(IllegalArgumentException::class.java) {
            EncryptedPayload(ciphertext = byteArrayOf(1, 2), nonce = ByteArray(0))
        }
        assertThrows(IllegalArgumentException::class.java) {
            EncryptedPayload(ciphertext = byteArrayOf(1, 2), authenticationTag = ByteArray(0))
        }

        // SignatureBytes input/output defensive copying, equality, redaction
        val rawSig = byteArrayOf(1, 2, 3, 4)
        val sig = SignatureBytes(rawSig)
        val sigCopy = SignatureBytes(byteArrayOf(1, 2, 3, 4))
        val sigDiff = SignatureBytes(byteArrayOf(1, 2, 3, 9))
        rawSig[0] = 99
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), sig.toByteArray())
        sig.toByteArray()[1] = 88
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), sig.toByteArray())
        assertEquals(sig, sigCopy)
        assertEquals(sig.hashCode(), sigCopy.hashCode())
        assertNotEquals(sig, sigDiff)
        assertEquals("SignatureBytes(sizeBytes=4)", sig.toString())

        // PlaintextPayload input/output defensive copying, equality, redaction
        val secretText = "LAT=12.9716 LON=77.5946 SOS".encodeToByteArray()
        val plaintext = PlaintextPayload(secretText)
        val plaintextSame = PlaintextPayload("LAT=12.9716 LON=77.5946 SOS".encodeToByteArray())
        val plaintextDiff = PlaintextPayload("OTHER".encodeToByteArray())
        secretText[0] = 'X'.code.toByte()
        assertEquals("LAT=12.9716 LON=77.5946 SOS", plaintext.toByteArray().decodeToString())
        plaintext.toByteArray()[0] = 'Z'.code.toByte()
        assertEquals("LAT=12.9716 LON=77.5946 SOS", plaintext.toByteArray().decodeToString())
        assertEquals(plaintext, plaintextSame)
        assertEquals(plaintext.hashCode(), plaintextSame.hashCode())
        assertNotEquals(plaintext, plaintextDiff)
        assertEquals("PlaintextPayload(sizeBytes=27)", plaintext.toString())
        assertFalse(plaintext.toString().contains("12.9716"))
        assertFalse(plaintext.toString().contains("SOS"))

        // AssociatedData input/output defensive copying, equality, redaction
        val rawAad = "HEADER_V1".encodeToByteArray()
        val aad = AssociatedData(rawAad)
        val aadSame = AssociatedData("HEADER_V1".encodeToByteArray())
        val aadDiff = AssociatedData("HEADER_V2".encodeToByteArray())
        rawAad[0] = 'Q'.code.toByte()
        assertEquals("HEADER_V1", aad.toByteArray().decodeToString())
        aad.toByteArray()[0] = 'W'.code.toByte()
        assertEquals("HEADER_V1", aad.toByteArray().decodeToString())
        assertEquals(aad, aadSame)
        assertEquals(aad.hashCode(), aadSame.hashCode())
        assertNotEquals(aad, aadDiff)
        assertEquals("AssociatedData(sizeBytes=9)", aad.toString())
        assertFalse(aad.toString().contains("HEADER_V1"))

        // EncryptedPayload defensive copying (ciphertext, nonce, tag), equality, redaction
        val ciphertext = byteArrayOf(10, 20, 30)
        val nonce = byteArrayOf(1, 2, 3, 4)
        val tag = byteArrayOf(5, 6, 7, 8)
        val encrypted = EncryptedPayload(
            ciphertext = ciphertext,
            nonce = nonce,
            authenticationTag = tag,
            recipientKeyId = KeyId("gw-alpha"),
        )
        val encryptedSame = EncryptedPayload(
            ciphertext = byteArrayOf(10, 20, 30),
            nonce = byteArrayOf(1, 2, 3, 4),
            authenticationTag = byteArrayOf(5, 6, 7, 8),
            recipientKeyId = KeyId("gw-alpha"),
        )
        val encryptedDiffNonce = EncryptedPayload(
            ciphertext = byteArrayOf(10, 20, 30),
            nonce = byteArrayOf(1, 2, 3, 9),
            authenticationTag = byteArrayOf(5, 6, 7, 8),
            recipientKeyId = KeyId("gw-alpha"),
        )
        val encryptedNullNonce = EncryptedPayload(
            ciphertext = byteArrayOf(10, 20, 30),
            nonce = null,
            authenticationTag = null,
            recipientKeyId = KeyId("gw-alpha"),
        )

        ciphertext[0] = 99
        nonce[0] = 99
        tag[0] = 99
        assertArrayEquals(byteArrayOf(10, 20, 30), encrypted.ciphertextBytes())
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), encrypted.nonceBytes())
        assertArrayEquals(byteArrayOf(5, 6, 7, 8), encrypted.authenticationTagBytes())

        encrypted.ciphertextBytes()[1] = 77
        encrypted.nonceBytes()!![1] = 77
        encrypted.authenticationTagBytes()!![1] = 77
        assertArrayEquals(byteArrayOf(10, 20, 30), encrypted.ciphertextBytes())
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), encrypted.nonceBytes())
        assertArrayEquals(byteArrayOf(5, 6, 7, 8), encrypted.authenticationTagBytes())

        assertEquals(encrypted, encryptedSame)
        assertEquals(encrypted.hashCode(), encryptedSame.hashCode())
        assertNotEquals(encrypted, encryptedDiffNonce)
        assertNotEquals(encrypted, encryptedNullNonce)
        assertNull(encryptedNullNonce.nonceBytes())
        assertNull(encryptedNullNonce.authenticationTagBytes())

        assertEquals(
            "EncryptedPayload(ciphertextBytes=3, hasNonce=true, hasTag=true, recipientKeyId=KeyId(value=gw-alpha))",
            encrypted.toString(),
        )
        assertFalse(encrypted.toString().contains("20"))
    }
}
