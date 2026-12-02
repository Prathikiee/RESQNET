package com.resqnet.app.security

import androidx.test.ext.junit.runners.AndroidJUnit4
import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SecretKeyMaterial
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith

/**
 * Instrumented Android tests verifying Google Tink 1.24.0 AES-256-GCM payload encryption,
 * fresh 256-bit DEK lifecycle, AAD authentication, and failure sanitization on Android runtime.
 */
@RunWith(AndroidJUnit4::class)
class AesGcmDekPayloadInstrumentedTest {

    private val dekGenerator = SecureRandomDekGenerator()
    private val cipher = TinkAesGcmPayloadCipher()

    @Test
    fun androidRuntime_encryptDecryptWithFreshDeksAndEmptyLargePayloads() = runBlocking {
        val dek1 = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        val dek2 = (dekGenerator.generateDek() as SecurityOutcome.Success).value

        dek1.use { firstKey ->
            dek2.use { secondKey ->
                assertEquals(32, firstKey.sizeBytes)
                assertEquals(32, secondKey.sizeBytes)
                assertFalse(firstKey.copyBytes().contentEquals(secondKey.copyBytes()))

                val aad = "RESQNET|ANDROID|AAD".encodeToByteArray()

                // Empty payload
                val emptySealed = (cipher.encrypt(firstKey, ByteArray(0), aad) as SecurityOutcome.Success).value
                assertEquals(0, emptySealed.ciphertextSizeBytes)
                assertEquals(12, emptySealed.nonceSizeBytes)
                assertEquals(16, emptySealed.tagSizeBytes)
                val emptyPlaintext = (cipher.decrypt(firstKey, emptySealed, aad) as SecurityOutcome.Success).value
                assertArrayEquals(ByteArray(0), emptyPlaintext)

                // Large 256 KiB payload
                val largePayload = ByteArray(256 * 1024) { index -> (index and 0xFF).toByte() }
                val largeSealed = (cipher.encrypt(firstKey, largePayload, aad) as SecurityOutcome.Success).value
                val decryptedLarge = (cipher.decrypt(firstKey, largeSealed, aad) as SecurityOutcome.Success).value
                assertArrayEquals(largePayload, decryptedLarge)

                // Tamper / wrong key / wrong AAD checks
                val wrongAad = cipher.decrypt(firstKey, largeSealed, "WRONG-AAD".encodeToByteArray())
                assertTrue(wrongAad is SecurityOutcome.Failure)
                assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, (wrongAad as SecurityOutcome.Failure).failure.code)

                val wrongDek = cipher.decrypt(secondKey, largeSealed, aad)
                assertTrue(wrongDek is SecurityOutcome.Failure)
                assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, (wrongDek as SecurityOutcome.Failure).failure.code)

                val tamperedNonce = largeSealed.nonceBytes().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
                val badNonceResult = cipher.decrypt(
                    firstKey,
                    AesGcmSealedPayload(tamperedNonce, largeSealed.ciphertextBytes(), largeSealed.authenticationTagBytes()),
                    aad,
                )
                assertTrue(badNonceResult is SecurityOutcome.Failure)
                assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, (badNonceResult as SecurityOutcome.Failure).failure.code)
            }
        }

        assertTrue(dek1.isClosed)
        assertTrue(dek2.isClosed)

        SecretKeyMaterial.fromCopy(ByteArray(16) { 0x01 }).use { shortKey ->
            val badLen = cipher.encrypt(shortKey, "test".encodeToByteArray(), null)
            assertTrue(badLen is SecurityOutcome.Failure)
            assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (badLen as SecurityOutcome.Failure).failure.code)
        }
    }
}
