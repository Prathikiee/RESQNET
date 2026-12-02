package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SecretKeyMaterial
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.ProviderException
import java.security.SecureRandom

class TinkAesGcmPayloadCipherTest {

    private val dekGenerator = SecureRandomDekGenerator()
    private val cipher = TinkAesGcmPayloadCipher()

    @Test
    fun generatesFreshDistinct256BitDeksAndCleansUpOnUse() {
        val seenKeys = mutableSetOf<String>()
        repeat(16) {
            val dekOutcome = dekGenerator.generateDek()
            assertTrue(dekOutcome is SecurityOutcome.Success)
            val dek = (dekOutcome as SecurityOutcome.Success).value
            lateinit var snapshot: ByteArray

            dek.use { material ->
                assertFalse(material.isClosed)
                assertEquals(32, material.sizeBytes)
                material.useBytes { raw ->
                    snapshot = raw.copyOf()
                    assertFalse(raw.all { it == 0.toByte() })
                }
                assertFalse(material.toString().contains(snapshot.joinToString("") { "%02x".format(it) }))
            }

            assertTrue(dek.isClosed)
            assertTrue(seenKeys.add(snapshot.joinToString("") { "%02x".format(it) }))
        }
    }

    @Test
    fun zeroEntropyOrFailingRandomReturnsSanitizedFailure() {
        val failingRandom = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                bytes.fill(0)
            }
        }
        val zeroGenerator = SecureRandomDekGenerator(failingRandom)
        val zeroOutcome = zeroGenerator.generateDek()
        assertTrue(zeroOutcome is SecurityOutcome.Failure)
        val failure = (zeroOutcome as SecurityOutcome.Failure).failure
        assertTrue(failure is CryptographicOperationFailure)
        assertEquals(SecurityFailureCode.ENCRYPTION_FAILED, failure.code)

        val throwingRandom = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                throw SecurityException("RNG unavailable: secret-seed-should-not-leak")
            }
        }
        val throwingOutcome = SecureRandomDekGenerator(throwingRandom).generateDek()
        assertTrue(throwingOutcome is SecurityOutcome.Failure)
        val throwingFailure = (throwingOutcome as SecurityOutcome.Failure).failure
        assertEquals(SecurityFailureCode.ENCRYPTION_FAILED, throwingFailure.code)
        assertFalse(throwingFailure.safeMessage.contains("secret-seed-should-not-leak"))

        val providerErrorRandom = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                bytes.fill(0x5A)
                throw ProviderException("RNG provider fault: sensitive")
            }
        }
        val providerFailure = SecureRandomDekGenerator(providerErrorRandom).generateDek()
        assertTrue(providerFailure is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.ENCRYPTION_FAILED, (providerFailure as SecurityOutcome.Failure).failure.code)
    }

    @Test
    fun dekGeneratorWipesBufferAndPropagatesFatalErrorAndCancellation() {
        class ControlledDekFatalError(message: String) : Error(message)

        lateinit var leakedBufferRef: ByteArray
        val fatalRandom = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                leakedBufferRef = bytes
                bytes.fill(0x42)
                throw ControlledDekFatalError("Simulated fatal error during RNG")
            }
        }
        var fatalPropagated = false
        try {
            SecureRandomDekGenerator(fatalRandom).generateDek()
        } catch (_: ControlledDekFatalError) {
            fatalPropagated = true
        }
        assertTrue(fatalPropagated)
        assertTrue(leakedBufferRef.all { it == 0.toByte() })

        val cancelRandom = object : SecureRandom() {
            override fun nextBytes(bytes: ByteArray) {
                leakedBufferRef = bytes
                bytes.fill(0x33)
                throw CancellationException("Simulated cancellation")
            }
        }
        var cancelPropagated = false
        try {
            SecureRandomDekGenerator(cancelRandom).generateDek()
        } catch (_: CancellationException) {
            cancelPropagated = true
        }
        assertTrue(cancelPropagated)
        assertTrue(leakedBufferRef.all { it == 0.toByte() })
    }

    @Test
    fun encryptAndDecryptRoundTripWithDistinctNoncesAndAad() = runBlocking {
        val confidentialText = "SOS:MEDICAL:LAT=12.9716,LON=77.5946:VICTIMS=3"
        val plaintext = confidentialText.encodeToByteArray()
        val aad = "RESQNET|HEADER|V1|MSG=42".encodeToByteArray()

        val dek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        lateinit var sealed1: AesGcmSealedPayload
        lateinit var sealed2: AesGcmSealedPayload

        dek.use { material ->
            val enc1 = cipher.encrypt(material, plaintext, aad)
            val enc2 = cipher.encrypt(material, plaintext, aad)
            assertTrue(enc1 is SecurityOutcome.Success)
            assertTrue(enc2 is SecurityOutcome.Success)

            sealed1 = (enc1 as SecurityOutcome.Success).value
            sealed2 = (enc2 as SecurityOutcome.Success).value

            assertEquals(12, sealed1.nonceSizeBytes)
            assertEquals(16, sealed1.tagSizeBytes)
            assertEquals(plaintext.size, sealed1.ciphertextSizeBytes)
            assertEquals(SymmetricPayloadAlgorithm.AES_256_GCM_NO_PREFIX, sealed1.algorithm)
            assertEquals(AesGcmSealedPayload.CURRENT_FORMAT_VERSION, sealed1.formatVersion)

            // Independent encryptions must produce distinct random 96-bit nonces and ciphertexts
            assertFalse(sealed1.nonceBytes().contentEquals(sealed2.nonceBytes()))
            assertFalse(sealed1.ciphertextBytes().contentEquals(sealed2.ciphertextBytes()))
            assertFalse(sealed1.toString().contains(confidentialText))

            val dec1 = cipher.decrypt(material, sealed1, aad)
            val dec2 = cipher.decrypt(material, sealed2, aad)
            assertTrue(dec1 is SecurityOutcome.Success)
            assertTrue(dec2 is SecurityOutcome.Success)
            assertArrayEquals(plaintext, (dec1 as SecurityOutcome.Success).value)
            assertArrayEquals(plaintext, (dec2 as SecurityOutcome.Success).value)
        }

        // Verify temporary key material was wiped on close and cannot be reused afterward
        assertTrue(dek.isClosed)
        val afterClose = cipher.decrypt(dek, sealed1, aad)
        assertTrue(afterClose is SecurityOutcome.Failure)
        val closedFailure = (afterClose as SecurityOutcome.Failure).failure
        assertTrue(closedFailure is KeyManagementFailure)
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, closedFailure.code)
    }

    @Test
    fun roundTripsPlaintextPayloadOverloadAndEmptyAndLargePayloads() = runBlocking {
        val dek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        dek.use { material ->
            // 1. Empty 0-byte payload
            val emptyPlaintext = ByteArray(0)
            val aad = "EMPTY-CHECK".encodeToByteArray()
            val emptySealedOutcome = cipher.encrypt(material, emptyPlaintext, aad)
            assertTrue(emptySealedOutcome is SecurityOutcome.Success)
            val emptySealed = (emptySealedOutcome as SecurityOutcome.Success).value
            assertEquals(0, emptySealed.ciphertextSizeBytes)
            assertEquals(12, emptySealed.nonceSizeBytes)
            assertEquals(16, emptySealed.tagSizeBytes)

            val emptyDecrypted = cipher.decrypt(material, emptySealed, aad)
            assertTrue(emptyDecrypted is SecurityOutcome.Success)
            assertArrayEquals(emptyPlaintext, (emptyDecrypted as SecurityOutcome.Success).value)

            // decryptToPlaintextPayload safely maps empty decrypted payload rather than throwing
            val nonEmptyContractCheck = cipher.decryptToPlaintextPayload(material, emptySealed, AssociatedData(aad))
            assertTrue(nonEmptyContractCheck is SecurityOutcome.Failure)
            assertEquals(
                SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                (nonEmptyContractCheck as SecurityOutcome.Failure).failure.code,
            )

            // 2. Large 512 KiB payload
            val largePlaintext = ByteArray(512 * 1024) { index -> ((index * 31) and 0xFF).toByte() }
            val largeSealed = (cipher.encrypt(material, largePlaintext, aad) as SecurityOutcome.Success).value
            assertEquals(largePlaintext.size, largeSealed.ciphertextSizeBytes)
            val largeDecrypted = (cipher.decrypt(material, largeSealed, aad) as SecurityOutcome.Success).value
            assertArrayEquals(largePlaintext, largeDecrypted)

            // 3. Domain wrapper PlaintextPayload / AssociatedData overload
            val domainPlaintext = PlaintextPayload("SOS-DOMAIN-PAYLOAD".encodeToByteArray())
            val domainAad = AssociatedData("DOMAIN-AAD".encodeToByteArray())
            val domainSealed = (cipher.encrypt(material, domainPlaintext, domainAad) as SecurityOutcome.Success).value
            val domainDecrypted = cipher.decryptToPlaintextPayload(material, domainSealed, domainAad)
            assertTrue(domainDecrypted is SecurityOutcome.Success)
            assertEquals(domainPlaintext, (domainDecrypted as SecurityOutcome.Success).value)
        }
    }

    @Test
    fun rejectsModifiedCiphertextNonceTagAadAndWrongDek() = runBlocking {
        val secretContent = "HIGHLY_CONFIDENTIAL_LOCATION_PAYLOAD"
        val plaintext = secretContent.encodeToByteArray()
        val aad = "RESQNET|AAD|1".encodeToByteArray()

        val dek1 = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        val dek2 = (dekGenerator.generateDek() as SecurityOutcome.Success).value

        dek1.use { k1 ->
            dek2.use { k2 ->
                val sealed = (cipher.encrypt(k1, plaintext, aad) as SecurityOutcome.Success).value

                // 1. Tampered ciphertext byte
                val badCt = sealed.ciphertextBytes().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
                assertAuthMismatch(
                    cipher.decrypt(
                        k1,
                        AesGcmSealedPayload(sealed.nonceBytes(), badCt, sealed.authenticationTagBytes()),
                        aad,
                    ),
                    secretContent,
                )

                // 2. Tampered nonce byte
                val badNonce = sealed.nonceBytes().apply { this[5] = (this[5].toInt() xor 0x80).toByte() }
                assertAuthMismatch(
                    cipher.decrypt(
                        k1,
                        AesGcmSealedPayload(badNonce, sealed.ciphertextBytes(), sealed.authenticationTagBytes()),
                        aad,
                    ),
                    secretContent,
                )

                // 3. Tampered authentication tag byte
                val badTag = sealed.authenticationTagBytes().apply { this[lastIndex] = (this[lastIndex].toInt() xor 0xFF).toByte() }
                assertAuthMismatch(
                    cipher.decrypt(
                        k1,
                        AesGcmSealedPayload(sealed.nonceBytes(), sealed.ciphertextBytes(), badTag),
                        aad,
                    ),
                    secretContent,
                )

                // 4. Tampered AAD, omitted AAD, and unexpected AAD
                val badAad = aad.copyOf().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
                assertAuthMismatch(cipher.decrypt(k1, sealed, badAad), secretContent)
                assertAuthMismatch(cipher.decrypt(k1, sealed, null), secretContent)
                assertAuthMismatch(cipher.decrypt(k1, sealed, ByteArray(0)), secretContent)

                // Encrypted without AAD, decrypted with AAD -> fails authentication
                val noAadSealed = (cipher.encrypt(k1, plaintext, null) as SecurityOutcome.Success).value
                assertAuthMismatch(cipher.decrypt(k1, noAadSealed, aad), secretContent)
                val decryptedNoAad = cipher.decrypt(k1, noAadSealed, null)
                assertTrue(decryptedNoAad is SecurityOutcome.Success)
                assertArrayEquals(plaintext, (decryptedNoAad as SecurityOutcome.Success).value)

                // 5. Wrong DEK
                assertAuthMismatch(cipher.decrypt(k2, sealed, aad), secretContent)
            }
        }
    }

    @Test
    fun rejectsMalformedLengthsUnsupportedVersionAndInvalidDekSize() = runBlocking {
        val dek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        dek.use { material ->
            val sealed = (cipher.encrypt(material, "VALID-DATA".encodeToByteArray(), null) as SecurityOutcome.Success).value

            // Nonce length != 12
            val shortNonce = AesGcmSealedPayload(sealed.nonceBytes().copyOf(11), sealed.ciphertextBytes(), sealed.authenticationTagBytes())
            val longNonce = AesGcmSealedPayload(sealed.nonceBytes() + byteArrayOf(0x00), sealed.ciphertextBytes(), sealed.authenticationTagBytes())
            assertMalformed(cipher.decrypt(material, shortNonce, null))
            assertMalformed(cipher.decrypt(material, longNonce, null))

            // Tag length != 16
            val shortTag = AesGcmSealedPayload(sealed.nonceBytes(), sealed.ciphertextBytes(), sealed.authenticationTagBytes().copyOf(15))
            val longTag = AesGcmSealedPayload(sealed.nonceBytes(), sealed.ciphertextBytes(), sealed.authenticationTagBytes() + byteArrayOf(0x00))
            assertMalformed(cipher.decrypt(material, shortTag, null))
            assertMalformed(cipher.decrypt(material, longTag, null))

            // Truncated ciphertext / corrupted envelope structure
            val truncatedCt = AesGcmSealedPayload(sealed.nonceBytes(), sealed.ciphertextBytes().copyOf(2), sealed.authenticationTagBytes())
            assertAuthMismatch(cipher.decrypt(material, truncatedCt, null), "VALID-DATA")

            // Unsupported format version
            val unsupportedVersion = AesGcmSealedPayload(
                nonce = sealed.nonceBytes(),
                ciphertext = sealed.ciphertextBytes(),
                authenticationTag = sealed.authenticationTagBytes(),
                formatVersion = 99,
            )
            assertMalformed(cipher.decrypt(material, unsupportedVersion, null))

            // Invalid DEK lengths (16B AES-128, 24B AES-192, 31B, 33B)
            for (badSize in listOf(16, 24, 31, 33)) {
                SecretKeyMaterial.fromCopy(ByteArray(badSize) { 0x33 }).use { badDek ->
                    assertMalformed(cipher.encrypt(badDek, "abc".encodeToByteArray(), null))
                    assertMalformed(cipher.decrypt(badDek, sealed, null))
                }
            }
        }
    }

    @Test
    fun defensiveCopyingAndTemporaryBufferZeroizationProtectCallers() = runBlocking {
        val dek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        dek.use { material ->
            val plaintextInput = "ORIGINAL-PLAINTEXT".encodeToByteArray()
            val expectedPlaintext = plaintextInput.copyOf()
            val aadInput = "ORIGINAL-AAD".encodeToByteArray()
            val expectedAad = aadInput.copyOf()

            val sealed = (cipher.encrypt(material, plaintextInput, aadInput) as SecurityOutcome.Success).value

            // Mutate caller input arrays after encryption
            plaintextInput.fill(0x55)
            aadInput.fill(0x66)

            // Mutate returned defensive copies from sealed payload
            sealed.nonceBytes().fill(0)
            sealed.ciphertextBytes().fill(0)
            sealed.authenticationTagBytes().fill(0)

            // Sealed payload must remain completely intact and decryptable with expected AAD
            val decryptedOutcome = cipher.decrypt(material, sealed, expectedAad)
            assertTrue(decryptedOutcome is SecurityOutcome.Success)
            val decrypted = (decryptedOutcome as SecurityOutcome.Success).value
            assertArrayEquals(expectedPlaintext, decrypted)

            // Mutating decrypted result must not alter subsequent decryptions
            decrypted.fill(0)
            val secondDecrypt = (cipher.decrypt(material, sealed, expectedAad) as SecurityOutcome.Success).value
            assertArrayEquals(expectedPlaintext, secondDecrypt)
            assertNotEquals(0.toByte(), secondDecrypt[0])
        }
    }

    private fun assertAuthMismatch(outcome: SecurityOutcome<ByteArray>, secretPlaintext: String) {
        assertTrue(outcome is SecurityOutcome.Failure)
        val failure = (outcome as SecurityOutcome.Failure).failure
        assertTrue(failure is AuthenticationFailure)
        assertEquals(SecurityFailureCategory.AUTHENTICATION, failure.category)
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, failure.code)
        assertFalse(failure.safeMessage.contains(secretPlaintext))
    }

    private fun assertMalformed(outcome: SecurityOutcome<*>) {
        assertTrue(outcome is SecurityOutcome.Failure)
        val failure = (outcome as SecurityOutcome.Failure).failure
        assertTrue(failure is AuthenticationFailure)
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, failure.code)
    }
}
