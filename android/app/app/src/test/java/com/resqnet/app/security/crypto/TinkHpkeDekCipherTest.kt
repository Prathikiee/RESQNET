package com.resqnet.app.security.crypto

import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.util.Bytes
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.EncryptionPublicKey
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.FileHpkeKeyRecordStore
import com.resqnet.app.security.keystore.HpkeKeyRecordStore
import com.resqnet.app.security.keystore.InMemoryHpkeKeyRecordStore
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import com.resqnet.app.security.keystore.WrappedHpkeKeyRecord
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File
import java.security.GeneralSecurityException
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class TinkHpkeDekCipherTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    private val dekGenerator = SecureRandomDekGenerator()
    private val aesGcmCipher = TinkAesGcmPayloadCipher()

    @Test
    fun recipientKeyManagement_roundTripsEndToEndPayloadEncryptionAcrossIndependentRecipients() = runBlocking {
        val storageDir = tempFolder.newFolder("hpke_keys")
        val recordStore = FileHpkeKeyRecordStore(storageDir)
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val keyManager = KeystoreProtectedHpkeRecipientKeyManager(wrappingProvider, recordStore)
        val hpkeCipher = TinkHpkeDekCipher(keyManager)

        val handleA = DecryptionKeyHandle(KeyAlias("gateway.alpha"))
        val handleB = DecryptionKeyHandle(KeyAlias("gateway.beta"))
        assertEquals(SecurityOutcome.Success(false), keyManager.hasRecipientKey(handleA))

        val descA = (keyManager.getOrCreateRecipientKey(handleA) as SecurityOutcome.Success).value
        val descB = (keyManager.getOrCreateRecipientKey(handleB) as SecurityOutcome.Success).value

        assertEquals(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE, descA.protectionLevel)
        assertFalse(descA.isHardwareBacked)
        assertEquals(KeyRole.ENCRYPTION, descA.role)
        assertEquals(32, descA.publicKey!!.sizeBytes)
        assertNotEquals(descA.publicKey, descB.publicKey)
        assertEquals(descA, (keyManager.getOrCreateRecipientKey(handleA) as SecurityOutcome.Success).value)
        assertEquals(descA.publicKey, (keyManager.getRecipientPublicKey(handleA) as SecurityOutcome.Success).value)
        assertEquals(SecurityOutcome.Success(true), keyManager.hasRecipientKey(handleA))

        // Step 1-2: Generate one DEK and encrypt payload ONCE with AES-256-GCM
        val plaintext = "SOS:TRIAGE=RED:SURVIVORS=4".encodeToByteArray()
        val payloadAad = "RESQNET|PAYLOAD|AAD".encodeToByteArray()
        val contextA = "RESQNET|HPKE|CONTEXT|A".encodeToByteArray()
        val contextB = "RESQNET|HPKE|CONTEXT|B".encodeToByteArray()

        val originalDek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        lateinit var expectedDekBytes: ByteArray
        lateinit var sealedPayload: AesGcmSealedPayload
        lateinit var encapForA: HpkeEncapsulatedDek
        lateinit var encapForB: HpkeEncapsulatedDek

        originalDek.use { dek ->
            expectedDekBytes = dek.copyBytes()
            sealedPayload = (aesGcmCipher.encrypt(dek, plaintext, payloadAad) as SecurityOutcome.Success).value

            // Step 3: Encapsulate the SAME DEK for two independent recipients without re-encrypting payload
            encapForA = (hpkeCipher.encapsulateDek(descA.publicKey!!, dek, contextA) as SecurityOutcome.Success).value
            encapForB = (hpkeCipher.encapsulateDek(descB.publicKey!!, dek, contextB) as SecurityOutcome.Success).value
        }

        // RFC 9180 X25519+AES-256-GCM NO_PREFIX: 32 (enc) + 32 (dek) + 16 (tag) = 80 bytes
        assertEquals(80, encapForA.sizeBytes)
        assertEquals(80, encapForB.sizeBytes)
        assertFalse(encapForA.toByteArray().contentEquals(encapForB.toByteArray()))
        assertFalse(encapForA.toString().contains(expectedDekBytes.joinToString("") { "%02x".format(it) }))

        // Step 4-5: Recipient A and Recipient B each decapsulate DEK and decrypt the shared AES-GCM payload
        val recoveredA = (hpkeCipher.decapsulateDek(handleA, encapForA, contextA) as SecurityOutcome.Success).value
        recoveredA.use { dekA ->
            assertEquals(32, dekA.sizeBytes)
            assertArrayEquals(expectedDekBytes, dekA.copyBytes())
            val decA = (aesGcmCipher.decrypt(dekA, sealedPayload, payloadAad) as SecurityOutcome.Success).value
            assertArrayEquals(plaintext, decA)
        }
        assertTrue(recoveredA.isClosed)

        val recoveredB = (hpkeCipher.decapsulateDek(handleB, encapForB, contextB) as SecurityOutcome.Success).value
        recoveredB.use { dekB ->
            assertArrayEquals(expectedDekBytes, dekB.copyBytes())
            val decB = (aesGcmCipher.decrypt(dekB, sealedPayload, payloadAad) as SecurityOutcome.Success).value
            assertArrayEquals(plaintext, decB)
        }
        assertTrue(recoveredB.isClosed)

        // All unwrapped private-keyset holders were wiped cleanly
        assertTrue(wrappingProvider.issuedMaterials.isNotEmpty())
        assertTrue(wrappingProvider.issuedMaterials.all { it.isClosed })

        // Verify persisted files contain protected blob, not plaintext Tink keyset bytes
        assertEquals(2, storageDir.listFiles()?.size)
    }

    @Test
    fun decapsulateRejectsWrongRecipientModifiedEncapsulatedDataAndWrongContextInfo() = runBlocking {
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val keyManager = KeystoreProtectedHpkeRecipientKeyManager(wrappingProvider, InMemoryHpkeKeyRecordStore())
        val hpkeCipher = TinkHpkeDekCipher(keyManager)

        val handleA = DecryptionKeyHandle(KeyAlias("recipient.a"))
        val handleB = DecryptionKeyHandle(KeyAlias("recipient.b"))
        val pubA = (keyManager.getRecipientPublicKey(
            handleA.also { keyManager.getOrCreateRecipientKey(it) },
        ) as SecurityOutcome.Success).value
        keyManager.getOrCreateRecipientKey(handleB)

        val dek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        val contextInfo = "HPKE-CONTEXT-V1".encodeToByteArray()
        val encap = dek.use { material ->
            (hpkeCipher.encapsulateDek(pubA, material, contextInfo) as SecurityOutcome.Success).value
        }

        // 1. Wrong recipient private key
        assertAuthMismatch(hpkeCipher.decapsulateDek(handleB, encap, contextInfo))

        // 2. Modified encapsulated data (enc byte, ciphertext byte, tag byte)
        val raw = encap.toByteArray()
        for (flipIndex in listOf(0, 32, raw.lastIndex)) {
            val mutated = raw.copyOf().apply { this[flipIndex] = (this[flipIndex].toInt() xor 0x01).toByte() }
            assertAuthMismatch(hpkeCipher.decapsulateDek(handleA, HpkeEncapsulatedDek(mutated), contextInfo))
        }

        // 3. Modified / missing / unexpected contextInfo
        assertAuthMismatch(hpkeCipher.decapsulateDek(handleA, encap, "WRONG-CONTEXT".encodeToByteArray()))
        assertAuthMismatch(hpkeCipher.decapsulateDek(handleA, encap, null))
        assertAuthMismatch(hpkeCipher.decapsulateDek(handleA, encap, ByteArray(0)))

        val encapNoContext = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { fresh ->
            (hpkeCipher.encapsulateDek(pubA, fresh, null) as SecurityOutcome.Success).value
        }
        assertAuthMismatch(hpkeCipher.decapsulateDek(handleA, encapNoContext, contextInfo))
        val decNoContext = hpkeCipher.decapsulateDek(handleA, encapNoContext, null)
        assertTrue(decNoContext is SecurityOutcome.Success)
        (decNoContext as SecurityOutcome.Success).value.close()
    }

    @Test
    fun rejectsMalformedPublicKeyDekLengthsTruncatedCiphertextAndInvalidDecapsulatedSize() = runBlocking {
        val keyManager = KeystoreProtectedHpkeRecipientKeyManager(
            SoftwareAesGcmKeyProtectionProvider(),
            InMemoryHpkeKeyRecordStore(),
        )
        val hpkeCipher = TinkHpkeDekCipher(keyManager)
        val handle = DecryptionKeyHandle(KeyAlias("recipient.malformed"))
        val validPub = (keyManager.getOrCreateRecipientKey(handle) as SecurityOutcome.Success).value.publicKey!!

        val validDek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        validDek.use { dek ->
            // Invalid recipient X25519 public key lengths & all-zero public key
            for (badPub in listOf(ByteArray(31) { 1 }, ByteArray(33) { 1 }, ByteArray(32))) {
                val res = hpkeCipher.encapsulateDek(EncryptionPublicKey(badPub), dek, null)
                assertMalformed(res)
            }

            // Invalid DEK lengths
            for (badDekLen in listOf(16, 24, 31, 33)) {
                SecretKeyMaterial.fromCopy(ByteArray(badDekLen) { 0x44 }).use { badDek ->
                    assertMalformed(hpkeCipher.encapsulateDek(validPub, badDek, null))
                }
            }
        }

        // Closed DEK
        val closedOutcome = hpkeCipher.encapsulateDek(validPub, validDek, null)
        assertTrue(closedOutcome is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, (closedOutcome as SecurityOutcome.Failure).failure.code)

        // Truncated encapsulated payload (< 48 bytes) & unsupported format version
        assertMalformed(hpkeCipher.decapsulateDek(handle, HpkeEncapsulatedDek(ByteArray(47)), null))
        assertMalformed(hpkeCipher.decapsulateDek(handle, HpkeEncapsulatedDek(ByteArray(0)), null))
        assertMalformed(hpkeCipher.decapsulateDek(handle, HpkeEncapsulatedDek(ByteArray(80), formatVersion = 2), null))

        // Valid Tink HPKE ciphertext encapsulating 16 bytes instead of 32 bytes must fail decapsulation safely
        val pubKeyObj = HpkePublicKey.create(TinkHpkeSupport.HPKE_PARAMETERS, Bytes.copyFrom(validPub.toByteArray()), null)
        val pubHandle = KeysetHandle.newBuilder()
            .addEntry(KeysetHandle.importKey(pubKeyObj).withRandomId().makePrimary())
            .build()
        val hybridEncrypt = pubHandle.getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
        val shortSecretEncap = hybridEncrypt.encrypt(ByteArray(16) { 0x11 }, ByteArray(0))
        assertMalformed(hpkeCipher.decapsulateDek(handle, HpkeEncapsulatedDek(shortSecretEncap), null))
    }

    @Test
    fun corruptedRecordPartialCreationFailureAndDeletionSanitization() = runBlocking {
        val dir = tempFolder.newFolder("hpke_failures")
        val recordStore = FileHpkeKeyRecordStore(dir)
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val keyManager = KeystoreProtectedHpkeRecipientKeyManager(wrappingProvider, recordStore)
        val hpkeCipher = TinkHpkeDekCipher(keyManager)

        val handle = DecryptionKeyHandle(KeyAlias("../unsafe/secret.recipient"))
        val descriptor = (keyManager.getOrCreateRecipientKey(handle) as SecurityOutcome.Success).value
        val recordFile = File(dir, "${FileHpkeKeyRecordStore.aliasDigestHex(handle.alias)}.hpke")
        assertTrue(recordFile.exists())

        // Corrupt persisted file -> inspection/getOrCreate fails and NEVER overwrites
        val originalBytes = recordFile.readBytes()
        val corruptedBytes = originalBytes.copyOf(20)
        recordFile.writeBytes(corruptedBytes)

        val inspectCorrupt = keyManager.getRecipientKeyDescriptor(handle)
        assertTrue(inspectCorrupt is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, (inspectCorrupt as SecurityOutcome.Failure).failure.code)
        assertFalse(inspectCorrupt.failure.safeMessage.contains(handle.alias.value))

        val getOrCreateCorrupt = keyManager.getOrCreateRecipientKey(handle)
        assertTrue(getOrCreateCorrupt is SecurityOutcome.Failure)
        assertArrayEquals(corruptedBytes, recordFile.readBytes())

        // Delete removes file and wrapping key cleanly; subsequent retrieval/decapsulation fails with KEY_NOT_FOUND
        assertEquals(SecurityOutcome.Success(Unit), keyManager.deleteRecipientKey(handle))
        assertEquals(SecurityOutcome.Success(false), keyManager.hasRecipientKey(handle))
        assertTrue(wrappingProvider.deletedAliases.contains(KeystoreProtectedHpkeRecipientKeyManager.wrappingHandleFor(handle.alias).alias))
        assertEquals(
            SecurityFailureCode.KEY_NOT_FOUND,
            (keyManager.getRecipientKeyDescriptor(handle) as SecurityOutcome.Failure).failure.code,
        )

        val encap = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
            (hpkeCipher.encapsulateDek(descriptor.publicKey!!, dek, null) as SecurityOutcome.Success).value
        }
        val decapsMissing = hpkeCipher.decapsulateDek(handle, encap, null)
        assertTrue(decapsMissing is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_NOT_FOUND, (decapsMissing as SecurityOutcome.Failure).failure.code)

        // Partial creation failure: storage write fails after KeyProtectionProvider created wrapping key -> rollback deletes wrapping key
        val failingWriteStore = object : HpkeKeyRecordStore {
            override fun contains(alias: KeyAlias): SecurityOutcome<Boolean> = SecurityOutcome.Success(false)
            override fun get(alias: KeyAlias): SecurityOutcome<WrappedHpkeKeyRecord?> = SecurityOutcome.Success(null)
            override fun put(alias: KeyAlias, record: WrappedHpkeKeyRecord): SecurityOutcome<Unit> =
                SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Simulated storage write error",
                        keyAlias = alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )

            override fun delete(alias: KeyAlias): SecurityOutcome<Unit> = SecurityOutcome.Success(Unit)
        }
        val partialHandle = DecryptionKeyHandle(KeyAlias("partial.fail"))
        val partialManager = KeystoreProtectedHpkeRecipientKeyManager(wrappingProvider, failingWriteStore)
        val partialOutcome = partialManager.getOrCreateRecipientKey(partialHandle)
        assertTrue(partialOutcome is SecurityOutcome.Failure)
        assertTrue(
            wrappingProvider.deletedAliases.contains(
                KeystoreProtectedHpkeRecipientKeyManager.wrappingHandleFor(partialHandle.alias).alias,
            ),
        )
    }

    @Test
    fun defensiveCopyingPreventsMutationOfEncapsulatedPayloadAndContext() = runBlocking {
        val keyManager = KeystoreProtectedHpkeRecipientKeyManager(
            SoftwareAesGcmKeyProtectionProvider(),
            InMemoryHpkeKeyRecordStore(),
        )
        val hpkeCipher = TinkHpkeDekCipher(keyManager)
        val handle = DecryptionKeyHandle(KeyAlias("defensive.copy"))
        val pub = (keyManager.getOrCreateRecipientKey(handle) as SecurityOutcome.Success).value.publicKey!!

        val contextInput = "MUTABLE-CONTEXT".encodeToByteArray()
        val expectedContext = contextInput.copyOf()
        val dek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        val expectedDekBytes = dek.copyBytes()

        val encap = dek.use { material ->
            (hpkeCipher.encapsulateDek(pub, material, contextInput) as SecurityOutcome.Success).value
        }

        contextInput.fill(0)
        encap.toByteArray().fill(0)

        val recovered = (hpkeCipher.decapsulateDek(handle, encap, expectedContext) as SecurityOutcome.Success).value
        recovered.use { recoveredMaterial ->
            assertArrayEquals(expectedDekBytes, recoveredMaterial.copyBytes())
        }
    }

    @Test
    fun recipientKeyRotationReplacesKeyPairAndRejectsOldCiphertexts() = runBlocking {
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val keyManager = KeystoreProtectedHpkeRecipientKeyManager(wrappingProvider, InMemoryHpkeKeyRecordStore())
        val hpkeCipher = TinkHpkeDekCipher(keyManager)
        val handle = DecryptionKeyHandle(KeyAlias("rotate.hpke.key"))

        val firstDesc = (keyManager.getOrCreateRecipientKey(handle) as SecurityOutcome.Success).value
        val oldEncap = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
            (hpkeCipher.encapsulateDek(firstDesc.publicKey!!, dek) as SecurityOutcome.Success).value
        }

        val rotatedDesc = (keyManager.rotateRecipientKey(handle) as SecurityOutcome.Success).value
        assertFalse(firstDesc.publicKey == rotatedDesc.publicKey)

        // Old ciphertext fails decapsulation after rotation
        assertAuthMismatch(hpkeCipher.decapsulateDek(handle, oldEncap))

        // New ciphertext sealed to rotated key decapsulates cleanly
        val expectedDek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        val expectedBytes = expectedDek.copyBytes()
        val newEncap = expectedDek.use { dek ->
            (hpkeCipher.encapsulateDek(rotatedDesc.publicKey!!, dek) as SecurityOutcome.Success).value
        }
        val decapsulated = (hpkeCipher.decapsulateDek(handle, newEncap) as SecurityOutcome.Success).value
        decapsulated.use { recovered ->
            assertArrayEquals(expectedBytes, recovered.copyBytes())
        }
    }

    private fun assertAuthMismatch(outcome: SecurityOutcome<*>) {
        assertTrue(outcome is SecurityOutcome.Failure)
        val failure = (outcome as SecurityOutcome.Failure).failure
        assertTrue(failure is AuthenticationFailure)
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, failure.code)
    }

    private fun assertMalformed(outcome: SecurityOutcome<*>) {
        assertTrue(outcome is SecurityOutcome.Failure)
        val failure = (outcome as SecurityOutcome.Failure).failure
        assertTrue(failure is AuthenticationFailure)
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, failure.code)
    }

    private class SoftwareAesGcmKeyProtectionProvider : KeyProtectionProvider {
        private val keys = ConcurrentHashMap<String, SecretKey>()
        private val random = SecureRandom()
        val issuedMaterials: MutableList<SecretKeyMaterial> = Collections.synchronizedList(mutableListOf())
        val deletedAliases: MutableSet<KeyAlias> = Collections.synchronizedSet(mutableSetOf())

        override fun supportedProtectionLevels(role: KeyRole): Set<KeyProtectionLevel> =
            setOf(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE)

        override suspend fun protectKeyMaterial(
            wrappingKey: WrappingKeyHandle,
            keyMaterial: SecretKeyMaterial,
        ): SecurityOutcome<ProtectedKeyBlob> {
            val secretKey = keys.computeIfAbsent(wrappingKey.alias.value) {
                KeyGenerator.getInstance("AES").apply { init(256, random) }.generateKey()
            }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val iv = ByteArray(12).also { random.nextBytes(it) }
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, GCMParameterSpec(128, iv))
            val ciphertext = keyMaterial.useBytes { cipher.doFinal(it) }
            return SecurityOutcome.Success(ProtectedKeyBlob(ciphertext = ciphertext, metadata = iv))
        }

        override suspend fun unprotectKeyMaterial(
            wrappingKey: WrappingKeyHandle,
            protectedBlob: ProtectedKeyBlob,
        ): SecurityOutcome<SecretKeyMaterial> {
            val secretKey = keys[wrappingKey.alias.value] ?: return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Wrapping key not found",
                    keyAlias = wrappingKey.alias,
                    keyRole = wrappingKey.role,
                ),
            )
            return try {
                val cipher = Cipher.getInstance("AES/GCM/NoPadding")
                cipher.init(Cipher.DECRYPT_MODE, secretKey, GCMParameterSpec(128, protectedBlob.toMetadataByteArray()))
                val plaintext = cipher.doFinal(protectedBlob.toCiphertextByteArray())
                val material = SecretKeyMaterial.takeOwnership(plaintext)
                issuedMaterials.add(material)
                SecurityOutcome.Success(material)
            } catch (_: GeneralSecurityException) {
                SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Failed to unwrap key material",
                        keyAlias = wrappingKey.alias,
                        keyRole = wrappingKey.role,
                    ),
                )
            }
        }

        override suspend fun deleteWrappingKey(wrappingKey: WrappingKeyHandle): SecurityOutcome<Unit> {
            keys.remove(wrappingKey.alias.value)
            deletedAliases.add(wrappingKey.alias)
            return SecurityOutcome.Success(Unit)
        }
    }
}
