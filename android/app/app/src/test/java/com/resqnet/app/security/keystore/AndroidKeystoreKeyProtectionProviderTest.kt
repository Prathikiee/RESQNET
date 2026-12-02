package com.resqnet.app.security.keystore

import android.os.Build
import android.security.keystore.KeyProperties
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.WrappingKeyHandle
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import android.security.keystore.StrongBoxUnavailableException
import java.io.InputStream
import java.io.OutputStream
import java.security.Key
import java.security.KeyStore
import java.security.KeyStoreSpi
import java.security.Provider
import java.security.ProviderException
import java.security.SecureRandom
import java.security.cert.Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.KeyGenerator
import javax.crypto.KeyGeneratorSpi
import javax.crypto.SecretKey
import javax.crypto.spec.SecretKeySpec

/**
 * Host JVM unit tests for [AndroidKeystoreKeyProtectionProvider] wrapping, error-mapping,
 * [AndroidKeystoreBackend] KeyInfo metadata validation/classification, concurrency, and
 * StrongBox fallback logic.
 *
 * Note: These JVM unit tests use an in-memory JCA AES-256-GCM test double for Keystore
 * key storage; they do NOT prove real hardware-backed Android Keystore behavior, which
 * is tested on Android devices in `androidTest`.
 */
class AndroidKeystoreKeyProtectionProviderTest {

    private class InMemoryAesWrappingBackend(
        var strongBoxCandidate: Boolean = false,
        var failStrongBoxGeneration: Boolean = false,
        var hardFailStrongBoxGeneration: Boolean = false,
        var failAllGeneration: Boolean = false,
        var deleteResult: Boolean = true,
        var throwOnLoad: RuntimeException? = null,
        var throwOnGenerate: RuntimeException? = null,
        var throwOnDelete: RuntimeException? = null,
        var generatedProtectionLevel: KeyProtectionLevel = KeyProtectionLevel.HARDWARE_TEE,
        var generatedHardwareBacked: Boolean = false,
    ) : WrappingKeyBackend {
        private val random = SecureRandom()
        private val keys = LinkedHashMap<String, WrappingKeyLoadResult>()
        val generationRequests = mutableListOf<Pair<String, Boolean>>()
        val deleteRequests = mutableListOf<String>()

        fun putCustomEntry(alias: String, entry: WrappingKeyLoadResult) {
            keys[alias] = entry
        }

        override fun isStrongBoxCandidateSupported(): Boolean = strongBoxCandidate

        override fun loadExistingWrappingKey(alias: String): WrappingKeyLoadResult {
            throwOnLoad?.let { throw it }
            return keys[alias] ?: WrappingKeyLoadResult.NotFound
        }

        override fun generateWrappingKey(
            alias: String,
            useStrongBox: Boolean,
        ): WrappingKeyGenerationResult {
            generationRequests.add(alias to useStrongBox)
            throwOnGenerate?.let { throw it }
            if (useStrongBox && hardFailStrongBoxGeneration) {
                return WrappingKeyGenerationResult.Failed("Simulated StrongBox key creation failure")
            }
            if (useStrongBox && failStrongBoxGeneration) {
                return WrappingKeyGenerationResult.StrongBoxUnavailable
            }
            if (failAllGeneration) {
                return WrappingKeyGenerationResult.Failed("Simulated Keystore failure")
            }
            val rawKey = ByteArray(32).also { random.nextBytes(it) }
            val secretKey: SecretKey = SecretKeySpec(rawKey, "AES")
            val level = if (useStrongBox) KeyProtectionLevel.HARDWARE_STRONGBOX else generatedProtectionLevel
            keys[alias] = WrappingKeyLoadResult.Found(
                key = secretKey,
                protectionLevel = level,
                isHardwareBacked = generatedHardwareBacked,
            )
            return WrappingKeyGenerationResult.Created(
                key = secretKey,
                protectionLevel = level,
                isHardwareBacked = generatedHardwareBacked,
            )
        }

        override fun deleteKey(alias: String): Boolean {
            deleteRequests.add(alias)
            throwOnDelete?.let { throw it }
            if (!deleteResult) return false
            keys.remove(alias)
            return true
        }
    }

    @Test
    fun keyInfoClassificationAndCompatibilityValidation_handleApi26AndApi29PlusAccurately() {
        val validMetadataApi29StrongBox = WrappingKeyMetadata(
            algorithm = "AES",
            keySizeBits = 256,
            blockModes = setOf("GCM"),
            encryptionPaddings = setOf("NoPadding"),
            purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            securityLevel = KeyProperties.SECURITY_LEVEL_STRONGBOX,
            isInsideSecureHardware = true,
        )
        assertTrue(AndroidKeystoreBackend.isCompatibleWrappingKey(validMetadataApi29StrongBox))
        assertEquals(
            KeyProtectionLevel.HARDWARE_STRONGBOX to true,
            AndroidKeystoreBackend.classifyProtectionLevel(
                validMetadataApi29StrongBox,
                sdkInt = Build.VERSION_CODES.Q,
            ),
        )

        val validMetadataApi29Tee = validMetadataApi29StrongBox.copy(
            securityLevel = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
        )
        assertEquals(
            KeyProtectionLevel.HARDWARE_TEE to true,
            AndroidKeystoreBackend.classifyProtectionLevel(
                validMetadataApi29Tee,
                sdkInt = Build.VERSION_CODES.Q,
            ),
        )

        val validMetadataApi29Software = validMetadataApi29StrongBox.copy(
            securityLevel = KeyProperties.SECURITY_LEVEL_SOFTWARE,
            isInsideSecureHardware = false,
        )
        assertEquals(
            KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE to false,
            AndroidKeystoreBackend.classifyProtectionLevel(
                validMetadataApi29Software,
                sdkInt = Build.VERSION_CODES.Q,
            ),
        )

        val validMetadataApi29Unknown = validMetadataApi29StrongBox.copy(
            securityLevel = KeyProperties.SECURITY_LEVEL_UNKNOWN,
            isInsideSecureHardware = false,
        )
        assertEquals(
            KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE to false,
            AndroidKeystoreBackend.classifyProtectionLevel(
                validMetadataApi29Unknown,
                sdkInt = Build.VERSION_CODES.TIRAMISU,
            ),
        )

        val validMetadataApi31UnknownSecure = validMetadataApi29StrongBox.copy(
            securityLevel = KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE,
            isInsideSecureHardware = true,
        )
        assertEquals(
            KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE to false,
            AndroidKeystoreBackend.classifyProtectionLevel(
                validMetadataApi31UnknownSecure,
                sdkInt = Build.VERSION_CODES.TIRAMISU,
            ),
        )

        // API 26-28 hardware vs software classification
        val api26Hardware = validMetadataApi29StrongBox.copy(
            securityLevel = null,
            isInsideSecureHardware = true,
        )
        assertEquals(
            KeyProtectionLevel.HARDWARE_TEE to true,
            AndroidKeystoreBackend.classifyProtectionLevel(
                api26Hardware,
                sdkInt = Build.VERSION_CODES.O,
            ),
        )
        val api28Software = validMetadataApi29StrongBox.copy(
            securityLevel = null,
            isInsideSecureHardware = false,
        )
        assertEquals(
            KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE to false,
            AndroidKeystoreBackend.classifyProtectionLevel(
                api28Software,
                sdkInt = Build.VERSION_CODES.P,
            ),
        )

        // Incompatible wrapping key property checks
        assertFalse(
            AndroidKeystoreBackend.isCompatibleWrappingKey(
                validMetadataApi29StrongBox.copy(algorithm = "RSA"),
            ),
        )
        assertFalse(
            AndroidKeystoreBackend.isCompatibleWrappingKey(
                validMetadataApi29StrongBox.copy(keySizeBits = 128),
            ),
        )
        assertFalse(
            AndroidKeystoreBackend.isCompatibleWrappingKey(
                validMetadataApi29StrongBox.copy(blockModes = setOf("CBC")),
            ),
        )
        assertFalse(
            AndroidKeystoreBackend.isCompatibleWrappingKey(
                validMetadataApi29StrongBox.copy(encryptionPaddings = setOf("PKCS7Padding")),
            ),
        )
        assertFalse(
            AndroidKeystoreBackend.isCompatibleWrappingKey(
                validMetadataApi29StrongBox.copy(purposes = KeyProperties.PURPOSE_ENCRYPT),
            ),
        )
        assertFalse(
            AndroidKeystoreBackend.isCompatibleWrappingKey(
                validMetadataApi29StrongBox.copy(purposes = KeyProperties.PURPOSE_DECRYPT),
            ),
        )
    }

    @Test
    fun protectAndUnprotect_roundTripsSecretKeyMaterialWithRandomizedNonces() = runBlocking {
        val backend = InMemoryAesWrappingBackend()
        val provider = AndroidKeystoreKeyProtectionProvider(
            backend = backend,
            ioDispatcher = Dispatchers.Unconfined,
            sdkIntProvider = { 33 },
        )
        val handle = WrappingKeyHandle(KeyAlias("resqnet-wrap-1"))
        val rawSecret = ByteArray(32) { (it + 1).toByte() }
        val inputMaterial = SecretKeyMaterial.fromCopy(rawSecret)

        val wrapped1 = provider.protectKeyMaterial(handle, inputMaterial)
        val wrapped2 = provider.protectKeyMaterial(handle, inputMaterial)
        inputMaterial.close()

        assertTrue(wrapped1 is SecurityOutcome.Success)
        assertTrue(wrapped2 is SecurityOutcome.Success)

        val blob1 = (wrapped1 as SecurityOutcome.Success).value
        val blob2 = (wrapped2 as SecurityOutcome.Success).value

        assertNotEquals(blob1, blob2)
        assertFalse(blob1.toMetadataByteArray().contentEquals(blob2.toMetadataByteArray()))
        assertEquals(1, backend.generationRequests.size)

        val unwrapped1 = provider.unprotectKeyMaterial(handle, blob1)
        val unwrapped2 = provider.unprotectKeyMaterial(handle, blob2)
        assertTrue(unwrapped1 is SecurityOutcome.Success)
        assertTrue(unwrapped2 is SecurityOutcome.Success)
        (unwrapped1 as SecurityOutcome.Success).value.use { recovered ->
            assertArrayEquals(rawSecret, recovered.copyBytes())
        }
        (unwrapped2 as SecurityOutcome.Success).value.use { recovered ->
            assertArrayEquals(rawSecret, recovered.copyBytes())
        }
    }

    @Test
    fun concurrentProtectCalls_onNewAliasGenerateWrappingKeyOnlyOnce() = runBlocking {
        val backend = InMemoryAesWrappingBackend()
        val provider = AndroidKeystoreKeyProtectionProvider(
            backend = backend,
            ioDispatcher = Dispatchers.Default,
        )
        val handle = WrappingKeyHandle(KeyAlias("resqnet-concurrent-wrap"))
        val secretBytes = "CONCURRENT_WRAP_SECRET_MATERIAL_32".encodeToByteArray()

        val results = (1..8).map {
            async(Dispatchers.Default) {
                SecretKeyMaterial.fromCopy(secretBytes).use { material ->
                    provider.protectKeyMaterial(handle, material)
                }
            }
        }.awaitAll()

        assertEquals(1, backend.generationRequests.size)
        results.forEach { outcome ->
            assertTrue(outcome is SecurityOutcome.Success)
            val blob = (outcome as SecurityOutcome.Success).value
            val unwrapped = provider.unprotectKeyMaterial(handle, blob)
            assertTrue(unwrapped is SecurityOutcome.Success)
            (unwrapped as SecurityOutcome.Success).value.use { recovered ->
                assertArrayEquals(secretBytes, recovered.copyBytes())
            }
        }
    }

    @Test
    fun unprotect_rejectsTamperedCiphertextTamperedIvAndMalformedMetadata() = runBlocking {
        val backend = InMemoryAesWrappingBackend()
        val provider = AndroidKeystoreKeyProtectionProvider(
            backend = backend,
            ioDispatcher = Dispatchers.Unconfined,
        )
        val handle = WrappingKeyHandle(KeyAlias("resqnet-wrap-tamper"))
        val rawSecret = byteArrayOf(0x0A, 0x0B, 0x0C, 0x0D, 0x0E)
        val blob = SecretKeyMaterial.fromCopy(rawSecret).use { material ->
            (provider.protectKeyMaterial(handle, material) as SecurityOutcome.Success).value
        }

        val badCiphertext = blob.toCiphertextByteArray().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
        val tamperedCtResult = provider.unprotectKeyMaterial(
            handle,
            ProtectedKeyBlob(ciphertext = badCiphertext, metadata = blob.toMetadataByteArray()),
        )
        assertTrue(tamperedCtResult is SecurityOutcome.Failure)
        val ctFailure = (tamperedCtResult as SecurityOutcome.Failure).failure
        assertTrue(ctFailure is AuthenticationFailure)
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, ctFailure.code)

        val badTag = blob.toCiphertextByteArray().apply {
            this[lastIndex] = (this[lastIndex].toInt() xor 0xFF).toByte()
        }
        val tamperedTagResult = provider.unprotectKeyMaterial(
            handle,
            ProtectedKeyBlob(ciphertext = badTag, metadata = blob.toMetadataByteArray()),
        )
        assertTrue(tamperedTagResult is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
            (tamperedTagResult as SecurityOutcome.Failure).failure.code,
        )

        val alteredIvMetadata = blob.toMetadataByteArray().apply {
            this[2] = (this[2].toInt() xor 0x01).toByte()
        }
        val wrongNonceResult = provider.unprotectKeyMaterial(
            handle,
            ProtectedKeyBlob(ciphertext = blob.toCiphertextByteArray(), metadata = alteredIvMetadata),
        )
        assertTrue(wrongNonceResult is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
            (wrongNonceResult as SecurityOutcome.Failure).failure.code,
        )

        val malformedMetaResult = provider.unprotectKeyMaterial(
            handle,
            ProtectedKeyBlob(ciphertext = blob.toCiphertextByteArray(), metadata = byteArrayOf(0x01, 0x05)),
        )
        assertTrue(malformedMetaResult is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            (malformedMetaResult as SecurityOutcome.Failure).failure.code,
        )
    }

    @Test
    fun unprotect_withDifferentWrappingKeyAlias_rejectsDueToAadMismatch() = runBlocking {
        val backend = InMemoryAesWrappingBackend()
        val provider = AndroidKeystoreKeyProtectionProvider(
            backend = backend,
            ioDispatcher = Dispatchers.Unconfined,
        )
        val handleA = WrappingKeyHandle(KeyAlias("alias-a"))
        val handleB = WrappingKeyHandle(KeyAlias("alias-b"))

        val blobA = SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3, 4)).use {
            (provider.protectKeyMaterial(handleA, it) as SecurityOutcome.Success).value
        }
        SecretKeyMaterial.fromCopy(byteArrayOf(5, 6, 7, 8)).use {
            provider.protectKeyMaterial(handleB, it)
        }

        val crossAliasResult = provider.unprotectKeyMaterial(handleB, blobA)
        assertTrue(crossAliasResult is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
            (crossAliasResult as SecurityOutcome.Failure).failure.code,
        )
    }

    @Test
    fun missingIncompatibleInvalidatedAndUnavailableKeys_failWithoutOverwritingOrDeleting() = runBlocking {
        val backend = InMemoryAesWrappingBackend()
        val provider = AndroidKeystoreKeyProtectionProvider(
            backend = backend,
            ioDispatcher = Dispatchers.Unconfined,
        )
        val missingHandle = WrappingKeyHandle(KeyAlias("missing-alias"))
        val sampleBlob = ProtectedKeyBlob(
            ciphertext = ByteArray(24) { 0x11 },
            metadata = AndroidKeystoreKeyProtectionProvider.encodeMetadata(ByteArray(12) { 0x22 }),
        )

        // Missing key -> KEY_NOT_FOUND on both unprotect and inspect, without generating
        val missingUnprotect = provider.unprotectKeyMaterial(missingHandle, sampleBlob)
        assertEquals(
            SecurityFailureCode.KEY_NOT_FOUND,
            (missingUnprotect as SecurityOutcome.Failure).failure.code,
        )
        val missingInspect = provider.inspectWrappingKey(missingHandle)
        assertEquals(
            SecurityFailureCode.KEY_NOT_FOUND,
            (missingInspect as SecurityOutcome.Failure).failure.code,
        )
        assertEquals(0, backend.generationRequests.size)

        // Incompatible existing key -> KEY_PURPOSE_MISMATCH on protect, unprotect, and inspect, and preserved
        val incompatibleHandle = WrappingKeyHandle(KeyAlias("wrong-alg-alias"))
        backend.putCustomEntry("wrong-alg-alias", WrappingKeyLoadResult.IncompatibleKey)
        val protectIncompatible = SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3)).use {
            provider.protectKeyMaterial(incompatibleHandle, it)
        }
        assertEquals(
            SecurityFailureCode.KEY_PURPOSE_MISMATCH,
            (protectIncompatible as SecurityOutcome.Failure).failure.code,
        )
        val unprotectIncompatible = provider.unprotectKeyMaterial(incompatibleHandle, sampleBlob)
        assertEquals(
            SecurityFailureCode.KEY_PURPOSE_MISMATCH,
            (unprotectIncompatible as SecurityOutcome.Failure).failure.code,
        )
        val inspectIncompatible = provider.inspectWrappingKey(incompatibleHandle)
        assertEquals(
            SecurityFailureCode.KEY_PURPOSE_MISMATCH,
            (inspectIncompatible as SecurityOutcome.Failure).failure.code,
        )
        val deleteIncompatible = provider.deleteWrappingKey(incompatibleHandle)
        assertEquals(
            SecurityFailureCode.KEY_PURPOSE_MISMATCH,
            (deleteIncompatible as SecurityOutcome.Failure).failure.code,
        )
        assertEquals(0, backend.generationRequests.size)
        assertEquals(0, backend.deleteRequests.size)
        assertEquals(
            WrappingKeyLoadResult.IncompatibleKey,
            backend.loadExistingWrappingKey("wrong-alg-alias"),
        )

        // Permanently invalidated -> KEY_PROTECTION_UNAVAILABLE across all entry points and preserved
        val invalidatedHandle = WrappingKeyHandle(KeyAlias("invalidated-alias"))
        backend.putCustomEntry("invalidated-alias", WrappingKeyLoadResult.PermanentlyInvalidated)
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (provider.inspectWrappingKey(invalidatedHandle) as SecurityOutcome.Failure).failure.code,
        )
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (provider.unprotectKeyMaterial(invalidatedHandle, sampleBlob) as SecurityOutcome.Failure).failure.code,
        )
        val protectInvalidated = SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3)).use {
            provider.protectKeyMaterial(invalidatedHandle, it)
        }
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (protectInvalidated as SecurityOutcome.Failure).failure.code,
        )
        assertEquals(0, backend.deleteRequests.size)

        // Unavailable -> KEY_PROTECTION_UNAVAILABLE on inspect, protect, and unprotect
        val unavailableHandle = WrappingKeyHandle(KeyAlias("unavailable-alias"))
        backend.putCustomEntry("unavailable-alias", WrappingKeyLoadResult.Unavailable("Keystore locked"))
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (provider.inspectWrappingKey(unavailableHandle) as SecurityOutcome.Failure).failure.code,
        )
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (provider.unprotectKeyMaterial(unavailableHandle, sampleBlob) as SecurityOutcome.Failure).failure.code,
        )
    }

    @Test
    fun strongBoxFallbackCompleteGenerationFailureAndNonFallbackFailure_behaveCorrectly() = runBlocking {
        // 1. StrongBoxUnavailable -> graceful fallback to TEE
        val fallbackBackend = InMemoryAesWrappingBackend(
            strongBoxCandidate = true,
            failStrongBoxGeneration = true,
            generatedProtectionLevel = KeyProtectionLevel.HARDWARE_TEE,
            generatedHardwareBacked = true,
        )
        val fallbackProvider = AndroidKeystoreKeyProtectionProvider(
            backend = fallbackBackend,
            ioDispatcher = Dispatchers.Unconfined,
        )
        val handle = WrappingKeyHandle(KeyAlias("fallback-wrap"))

        val outcome = SecretKeyMaterial.fromCopy(byteArrayOf(9, 8, 7, 6)).use {
            fallbackProvider.protectKeyMaterial(handle, it)
        }
        assertTrue(outcome is SecurityOutcome.Success)
        assertEquals(
            listOf("fallback-wrap" to true, "fallback-wrap" to false),
            fallbackBackend.generationRequests,
        )
        val status = (fallbackProvider.inspectWrappingKey(handle) as SecurityOutcome.Success).value
        assertEquals(KeyProtectionLevel.HARDWARE_TEE, status.protectionLevel)
        assertTrue(status.isHardwareBacked)

        // 2. Non-fallback StrongBox failure (Failed instead of StrongBoxUnavailable) -> fails without TEE retry
        val hardFailStrongBoxBackend = InMemoryAesWrappingBackend(
            strongBoxCandidate = true,
            hardFailStrongBoxGeneration = true,
        )
        val hardFailStrongBoxProvider = AndroidKeystoreKeyProtectionProvider(
            backend = hardFailStrongBoxBackend,
            ioDispatcher = Dispatchers.Unconfined,
        )
        val hardFailOutcome = SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3)).use {
            hardFailStrongBoxProvider.protectKeyMaterial(WrappingKeyHandle(KeyAlias("sb-hard-fail")), it)
        }
        assertTrue(hardFailOutcome is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (hardFailOutcome as SecurityOutcome.Failure).failure.code,
        )
        assertEquals(
            listOf("sb-hard-fail" to true),
            hardFailStrongBoxBackend.generationRequests,
        )

        // 3. Complete key-generation failure (even on TEE fallback)
        val completeFailBackend = InMemoryAesWrappingBackend(
            strongBoxCandidate = true,
            failStrongBoxGeneration = true,
            failAllGeneration = true,
        )
        val completeFailProvider = AndroidKeystoreKeyProtectionProvider(
            backend = completeFailBackend,
            ioDispatcher = Dispatchers.Unconfined,
        )
        val completeFailOutcome = SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3)).use {
            completeFailProvider.protectKeyMaterial(WrappingKeyHandle(KeyAlias("all-fail")), it)
        }
        assertTrue(completeFailOutcome is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (completeFailOutcome as SecurityOutcome.Failure).failure.code,
        )
        assertEquals(
            listOf("all-fail" to true, "all-fail" to false),
            completeFailBackend.generationRequests,
        )
    }

    @Test
    fun providerExceptionAndDeleteFailures_neverEscapeAndMapToSanitizedOutcome() = runBlocking {
        val sampleBlob = ProtectedKeyBlob(
            ciphertext = ByteArray(24) { 0x11 },
            metadata = AndroidKeystoreKeyProtectionProvider.encodeMetadata(ByteArray(12) { 0x22 }),
        )
        val handle = WrappingKeyHandle(KeyAlias("provider-err-alias"))

        // ProviderException during loadExistingWrappingKey
        val loadThrowProvider = AndroidKeystoreKeyProtectionProvider(
            backend = InMemoryAesWrappingBackend(
                throwOnLoad = ProviderException("SENSITIVE_RAW_PROVIDER_TRACE"),
            ),
            ioDispatcher = Dispatchers.Unconfined,
        )
        val inspectErr = loadThrowProvider.inspectWrappingKey(handle) as SecurityOutcome.Failure
        val protectErr = SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3)).use {
            loadThrowProvider.protectKeyMaterial(handle, it)
        } as SecurityOutcome.Failure
        val unprotectErr = loadThrowProvider.unprotectKeyMaterial(handle, sampleBlob) as SecurityOutcome.Failure

        listOf(inspectErr, protectErr, unprotectErr).forEach { outcome ->
            assertTrue(outcome.failure is KeyManagementFailure)
            assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, outcome.failure.code)
            assertFalse(outcome.failure.safeMessage.contains("SENSITIVE_RAW_PROVIDER_TRACE"))
            assertFalse(outcome.failure.toString().contains("SENSITIVE_RAW_PROVIDER_TRACE"))
        }

        // ProviderException during generateWrappingKey
        val genThrowProvider = AndroidKeystoreKeyProtectionProvider(
            backend = InMemoryAesWrappingBackend(
                throwOnGenerate = ProviderException("SENSITIVE_GEN_EXCEPTION_DETAIL"),
            ),
            ioDispatcher = Dispatchers.Unconfined,
        )
        val genErr = SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3)).use {
            genThrowProvider.protectKeyMaterial(handle, it)
        } as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, genErr.failure.code)
        assertFalse(genErr.failure.safeMessage.contains("SENSITIVE_GEN_EXCEPTION_DETAIL"))

        // ProviderException during cipher operation
        val cipherThrowEngine = object : AesGcmCipherEngine {
            override fun encrypt(key: SecretKey, plaintext: ByteArray, aad: ByteArray): EncryptedBlobParts =
                throw ProviderException("RAW_KEY_CIPHER_FAULT")

            override fun decrypt(key: SecretKey, iv: ByteArray, ciphertextWithTag: ByteArray, aad: ByteArray): ByteArray =
                throw ProviderException("RAW_KEY_DECRYPT_FAULT")
        }
        val cipherThrowBackend = InMemoryAesWrappingBackend()
        val cipherThrowProvider = AndroidKeystoreKeyProtectionProvider(
            backend = cipherThrowBackend,
            cipherEngine = cipherThrowEngine,
            ioDispatcher = Dispatchers.Unconfined,
        )
        val encErr = SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3)).use {
            cipherThrowProvider.protectKeyMaterial(handle, it)
        } as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, encErr.failure.code)
        assertFalse(encErr.failure.safeMessage.contains("RAW_KEY_CIPHER_FAULT"))

        val decErr = cipherThrowProvider.unprotectKeyMaterial(handle, sampleBlob) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, decErr.failure.code)
        assertFalse(decErr.failure.safeMessage.contains("RAW_KEY_DECRYPT_FAULT"))

        // deleteWrappingKey failure (boolean false and ProviderException)
        val deleteFalseProvider = AndroidKeystoreKeyProtectionProvider(
            backend = InMemoryAesWrappingBackend(deleteResult = false),
            ioDispatcher = Dispatchers.Unconfined,
        )
        val delFalseErr = deleteFalseProvider.deleteWrappingKey(handle) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, delFalseErr.failure.code)

        val deleteThrowProvider = AndroidKeystoreKeyProtectionProvider(
            backend = InMemoryAesWrappingBackend(
                throwOnDelete = ProviderException("SENSITIVE_DELETE_DETAIL"),
            ),
            ioDispatcher = Dispatchers.Unconfined,
        )
        val delThrowErr = deleteThrowProvider.deleteWrappingKey(handle) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, delThrowErr.failure.code)
        assertFalse(delThrowErr.failure.safeMessage.contains("SENSITIVE_DELETE_DETAIL"))
    }

    @Test
    fun defensiveCopying_closedInputAndSensitiveByteRedactionAreEnforced() = runBlocking {
        val backend = InMemoryAesWrappingBackend()
        val provider = AndroidKeystoreKeyProtectionProvider(
            backend = backend,
            ioDispatcher = Dispatchers.Unconfined,
        )
        val handle = WrappingKeyHandle(KeyAlias("copy-wrap"))
        val secretAscii = "RESQNET_TOP_SECRET_KEY_BYTES_32!"
        val secretBytes = secretAscii.encodeToByteArray()

        val closedMaterial = SecretKeyMaterial.fromCopy(secretBytes).apply { close() }
        val closedOutcome = provider.protectKeyMaterial(handle, closedMaterial)
        assertTrue(closedOutcome is SecurityOutcome.Failure)
        val closedFailure = (closedOutcome as SecurityOutcome.Failure).failure
        assertTrue(closedFailure is CryptographicOperationFailure)
        assertEquals(SecurityFailureCode.ENCRYPTION_FAILED, closedFailure.code)
        assertFalse(closedFailure.safeMessage.contains("RESQNET_TOP_SECRET"))

        val blob = SecretKeyMaterial.fromCopy(secretBytes).use { material ->
            (provider.protectKeyMaterial(handle, material) as SecurityOutcome.Success).value
        }
        val expectedCiphertext = blob.toCiphertextByteArray()
        val expectedMetadata = blob.toMetadataByteArray()

        // Mutating caller copies from blob does not affect internal state
        blob.toCiphertextByteArray().fill(0)
        blob.toMetadataByteArray().fill(0)
        assertArrayEquals(expectedCiphertext, blob.toCiphertextByteArray())
        assertArrayEquals(expectedMetadata, blob.toMetadataByteArray())

        // Redacted ProtectedKeyBlob toString does not contain plaintext or raw ciphertext bytes
        assertEquals(
            "ProtectedKeyBlob(ciphertextBytes=${expectedCiphertext.size}, metadataBytes=${expectedMetadata.size})",
            blob.toString(),
        )
        assertFalse(blob.toString().contains("RESQNET_TOP_SECRET"))

        val recoveredOutcome = provider.unprotectKeyMaterial(handle, blob)
        assertTrue(recoveredOutcome is SecurityOutcome.Success)
        (recoveredOutcome as SecurityOutcome.Success).value.use { recovered ->
            val recoveredCopy = recovered.copyBytes()
            assertArrayEquals(secretBytes, recoveredCopy)
            recoveredCopy.fill(0)
            // Original SecretKeyMaterial buffer remains intact until closed
            assertArrayEquals(secretBytes, recovered.copyBytes())

            val rendered = recovered.toString()
            assertEquals("SecretKeyMaterial(closed=false, sizeBytes=${secretBytes.size})", rendered)
            assertFalse(rendered.contains("RESQNET_TOP_SECRET"))
            assertFalse(rendered.contains("KEY_BYTES"))
        }

        val badBlob = ProtectedKeyBlob(
            ciphertext = blob.toCiphertextByteArray().apply { this[0] = (this[0].toInt() xor 0x42).toByte() },
            metadata = blob.toMetadataByteArray(),
        )
        val failOutcome = provider.unprotectKeyMaterial(handle, badBlob) as SecurityOutcome.Failure
        assertFalse(failOutcome.failure.toString().contains("RESQNET_TOP_SECRET"))
        assertFalse(failOutcome.failure.safeMessage.contains("RESQNET_TOP_SECRET"))
    }

    @Test
    fun supportedProtectionLevels_reflectApiLevelAndStrongBoxCapability() {
        val api26NoStrongBox = AndroidKeystoreKeyProtectionProvider(
            backend = InMemoryAesWrappingBackend(strongBoxCandidate = false),
            sdkIntProvider = { 26 },
        )
        assertEquals(
            setOf(KeyProtectionLevel.HARDWARE_TEE, KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE),
            api26NoStrongBox.supportedProtectionLevels(KeyRole.ENCRYPTION),
        )
        assertEquals(
            setOf(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE),
            api26NoStrongBox.supportedProtectionLevels(KeyRole.SIGNING),
        )

        val api33WithStrongBox = AndroidKeystoreKeyProtectionProvider(
            backend = InMemoryAesWrappingBackend(strongBoxCandidate = true),
            sdkIntProvider = { 33 },
        )
        assertTrue(
            KeyProtectionLevel.HARDWARE_STRONGBOX in api33WithStrongBox.supportedProtectionLevels(KeyRole.SIGNING),
        )
        assertTrue(
            KeyProtectionLevel.HARDWARE_TEE in api33WithStrongBox.supportedProtectionLevels(KeyRole.SIGNING),
        )
    }

    @Test
    fun androidKeystoreBackendCleansPartialAliasAndPropagatesUnexpectedErrorsWhilePreservingExistingKeys() {
        class ControlledBackendFatalError(message: String) : Error(message)
        class TestWrapSpec(val alias: String, val useStrongBox: Boolean) : AlgorithmParameterSpec
        class FakeWrappingProvider : Provider("FakeWrapProvider", 1.0, "Test")

        val entries = ConcurrentHashMap<String, Key>()
        val deletedAliases = mutableListOf<String>()

        val spi = object : KeyStoreSpi() {
            override fun engineGetKey(alias: String, password: CharArray?): Key? = entries[alias]
            override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
            override fun engineGetCertificate(alias: String): Certificate? = null
            override fun engineGetCreationDate(alias: String): Date? = null
            override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<out Certificate>?) {}
            override fun engineSetKeyEntry(alias: String, key: ByteArray?, chain: Array<out Certificate>?) {}
            override fun engineSetCertificateEntry(alias: String, cert: Certificate?) {}
            override fun engineDeleteEntry(alias: String) {
                deletedAliases.add(alias)
                entries.remove(alias)
            }

            override fun engineAliases(): Enumeration<String> = Collections.enumeration(entries.keys.toList())
            override fun engineContainsAlias(alias: String): Boolean = entries.containsKey(alias)
            override fun engineSize(): Int = entries.size
            override fun engineIsKeyEntry(alias: String): Boolean = entries.containsKey(alias)
            override fun engineIsCertificateEntry(alias: String): Boolean = false
            override fun engineGetCertificateAlias(cert: Certificate?): String? = null
            override fun engineStore(stream: OutputStream?, password: CharArray?) {}
            override fun engineLoad(stream: InputStream?, password: CharArray?) {}
        }
        val fakeKeyStore = object : KeyStore(spi, FakeWrappingProvider(), "FakeKeyStore") {}.apply { load(null) }

        var openKeyStoreError: Throwable? = null
        var failWithProviderException = false
        var throwFatalAfterPartialWrite = false
        var throwFatalDuringMetadataRead = false

        val genSpi = object : KeyGeneratorSpi() {
            private var currentAlias = ""

            override fun engineInit(random: SecureRandom?) {}
            override fun engineInit(params: AlgorithmParameterSpec?, random: SecureRandom?) {
                currentAlias = (params as TestWrapSpec).alias
            }

            override fun engineInit(keysize: Int, random: SecureRandom?) {}

            override fun engineGenerateKey(): SecretKey {
                val key = SecretKeySpec(ByteArray(32) { 0x11 }, "AES")
                // Simulate Keystore writing a partial entry before failure.
                entries[currentAlias] = key
                if (failWithProviderException) {
                    throw ProviderException("Simulated Keystore generation fault")
                }
                if (throwFatalAfterPartialWrite) {
                    throw ControlledBackendFatalError("Fatal error after partial key generation")
                }
                return key
            }
        }
        val fakeGenerator = object : KeyGenerator(genSpi, FakeWrappingProvider(), "AES") {}

        val backend = AndroidKeystoreBackend(
            keyStoreProvider = {
                openKeyStoreError?.let { throw it }
                fakeKeyStore
            },
            keyGeneratorProvider = { fakeGenerator },
            keySpecFactory = { alias, useStrongBox -> TestWrapSpec(alias, useStrongBox) },
            metadataReader = {
                if (throwFatalDuringMetadataRead) {
                    throw ControlledBackendFatalError("Fatal error inspecting metadata")
                }
                WrappingKeyMetadata(
                    algorithm = "AES",
                    keySizeBits = 256,
                    blockModes = setOf("GCM"),
                    encryptionPaddings = setOf("NoPadding"),
                    purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                    securityLevel = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                    isInsideSecureHardware = true,
                )
            },
        )

        // 1. Expected ProviderException cleans partial alias & returns sanitized Failed
        failWithProviderException = true
        val providerFail = backend.generateWrappingKey("partial.provider.fail", useStrongBox = false)
        assertTrue(providerFail is WrappingKeyGenerationResult.Failed)
        assertFalse(fakeKeyStore.containsAlias("partial.provider.fail"))
        assertTrue(deletedAliases.contains("partial.provider.fail"))

        // 2. Fatal error after partial alias write cleans partial alias AND propagates fatal error
        failWithProviderException = false
        throwFatalAfterPartialWrite = true
        var fatalGenPropagated = false
        try {
            backend.generateWrappingKey("partial.fatal.gen", useStrongBox = false)
        } catch (_: ControlledBackendFatalError) {
            fatalGenPropagated = true
        }
        assertTrue(fatalGenPropagated)
        assertFalse(fakeKeyStore.containsAlias("partial.fatal.gen"))
        assertTrue(deletedAliases.contains("partial.fatal.gen"))

        // 3. Fatal error during metadata read after generateKey cleans partial alias AND propagates fatal error
        throwFatalAfterPartialWrite = false
        throwFatalDuringMetadataRead = true
        var fatalMetaPropagated = false
        try {
            backend.generateWrappingKey("partial.fatal.meta", useStrongBox = false)
        } catch (_: ControlledBackendFatalError) {
            fatalMetaPropagated = true
        }
        assertTrue(fatalMetaPropagated)
        assertFalse(fakeKeyStore.containsAlias("partial.fatal.meta"))
        assertTrue(deletedAliases.contains("partial.fatal.meta"))

        // 4. Pre-existing key alias is preserved (never deleted or overwritten)
        throwFatalDuringMetadataRead = false
        val preExistingKey = SecretKeySpec(ByteArray(32) { 0x77 }, "AES")
        entries["pre.existing.alias"] = preExistingKey
        val preExistingResult = backend.generateWrappingKey("pre.existing.alias", useStrongBox = false)
        assertTrue(preExistingResult is WrappingKeyGenerationResult.Failed)
        assertTrue(fakeKeyStore.containsAlias("pre.existing.alias"))
        assertFalse(deletedAliases.contains("pre.existing.alias"))

        // 5. Fatal error in keyStoreProvider propagates rather than returning Unavailable / Failed
        openKeyStoreError = ControlledBackendFatalError("Fatal KeyStore open error")
        var openFatalPropagated = false
        try {
            backend.loadExistingWrappingKey("pre.existing.alias")
        } catch (_: ControlledBackendFatalError) {
            openFatalPropagated = true
        }
        assertTrue(openFatalPropagated)
        openKeyStoreError = null
    }

    @Test
    fun androidKeystoreBackendDoesNotMaskCleanupFailuresOrDeleteUnownedConcurrentAliases() {
        class TestWrapSpec(val alias: String, val useStrongBox: Boolean) : AlgorithmParameterSpec
        class FakeWrappingProvider : Provider("FakeWrapProvider2", 1.0, "Test")

        val entries = ConcurrentHashMap<String, Key>()
        val deletedAliases = mutableListOf<String>()
        var failDeleteEntry = false

        val spi = object : KeyStoreSpi() {
            override fun engineGetKey(alias: String, password: CharArray?): Key? = entries[alias]
            override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
            override fun engineGetCertificate(alias: String): Certificate? = null
            override fun engineGetCreationDate(alias: String): Date? = null
            override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<out Certificate>?) {}
            override fun engineSetKeyEntry(alias: String, key: ByteArray?, chain: Array<out Certificate>?) {}
            override fun engineSetCertificateEntry(alias: String, cert: Certificate?) {}
            override fun engineDeleteEntry(alias: String) {
                deletedAliases.add(alias)
                if (failDeleteEntry) {
                    throw ProviderException("Simulated Keystore delete failure")
                }
                entries.remove(alias)
            }

            override fun engineAliases(): Enumeration<String> = Collections.enumeration(entries.keys.toList())
            override fun engineContainsAlias(alias: String): Boolean = entries.containsKey(alias)
            override fun engineSize(): Int = entries.size
            override fun engineIsKeyEntry(alias: String): Boolean = entries.containsKey(alias)
            override fun engineIsCertificateEntry(alias: String): Boolean = false
            override fun engineGetCertificateAlias(cert: Certificate?): String? = null
            override fun engineStore(stream: OutputStream?, password: CharArray?) {}
            override fun engineLoad(stream: InputStream?, password: CharArray?) {}
        }
        val fakeKeyStore = object : KeyStore(spi, FakeWrappingProvider(), "FakeKeyStore") {}.apply { load(null) }

        var throwBeforeGenerate = false
        var failStrongBoxWithPartial = false
        var returnIncompatibleMetadata = false

        val genSpi = object : KeyGeneratorSpi() {
            private var currentAlias = ""
            override fun engineInit(random: SecureRandom?) {}
            override fun engineInit(params: AlgorithmParameterSpec?, random: SecureRandom?) {
                currentAlias = (params as TestWrapSpec).alias
            }

            override fun engineInit(keysize: Int, random: SecureRandom?) {}
            override fun engineGenerateKey(): SecretKey {
                val key = SecretKeySpec(ByteArray(32) { 0x22 }, "AES")
                entries[currentAlias] = key
                if (failStrongBoxWithPartial) {
                    throw StrongBoxUnavailableException("StrongBox unavailable after partial write")
                }
                return key
            }
        }
        val fakeGenerator = object : KeyGenerator(genSpi, FakeWrappingProvider(), "AES") {}

        val backend = AndroidKeystoreBackend(
            keyStoreProvider = { fakeKeyStore },
            keyGeneratorProvider = { fakeGenerator },
            keySpecFactory = { alias, useStrongBox ->
                if (throwBeforeGenerate) {
                    // Simulate another caller creating the alias concurrently before generateKey() starts.
                    entries[alias] = SecretKeySpec(ByteArray(32) { 0x99.toByte() }, "AES")
                    throw ProviderException("Failure before generateKey()")
                }
                TestWrapSpec(alias, useStrongBox)
            },
            metadataReader = {
                WrappingKeyMetadata(
                    algorithm = if (returnIncompatibleMetadata) "DES" else "AES",
                    keySizeBits = 256,
                    blockModes = setOf("GCM"),
                    encryptionPaddings = setOf("NoPadding"),
                    purposes = KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
                    securityLevel = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                    isInsideSecureHardware = true,
                )
            },
        )

        // 1. Failure before generateKey() does NOT delete an alias created concurrently in the meantime
        throwBeforeGenerate = true
        val concurrentAlias = "concurrent.unowned.wrap"
        val preGenResult = backend.generateWrappingKey(concurrentAlias, useStrongBox = false)
        assertTrue(preGenResult is WrappingKeyGenerationResult.Failed)
        assertTrue(fakeKeyStore.containsAlias(concurrentAlias))
        assertFalse(deletedAliases.contains(concurrentAlias))

        // 2. Cleanup failure after StrongBoxUnavailable returns Failed (never StrongBoxUnavailable)
        throwBeforeGenerate = false
        failStrongBoxWithPartial = true
        failDeleteEntry = true
        val sbCleanupFail = backend.generateWrappingKey("sb.wrap.cleanup.fail", useStrongBox = true)
        assertTrue(sbCleanupFail is WrappingKeyGenerationResult.Failed)
        assertTrue(fakeKeyStore.containsAlias("sb.wrap.cleanup.fail"))

        // 3. Incompatible generated metadata cleans up partial alias cleanly
        failStrongBoxWithPartial = false
        failDeleteEntry = false
        returnIncompatibleMetadata = true
        val incompatibleResult = backend.generateWrappingKey("incompat.wrap.cleanup", useStrongBox = false)
        assertTrue(incompatibleResult is WrappingKeyGenerationResult.Failed)
        assertFalse(fakeKeyStore.containsAlias("incompat.wrap.cleanup"))
        assertTrue(deletedAliases.contains("incompat.wrap.cleanup"))
    }
}
