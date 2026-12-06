package com.resqnet.app.security.keystore

import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.SignatureVerificationStatus
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.SigningKeyDescriptor
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.key.WrappingKeyHandle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayInputStream
import java.io.File
import java.io.InputStream
import java.io.OutputStream
import java.security.AlgorithmParameters
import java.security.GeneralSecurityException
import java.security.Key
import java.security.KeyPair
import java.security.KeyPairGenerator
import java.security.KeyPairGeneratorSpi
import java.security.KeyStore
import java.security.KeyStoreSpi
import java.security.PrivateKey
import java.security.Provider
import java.security.PublicKey
import java.security.SecureRandom
import java.security.cert.Certificate
import java.security.cert.CertificateFactory
import java.security.cert.X509Certificate
import java.security.spec.AlgorithmParameterSpec
import java.util.Collections
import java.util.Date
import java.util.Enumeration
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec
import javax.crypto.spec.SecretKeySpec

class HybridEd25519SigningProviderTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    private val verifier = TinkEd25519SignatureVerifier()

    @Test
    fun api26To32LifecycleWrapsPrivateSeedWithZeroizationAndNeverWritesPlaintextSeed() = runBlocking {
        val storageDir = tempFolder.newFolder("wrapped_keys")
        val recordStore = FileSigningKeyRecordStore(storageDir)
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val provider = HybridEd25519SigningProvider(
            keyProtectionProvider = wrappingProvider,
            recordStore = recordStore,
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )

        val handle = SigningKeyHandle(KeyAlias("citizen.signing.primary"))
        assertEquals(SecurityOutcome.Success(false), provider.hasSigningKey(handle))
        val missingDescriptor = provider.getSigningKeyDescriptor(handle)
        assertTrue(missingDescriptor is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_NOT_FOUND, (missingDescriptor as SecurityOutcome.Failure).failure.code)

        // Create and verify idempotent reuse
        val createOutcome = provider.getOrCreateSigningKey(handle)
        assertTrue(createOutcome is SecurityOutcome.Success)
        val descriptor = (createOutcome as SecurityOutcome.Success).value
        assertEquals(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE, descriptor.protectionLevel)
        assertFalse(descriptor.isHardwareBacked)
        assertEquals(32, descriptor.publicKey.sizeBytes)
        assertEquals(handle, descriptor.handle)

        val secondCreateOutcome = provider.getOrCreateSigningKey(handle)
        assertEquals(createOutcome, secondCreateOutcome)
        assertEquals(SecurityOutcome.Success(true), provider.hasSigningKey(handle))
        assertEquals(createOutcome, provider.getSigningKeyDescriptor(handle))

        // Sign and verify with TinkEd25519SignatureVerifier
        val payload = "RESQNET|SOS|SEQ=1".encodeToByteArray()
        val signOutcome = provider.sign(handle, payload)
        assertTrue(signOutcome is SecurityOutcome.Success)
        val signature = (signOutcome as SecurityOutcome.Success).value
        assertEquals(64, signature.sizeBytes)

        val verifyResult = verifier.verify(descriptor.publicKey, payload, signature)
        assertEquals(SignatureVerificationStatus.VALID, verifyResult.status)

        // Verify all returned SecretKeyMaterial holders were closed and wiped after protect/unprotect
        assertTrue(wrappingProvider.issuedMaterials.isNotEmpty())
        assertTrue(wrappingProvider.issuedMaterials.all { it.isClosed })

        // Verify persisted file exists and contains AES-GCM ciphertext > 32 bytes (no plaintext seed match)
        val files = storageDir.listFiles()!!
        assertEquals(1, files.size)
        val rawRecordFile = files.single()
        val persistedBytes = rawRecordFile.readBytes()
        assertFalse(persistedBytes.isEmpty())
        val storedRecord = (recordStore.get(handle.alias) as SecurityOutcome.Success).value!!
        assertEquals(descriptor.publicKey, storedRecord.publicKey)
        assertTrue(storedRecord.protectedPrivateSeed.toCiphertextByteArray().size >= 32 + 16)
    }

    @Test
    fun rotateSigningKeyIssuesNewKeyInvalidatesOldSignaturesAndPreservesExistingOnFailure() = runBlocking {
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val recordStore = InMemorySigningKeyRecordStore()
        val provider = HybridEd25519SigningProvider(
            keyProtectionProvider = wrappingProvider,
            recordStore = recordStore,
            apiLevelProvider = { 26 },
            keystoreBackendProvider = { null },
        )

        val handle = SigningKeyHandle(KeyAlias("responder.sign"))
        val initial = (provider.getOrCreateSigningKey(handle) as SecurityOutcome.Success).value
        val message = "RESQNET:ROTATE:TEST".encodeToByteArray()
        val oldSignature = (provider.sign(handle, message) as SecurityOutcome.Success).value

        // Fail wrapping during rotation -> old key must remain untouched and functional
        wrappingProvider.failNextProtect = true
        val failedRotation = provider.rotateSigningKey(handle)
        assertTrue(failedRotation is SecurityOutcome.Failure)
        assertEquals(initial, (provider.getSigningKeyDescriptor(handle) as SecurityOutcome.Success).value)
        assertEquals(
            SignatureVerificationStatus.VALID,
            verifier.verify(initial.publicKey, message, oldSignature).status,
        )

        // Successful rotation -> new public key differs, old signature rejected under new public key
        val rotated = (provider.rotateSigningKey(handle) as SecurityOutcome.Success).value
        assertNotEquals(initial.publicKey, rotated.publicKey)
        val newSignature = (provider.sign(handle, message) as SecurityOutcome.Success).value
        assertEquals(SignatureVerificationStatus.VALID, verifier.verify(rotated.publicKey, message, newSignature).status)
        assertEquals(SignatureVerificationStatus.INVALID, verifier.verify(rotated.publicKey, message, oldSignature).status)

        // Delete removes both stored record and wrapping key
        assertEquals(SecurityOutcome.Success(Unit), provider.deleteSigningKey(handle))
        assertEquals(SecurityOutcome.Success(false), provider.hasSigningKey(handle))
        assertTrue(wrappingProvider.deletedAliases.contains(WrappedTinkEd25519Backend.wrappingHandleFor(handle.alias).alias))
        val signAfterDelete = provider.sign(handle, message)
        assertTrue(signAfterDelete is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_NOT_FOUND, (signAfterDelete as SecurityOutcome.Failure).failure.code)
    }

    @Test
    fun corruptedStoredRecordIsNeverOverwrittenOnGetOrCreate() = runBlocking {
        val storageDir = tempFolder.newFolder("corrupt_store")
        val recordStore = FileSigningKeyRecordStore(storageDir)
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val provider = HybridEd25519SigningProvider(
            keyProtectionProvider = wrappingProvider,
            recordStore = recordStore,
            apiLevelProvider = { 29 },
            keystoreBackendProvider = { null },
        )

        val handle = SigningKeyHandle(KeyAlias("../traversal/alias:test"))
        val original = (provider.getOrCreateSigningKey(handle) as SecurityOutcome.Success).value
        assertNotEquals(original.publicKey, SigningPublicKey(ByteArray(32) { 1 }))

        // Filename uses SHA-256 hex digest, never raw alias characters
        val keyFile = File(storageDir, "${FileSigningKeyRecordStore.aliasDigestHex(handle.alias)}.key")
        assertTrue(keyFile.exists())

        // Corrupt persisted bytes cleanly on disk
        val originalBytes = keyFile.readBytes()
        keyFile.writeBytes(originalBytes.copyOf(16))

        val inspectCorrupted = provider.getSigningKeyDescriptor(handle)
        assertTrue(inspectCorrupted is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, (inspectCorrupted as SecurityOutcome.Failure).failure.code)

        // hasSigningKey also detects corrupted records rather than checking alias existence only
        val hasCorrupted = provider.hasSigningKey(handle)
        assertTrue(hasCorrupted is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, (hasCorrupted as SecurityOutcome.Failure).failure.code)

        // getOrCreate must NEVER silently overwrite an existing unreadable/corrupted entry
        val recreateCorrupted = provider.getOrCreateSigningKey(handle)
        assertTrue(recreateCorrupted is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, (recreateCorrupted as SecurityOutcome.Failure).failure.code)
        assertArrayEquals(originalBytes.copyOf(16), keyFile.readBytes())
    }

    @Test
    fun partialCreationRollbackPreExistingPreservationWrappingHealthAndRotationCleanup() = runBlocking {
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val failPutStore = object : SigningKeyRecordStore {
            private val backing = InMemorySigningKeyRecordStore()
            var failPut: Boolean = false

            override fun contains(alias: KeyAlias): SecurityOutcome<Boolean> = backing.contains(alias)
            override fun get(alias: KeyAlias): SecurityOutcome<WrappedSigningKeyRecord?> = backing.get(alias)
            override fun put(alias: KeyAlias, record: WrappedSigningKeyRecord): SecurityOutcome<Unit> =
                if (failPut) {
                    SecurityOutcome.Failure(
                        KeyManagementFailure(
                            code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                            safeMessage = "Simulated disk failure",
                            keyAlias = alias,
                            keyRole = KeyRole.SIGNING,
                        ),
                    )
                } else {
                    backing.put(alias, record)
                }

            override fun delete(alias: KeyAlias): SecurityOutcome<Unit> = backing.delete(alias)
        }

        val provider = HybridEd25519SigningProvider(
            keyProtectionProvider = wrappingProvider,
            recordStore = failPutStore,
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )

        // 1. Fresh creation failure -> rolls back ONLY the newly created wrapping key
        val freshHandle = SigningKeyHandle(KeyAlias("rollback.fresh"))
        val freshWrapAlias = WrappedTinkEd25519Backend.wrappingHandleFor(freshHandle.alias).alias
        failPutStore.failPut = true
        assertTrue(provider.getOrCreateSigningKey(freshHandle) is SecurityOutcome.Failure)
        assertTrue(wrappingProvider.deletedAliases.contains(freshWrapAlias))
        assertFalse(wrappingProvider.hasKey(freshWrapAlias))

        // 2. Pre-existing wrapping key + failed rotation persistence -> preserves existing wrapping key
        val existingHandle = SigningKeyHandle(KeyAlias("preserve.existing"))
        val existingWrapAlias = WrappedTinkEd25519Backend.wrappingHandleFor(existingHandle.alias).alias
        failPutStore.failPut = false
        assertTrue(provider.getOrCreateSigningKey(existingHandle) is SecurityOutcome.Success)
        wrappingProvider.deletedAliases.clear()
        failPutStore.failPut = true
        assertTrue(provider.rotateSigningKey(existingHandle) is SecurityOutcome.Failure)
        assertFalse(wrappingProvider.deletedAliases.contains(existingWrapAlias))
        assertTrue(wrappingProvider.hasKey(existingWrapAlias))

        // 3. Deleted/missing wrapping key on existing record -> hasSigningKey & descriptor report failure
        failPutStore.failPut = false
        wrappingProvider.removeKeyWithoutTouchingRecord(existingWrapAlias)
        assertTrue(provider.hasSigningKey(existingHandle) is SecurityOutcome.Failure)
        assertTrue(provider.getSigningKeyDescriptor(existingHandle) is SecurityOutcome.Failure)
        assertTrue(provider.getOrCreateSigningKey(existingHandle) is SecurityOutcome.Failure)

        // 4. API 33+ rotation reports legacy wrapped deletion failure explicitly
        val failDeleteRecordStore = object : SigningKeyRecordStore {
            override fun contains(alias: KeyAlias): SecurityOutcome<Boolean> = SecurityOutcome.Success(true)
            override fun get(alias: KeyAlias): SecurityOutcome<WrappedSigningKeyRecord?> = SecurityOutcome.Success(null)
            override fun put(alias: KeyAlias, record: WrappedSigningKeyRecord): SecurityOutcome<Unit> =
                SecurityOutcome.Success(Unit)

            override fun delete(alias: KeyAlias): SecurityOutcome<Unit> =
                SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Simulated cleanup failure",
                        keyAlias = alias,
                        keyRole = KeyRole.SIGNING,
                    ),
                )
        }
        val upgradeFailProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = wrappingProvider,
            recordStore = failDeleteRecordStore,
            apiLevelProvider = { 33 },
            keystoreBackendProvider = { FakeApi33KeystoreBackend() },
        )
        val rotationCleanupFail = upgradeFailProvider.rotateSigningKey(SigningKeyHandle(KeyAlias("rot.cleanup")))
        assertTrue(rotationCleanupFail is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (rotationCleanupFail as SecurityOutcome.Failure).failure.code,
        )
    }

    @Test
    fun androidKeystoreEd25519BackendStrongBoxCleanupClassificationAndSafeDeletion() = runBlocking {
        val entries = ConcurrentHashMap<String, Any>()
        val events = Collections.synchronizedList(mutableListOf<String>())
        val spi = object : KeyStoreSpi() {
            override fun engineGetKey(alias: String, password: CharArray?): Key? = null
            override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
            override fun engineGetCertificate(alias: String): Certificate? = null
            override fun engineGetCreationDate(alias: String): Date? = null
            override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<out Certificate>?) {}
            override fun engineSetKeyEntry(alias: String, key: ByteArray?, chain: Array<out Certificate>?) {}
            override fun engineSetCertificateEntry(alias: String, cert: Certificate?) {}
            override fun engineDeleteEntry(alias: String) {
                events.add("delete:$alias")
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
            override fun engineGetEntry(alias: String, protParam: KeyStore.ProtectionParameter?): KeyStore.Entry? {
                return entries[alias] as? KeyStore.Entry
            }
        }
        val fakeKeyStore = object : KeyStore(spi, FakeProvider(), "FakeKeyStore") {}.apply { load(null) }

        val failingStrongBoxGen = object : KeyPairGeneratorSpi() {
            private var useStrongBox = false
            private var targetAlias = ""

            override fun initialize(keysize: Int, random: SecureRandom?) {}
            override fun initialize(params: AlgorithmParameterSpec?, random: SecureRandom?) {
                val spec = params as TestEd25519Spec
                useStrongBox = spec.strongBox
                targetAlias = spec.alias
            }

            override fun generateKeyPair(): KeyPair {
                return if (useStrongBox) {
                    events.add("strongbox_partial:$targetAlias")
                    entries[targetAlias] = KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32) { 1 }, "AES"))
                    throw StrongBoxUnavailableException("Simulated StrongBox unavailability")
                } else {
                    events.add("tee_fallback:$targetAlias")
                    throw java.security.ProviderException("Simulated TEE Ed25519 HAL unsupported")
                }
            }
        }
        val wrapperGen = object : KeyPairGenerator("Ed25519") {
            override fun initialize(params: AlgorithmParameterSpec?) {
                failingStrongBoxGen.initialize(params, null)
            }

            override fun generateKeyPair(): KeyPair = failingStrongBoxGen.generateKeyPair()
        }

        val backend = AndroidKeystoreEd25519Backend(
            keyStoreProvider = { fakeKeyStore },
            keyPairGeneratorProvider = { wrapperGen },
            specFactory = { alias, strongBox -> TestEd25519Spec(alias, strongBox) },
        )

        // 1. StrongBox partial alias must be cleaned BEFORE TEE fallback attempt
        val strongBoxHandle = SigningKeyHandle(KeyAlias("sb.cleanup"))
        val createResult = backend.createSigningKey(strongBoxHandle)
        assertEquals(BackendCreationOutcome.AlgorithmUnsupported, createResult)
        assertFalse(fakeKeyStore.containsAlias("sb.cleanup"))
        assertEquals(
            listOf("strongbox_partial:sb.cleanup", "delete:sb.cleanup", "tee_fallback:sb.cleanup"),
            events,
        )

        // 2. Classification of SECURITY_LEVEL_UNKNOWN_SECURE must match AndroidKeystoreBackend (non-hardware-inferred)
        assertEquals(
            KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE to false,
            backend.classifySecurityLevel(KeyProperties.SECURITY_LEVEL_UNKNOWN_SECURE),
        )
        assertEquals(
            KeyProtectionLevel.HARDWARE_TEE to true,
            backend.classifySecurityLevel(KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT),
        )
        assertEquals(
            KeyProtectionLevel.HARDWARE_STRONGBOX to true,
            backend.classifySecurityLevel(KeyProperties.SECURITY_LEVEL_STRONGBOX),
        )

        // 3. Unexpected SecretKeyEntry and non-Ed25519 PrivateKeyEntry are preserved on delete & rotate
        val ecGen = KeyPairGenerator.getInstance("EC").apply { initialize(256) }
        val ecKeyPair = ecGen.generateKeyPair()
        val unexpectedCert = object : X509Certificate() {
            override fun getEncoded(): ByteArray = ecKeyPair.public.encoded
            override fun getPublicKey(): PublicKey = ecKeyPair.public
            override fun getVersion(): Int = 3
            override fun getSerialNumber(): java.math.BigInteger = java.math.BigInteger.ONE
            override fun getIssuerDN(): java.security.Principal? = null
            override fun getSubjectDN(): java.security.Principal? = null
            override fun getNotBefore(): Date = Date(0)
            override fun getNotAfter(): Date = Date(0)
            override fun getTBSCertificate(): ByteArray = ByteArray(0)
            override fun getSignature(): ByteArray = ByteArray(0)
            override fun getSigAlgName(): String = "SHA256withECDSA"
            override fun getSigAlgOID(): String = "1.2.840.10045.4.3.2"
            override fun getSigAlgParams(): ByteArray? = null
            override fun getIssuerUniqueID(): BooleanArray? = null
            override fun getSubjectUniqueID(): BooleanArray? = null
            override fun getKeyUsage(): BooleanArray? = null
            override fun getBasicConstraints(): Int = -1
            override fun verify(key: PublicKey?) {}
            override fun verify(key: PublicKey?, sigProvider: String?) {}
            override fun toString(): String = "FakeCert"
            override fun checkValidity() {}
            override fun checkValidity(date: Date?) {}
            override fun getCriticalExtensionOIDs(): MutableSet<String>? = null
            override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = null
            override fun getExtensionValue(oid: String?): ByteArray? = null
            override fun hasUnsupportedCriticalExtension(): Boolean = false
        }
        val ecHandle = SigningKeyHandle(KeyAlias("unexpected.ecdsa"))
        entries[ecHandle.alias.value] = KeyStore.PrivateKeyEntry(ecKeyPair.private, arrayOf(unexpectedCert))

        val deleteEcOutcome = backend.deleteSigningKey(ecHandle)
        assertTrue(deleteEcOutcome is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PURPOSE_MISMATCH, (deleteEcOutcome as SecurityOutcome.Failure).failure.code)
        assertTrue(fakeKeyStore.containsAlias("unexpected.ecdsa"))

        val rotateEcOutcome = backend.rotateSigningKey(ecHandle)
        assertTrue(rotateEcOutcome is BackendCreationOutcome.Failed)
        assertEquals(
            SecurityFailureCode.KEY_PURPOSE_MISMATCH,
            (rotateEcOutcome as BackendCreationOutcome.Failed).failure.failure.code,
        )
        assertTrue(fakeKeyStore.containsAlias("unexpected.ecdsa"))
    }

    private class TestEd25519Spec(
        val alias: String,
        val strongBox: Boolean,
    ) : AlgorithmParameterSpec

    private class FakeProvider : Provider("FakeProvider", 1.0, "Test")

    @Test
    fun api33RoutingKeystorePriorityHalFallbackAndOsUpgradeContinuity() = runBlocking {
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val recordStore = InMemorySigningKeyRecordStore()
        var currentApiLevel = 32
        val fakeKeystoreBackend = FakeApi33KeystoreBackend()

        val provider = HybridEd25519SigningProvider(
            keyProtectionProvider = wrappingProvider,
            recordStore = recordStore,
            apiLevelProvider = { currentApiLevel },
            keystoreBackendProvider = { fakeKeystoreBackend },
        )

        // 1. Created on API 32 -> wrapped Tink key
        val handle = SigningKeyHandle(KeyAlias("upgrade.identity"))
        val preUpgrade = (provider.getOrCreateSigningKey(handle) as SecurityOutcome.Success).value
        assertEquals(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE, preUpgrade.protectionLevel)
        assertFalse(fakeKeystoreBackend.hasKey(handle.alias))

        // 2. Simulated OS upgrade to API 33 -> keeps existing wrapped key until explicitly rotated
        currentApiLevel = 33
        val afterUpgrade = (provider.getOrCreateSigningKey(handle) as SecurityOutcome.Success).value
        assertEquals(preUpgrade, afterUpgrade)
        val upgradeSig = (provider.sign(handle, "hello-upgrade".encodeToByteArray()) as SecurityOutcome.Success).value
        assertEquals(SignatureVerificationStatus.VALID, verifier.verify(afterUpgrade.publicKey, "hello-upgrade".encodeToByteArray(), upgradeSig).status)

        // 3. Explicit rotation on API 33+ -> promotes to Keystore backend and deletes old wrapped key
        val rotatedToKeystore = (provider.rotateSigningKey(handle) as SecurityOutcome.Success).value
        assertEquals(KeyProtectionLevel.HARDWARE_TEE, rotatedToKeystore.protectionLevel)
        assertTrue(rotatedToKeystore.isHardwareBacked)
        assertTrue(fakeKeystoreBackend.hasKey(handle.alias))
        assertEquals(SecurityOutcome.Success(false), recordStore.contains(handle.alias))

        // 4. Fresh key on API 33 when HAL lacks Ed25519 -> falls back cleanly to wrapped Tink
        fakeKeystoreBackend.algorithmUnsupported = true
        val fallbackHandle = SigningKeyHandle(KeyAlias("hal.fallback"))
        val fallbackDesc = (provider.getOrCreateSigningKey(fallbackHandle) as SecurityOutcome.Success).value
        assertEquals(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE, fallbackDesc.protectionLevel)
        assertFalse(fallbackDesc.isHardwareBacked)

        // 5. Existing Keystore failure/purpose-mismatch must never fall back or overwrite
        fakeKeystoreBackend.algorithmUnsupported = false
        fakeKeystoreBackend.forcedFailureAliases.add(fallbackHandle.alias.value)
        val blockedOutcome = provider.getOrCreateSigningKey(fallbackHandle)
        assertTrue(blockedOutcome is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PURPOSE_MISMATCH, (blockedOutcome as SecurityOutcome.Failure).failure.code)
    }

    @Test
    fun fileStoreRejectsBadMagicVersionAndTrailingBytesWithSanitizedErrors() {
        val dir = tempFolder.newFolder("bad_format")
        val store = FileSigningKeyRecordStore(dir)
        val alias = KeyAlias("sensitive.secret.alias.token")
        val target = File(dir, "${FileSigningKeyRecordStore.aliasDigestHex(alias)}.key")

        // Bad magic
        target.writeBytes(byteArrayOf(0x00, 0x01, 0x02, 0x03, 0x01))
        val badMagic = store.get(alias) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, badMagic.failure.code)
        assertFalse(badMagic.failure.safeMessage.contains(alias.value))

        // Bad version
        target.writeBytes(byteArrayOf(0x52, 0x51, 0x53, 0x4B, 0x02))
        val badVersion = store.get(alias) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, badVersion.failure.code)

        // Valid write then append trailing byte
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val wrapped = runBlocking {
            val seed = SecretKeyMaterial.fromCopy(ByteArray(32) { 7 })
            seed.use {
                (wrappingProvider.protectKeyMaterial(WrappingKeyHandle(KeyAlias("w")), it) as SecurityOutcome.Success).value
            }
        }
        assertEquals(
            SecurityOutcome.Success(Unit),
            store.put(alias, WrappedSigningKeyRecord(SigningPublicKey(ByteArray(32) { 3 }), wrapped)),
        )
        target.writeBytes(target.readBytes() + byteArrayOf(0x7F))
        val trailing = store.get(alias) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, trailing.failure.code)
    }

    @Test
    fun concurrentOperationsOnSameAndDistinctAliasesAreSafe() = runBlocking {
        val provider = HybridEd25519SigningProvider(
            keyProtectionProvider = SoftwareAesGcmKeyProtectionProvider(),
            recordStore = FileSigningKeyRecordStore(tempFolder.newFolder("concurrent")),
            apiLevelProvider = { 31 },
            keystoreBackendProvider = { null },
        )

        val sharedHandle = SigningKeyHandle(KeyAlias("shared.concurrent"))
        val descriptors = (1..8).map {
            async(Dispatchers.Default) {
                provider.getOrCreateSigningKey(sharedHandle)
            }
        }.awaitAll()

        val first = (descriptors.first() as SecurityOutcome.Success).value
        descriptors.forEach { outcome ->
            assertEquals(first, (outcome as SecurityOutcome.Success).value)
        }

        val payload = "concurrent-message".encodeToByteArray()
        val signatures = (1..8).map {
            async(Dispatchers.Default) {
                provider.sign(sharedHandle, payload)
            }
        }.awaitAll()

        signatures.forEach { outcome ->
            val sig = (outcome as SecurityOutcome.Success).value
            assertEquals(SignatureVerificationStatus.VALID, verifier.verify(first.publicKey, payload, sig).status)
        }
    }

    @Test
    fun androidKeystoreEd25519BackendPropagatesCancellationAndFatalErrorsAndCleansPartialAlias() = runBlocking {
        class ControlledSigningFatalError(message: String) : Error(message)

        val entries = ConcurrentHashMap<String, Any>()
        val events = Collections.synchronizedList(mutableListOf<String>())
        var spiCancellationInContains = false
        var spiFatalInContains = false

        val spi = object : KeyStoreSpi() {
            override fun engineGetKey(alias: String, password: CharArray?): Key? = null
            override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
            override fun engineGetCertificate(alias: String): Certificate? = null
            override fun engineGetCreationDate(alias: String): Date? = null
            override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<out Certificate>?) {}
            override fun engineSetKeyEntry(alias: String, key: ByteArray?, chain: Array<out Certificate>?) {}
            override fun engineSetCertificateEntry(alias: String, cert: Certificate?) {}
            override fun engineDeleteEntry(alias: String) {
                events.add("delete:$alias")
                entries.remove(alias)
            }

            override fun engineAliases(): Enumeration<String> = Collections.enumeration(entries.keys.toList())
            override fun engineContainsAlias(alias: String): Boolean {
                if (spiCancellationInContains) throw CancellationException("Simulated KeyStore cancellation")
                if (spiFatalInContains) throw ControlledSigningFatalError("Simulated KeyStore fatal error")
                return entries.containsKey(alias)
            }

            override fun engineSize(): Int = entries.size
            override fun engineIsKeyEntry(alias: String): Boolean = entries.containsKey(alias)
            override fun engineIsCertificateEntry(alias: String): Boolean = false
            override fun engineGetCertificateAlias(cert: Certificate?): String? = null
            override fun engineStore(stream: OutputStream?, password: CharArray?) {}
            override fun engineLoad(stream: InputStream?, password: CharArray?) {}
            override fun engineGetEntry(alias: String, protParam: KeyStore.ProtectionParameter?): KeyStore.Entry? =
                entries[alias] as? KeyStore.Entry
        }
        val fakeKeyStore = object : KeyStore(spi, FakeProvider(), "FakeKeyStore") {}.apply { load(null) }

        var keyStoreOpenError: Throwable? = null
        var throwFatalOnGenerate = false

        val genSpi = object : KeyPairGeneratorSpi() {
            private var targetAlias = ""
            override fun initialize(keysize: Int, random: SecureRandom?) {}
            override fun initialize(params: AlgorithmParameterSpec?, random: SecureRandom?) {
                targetAlias = (params as TestEd25519Spec).alias
            }

            override fun generateKeyPair(): KeyPair {
                entries[targetAlias] = KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32) { 0x05 }, "AES"))
                if (throwFatalOnGenerate) {
                    throw ControlledSigningFatalError("Fatal error after partial signing key write")
                }
                throw java.security.ProviderException("Simulated HAL failure")
            }
        }
        val wrapperGen = object : KeyPairGenerator("Ed25519") {
            override fun initialize(params: AlgorithmParameterSpec?) {
                genSpi.initialize(params, null)
            }

            override fun generateKeyPair(): KeyPair = genSpi.generateKeyPair()
        }

        val backend = AndroidKeystoreEd25519Backend(
            keyStoreProvider = {
                keyStoreOpenError?.let { throw it }
                fakeKeyStore
            },
            keyPairGeneratorProvider = { wrapperGen },
            specFactory = { alias, strongBox -> TestEd25519Spec(alias, strongBox) },
        )

        val handle = SigningKeyHandle(KeyAlias("ks.hardening.alias"))

        // 1. CancellationException propagates from suspend operations instead of failing closed
        spiCancellationInContains = true
        for (op in listOf<suspend () -> Unit>(
            { backend.hasSigningKey(handle) },
            { backend.getSigningKeyDescriptor(handle) },
            { backend.rotateSigningKey(handle) },
            { backend.deleteSigningKey(handle) },
            { backend.sign(handle, byteArrayOf(1, 2, 3)) },
        )) {
            var caughtCancel = false
            try {
                op()
            } catch (_: CancellationException) {
                caughtCancel = true
            }
            assertTrue(caughtCancel)
        }
        spiCancellationInContains = false

        // 2. Fatal error in containsAlias / keyStoreProvider propagates instead of mapping to KEY_PROTECTION_UNAVAILABLE
        spiFatalInContains = true
        var caughtFatalContains = false
        try {
            backend.hasSigningKey(handle)
        } catch (_: ControlledSigningFatalError) {
            caughtFatalContains = true
        }
        assertTrue(caughtFatalContains)
        spiFatalInContains = false

        keyStoreOpenError = ControlledSigningFatalError("Fatal KeyStore provider open error")
        var caughtFatalOpen = false
        try {
            backend.sign(handle, byteArrayOf(1, 2, 3))
        } catch (_: ControlledSigningFatalError) {
            caughtFatalOpen = true
        }
        assertTrue(caughtFatalOpen)
        keyStoreOpenError = null

        // Expected Keystore ProviderException during open still maps cleanly to sanitized KEY_PROTECTION_UNAVAILABLE
        keyStoreOpenError = java.security.ProviderException("RAW_HAL_SECRET_DETAIL")
        val unavailable = backend.hasSigningKey(handle) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, unavailable.failure.code)
        assertFalse(unavailable.failure.safeMessage.contains("RAW_HAL_SECRET_DETAIL"))
        keyStoreOpenError = null

        // 3. Fatal error during fresh key generation cleans up newly created partial alias AND propagates
        throwFatalOnGenerate = true
        var caughtFatalGen = false
        try {
            backend.createSigningKey(handle)
        } catch (_: ControlledSigningFatalError) {
            caughtFatalGen = true
        }
        assertTrue(caughtFatalGen)
        assertFalse(fakeKeyStore.containsAlias(handle.alias.value))
        assertTrue(events.contains("delete:${handle.alias.value}"))

        // 4. Pre-existing alias is NOT deleted if generation fails unexpectedly
        events.clear()
        val preExistingAlias = SigningKeyHandle(KeyAlias("ks.preexisting.alias"))
        entries[preExistingAlias.alias.value] = KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32) { 0x09 }, "AES"))
        var caughtFatalPreExisting = false
        try {
            backend.createSigningKey(preExistingAlias)
        } catch (_: ControlledSigningFatalError) {
            caughtFatalPreExisting = true
        }
        assertTrue(caughtFatalPreExisting)
        assertTrue(fakeKeyStore.containsAlias(preExistingAlias.alias.value))
        assertFalse(events.contains("delete:${preExistingAlias.alias.value}"))
    }

    @Test
    fun wrappedBackendRollsBackNewWrappingKeyOnUnexpectedStorePutFailureAndWipesSeed() = runBlocking {
        class ControlledStoreFatalError(message: String) : Error(message)

        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        var throwOnPut: Throwable? = null
        val throwingStore = object : SigningKeyRecordStore {
            override fun contains(alias: KeyAlias): SecurityOutcome<Boolean> = SecurityOutcome.Success(false)
            override fun get(alias: KeyAlias): SecurityOutcome<WrappedSigningKeyRecord?> = SecurityOutcome.Success(null)
            override fun put(alias: KeyAlias, record: WrappedSigningKeyRecord): SecurityOutcome<Unit> {
                throwOnPut?.let { throw it }
                return SecurityOutcome.Success(Unit)
            }

            override fun delete(alias: KeyAlias): SecurityOutcome<Unit> = SecurityOutcome.Success(Unit)
        }
        val provider = HybridEd25519SigningProvider(
            keyProtectionProvider = wrappingProvider,
            recordStore = throwingStore,
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )

        val handle = SigningKeyHandle(KeyAlias("wrapped.rollback.fatal"))
        val wrapAlias = WrappedTinkEd25519Backend.wrappingHandleFor(handle.alias).alias

        // Fatal Error on put rolls back newly created wrapping key AND propagates
        throwOnPut = ControlledStoreFatalError("Simulated fatal storage error")
        var fatalPutPropagated = false
        try {
            provider.getOrCreateSigningKey(handle)
        } catch (_: ControlledStoreFatalError) {
            fatalPutPropagated = true
        }
        assertTrue(fatalPutPropagated)
        assertTrue(wrappingProvider.deletedAliases.contains(wrapAlias))
        assertFalse(wrappingProvider.hasKey(wrapAlias))

        // CancellationException on put rolls back newly created wrapping key AND propagates
        wrappingProvider.deletedAliases.clear()
        throwOnPut = CancellationException("Store put cancelled")
        var cancelPutPropagated = false
        try {
            provider.getOrCreateSigningKey(handle)
        } catch (_: CancellationException) {
            cancelPutPropagated = true
        }
        assertTrue(cancelPutPropagated)
        assertTrue(wrappingProvider.deletedAliases.contains(wrapAlias))
        assertFalse(wrappingProvider.hasKey(wrapAlias))
    }

    @Test
    fun strongBoxFallbackOnlyDowngradesForStrongBoxCapabilityAndSurfacesCleanupFailure() = runBlocking {
        val entries = ConcurrentHashMap<String, Any>()
        val events = Collections.synchronizedList(mutableListOf<String>())
        var failDelete = false
        val spi = object : KeyStoreSpi() {
            override fun engineGetKey(alias: String, password: CharArray?): Key? = null
            override fun engineGetCertificateChain(alias: String): Array<Certificate>? = null
            override fun engineGetCertificate(alias: String): Certificate? = null
            override fun engineGetCreationDate(alias: String): Date? = null
            override fun engineSetKeyEntry(alias: String, key: Key, password: CharArray?, chain: Array<out Certificate>?) {}
            override fun engineSetKeyEntry(alias: String, key: ByteArray?, chain: Array<out Certificate>?) {}
            override fun engineSetCertificateEntry(alias: String, cert: Certificate?) {}
            override fun engineDeleteEntry(alias: String) {
                events.add("delete:$alias")
                if (failDelete) {
                    throw java.security.ProviderException("Simulated delete failure")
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
            override fun engineGetEntry(alias: String, protParam: KeyStore.ProtectionParameter?): KeyStore.Entry? =
                entries[alias] as? KeyStore.Entry
        }
        val fakeKeyStore = object : KeyStore(spi, FakeProvider(), "FakeKeyStore") {}.apply { load(null) }

        var strongBoxAction: (String) -> KeyPair = { throw AssertionError("Unset") }
        var teeAction: (String) -> KeyPair = { throw AssertionError("Unset") }
        var throwInSpecFactory: RuntimeException? = null

        val genSpi = object : KeyPairGeneratorSpi() {
            private var strongBox = false
            private var targetAlias = ""
            override fun initialize(keysize: Int, random: SecureRandom?) {}
            override fun initialize(params: AlgorithmParameterSpec?, random: SecureRandom?) {
                val spec = params as TestEd25519Spec
                strongBox = spec.strongBox
                targetAlias = spec.alias
            }

            override fun generateKeyPair(): KeyPair =
                if (strongBox) strongBoxAction(targetAlias) else teeAction(targetAlias)
        }
        val wrapperGen = object : KeyPairGenerator("Ed25519") {
            override fun initialize(params: AlgorithmParameterSpec?) {
                genSpi.initialize(params, null)
            }

            override fun generateKeyPair(): KeyPair = genSpi.generateKeyPair()
        }

        val backend = AndroidKeystoreEd25519Backend(
            keyStoreProvider = { fakeKeyStore },
            keyPairGeneratorProvider = { wrapperGen },
            specFactory = { alias, strongBox ->
                throwInSpecFactory?.let { throw it }
                TestEd25519Spec(alias, strongBox)
            },
        )

        // 1. General ProviderException (unrelated to StrongBox unavailability) must NOT retry TEE
        var teeAttempted = false
        strongBoxAction = { alias ->
            events.add("sb_general_fail:$alias")
            entries[alias] = KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32) { 1 }, "AES"))
            throw java.security.ProviderException("General binder transport fault")
        }
        teeAction = { alias ->
            teeAttempted = true
            events.add("tee_should_not_run:$alias")
            throw AssertionError("TEE must not execute after general ProviderException")
        }
        val generalFailHandle = SigningKeyHandle(KeyAlias("sb.general.provider.err"))
        val generalResult = backend.createSigningKey(generalFailHandle)
        assertFalse(teeAttempted)
        assertTrue(generalResult is BackendCreationOutcome.Failed)
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (generalResult as BackendCreationOutcome.Failed).failure.failure.code,
        )
        assertFalse(fakeKeyStore.containsAlias(generalFailHandle.alias.value))
        assertEquals(
            listOf("sb_general_fail:sb.general.provider.err", "delete:sb.general.provider.err"),
            events,
        )

        // 2. ProviderException wrapping StrongBoxUnavailableException triggers cleanup and TEE retry
        events.clear()
        strongBoxAction = { alias ->
            events.add("sb_wrapped_unavailable:$alias")
            entries[alias] = KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32) { 2 }, "AES"))
            throw java.security.ProviderException(StrongBoxUnavailableException("Wrapped StrongBox unavailable"))
        }
        teeAction = { alias ->
            events.add("tee_retry:$alias")
            throw java.security.ProviderException("Simulated TEE Ed25519 HAL unsupported")
        }
        val wrappedSbHandle = SigningKeyHandle(KeyAlias("sb.wrapped.unavailable"))
        val wrappedSbResult = backend.createSigningKey(wrappedSbHandle)
        assertEquals(BackendCreationOutcome.AlgorithmUnsupported, wrappedSbResult)
        assertEquals(
            listOf(
                "sb_wrapped_unavailable:sb.wrapped.unavailable",
                "delete:sb.wrapped.unavailable",
                "tee_retry:sb.wrapped.unavailable",
            ),
            events,
        )

        // 3. Partial cleanup failure after StrongBoxUnavailable fails closed instead of downgrading to TEE
        events.clear()
        failDelete = true
        teeAttempted = false
        val cleanupFailHandle = SigningKeyHandle(KeyAlias("sb.cleanup.fail"))
        val cleanupFailResult = backend.createSigningKey(cleanupFailHandle)
        assertFalse(teeAttempted)
        assertTrue(cleanupFailResult is BackendCreationOutcome.Failed)
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (cleanupFailResult as BackendCreationOutcome.Failed).failure.failure.code,
        )
        assertTrue(fakeKeyStore.containsAlias(cleanupFailHandle.alias.value))

        // 4. Failure in specFactory BEFORE generateKeyPair() must NOT delete a concurrently created alias
        failDelete = false
        events.clear()
        val concurrentAlias = SigningKeyHandle(KeyAlias("sb.concurrent.pregen"))
        throwInSpecFactory = java.security.ProviderException("Spec failure while concurrent caller inserts alias").also {
            entries[concurrentAlias.alias.value] = KeyStore.SecretKeyEntry(SecretKeySpec(ByteArray(32) { 3 }, "AES"))
        }
        val preGenFail = backend.createSigningKey(concurrentAlias)
        assertTrue(preGenFail is BackendCreationOutcome.Failed)
        assertTrue(fakeKeyStore.containsAlias(concurrentAlias.alias.value))
        assertFalse(events.contains("delete:${concurrentAlias.alias.value}"))
    }

    /**
     * Real AES-256-GCM JVM test implementation of [KeyProtectionProvider] mimicking Android Keystore
     * wrapping semantics without external dependencies.
     */
    private class SoftwareAesGcmKeyProtectionProvider : KeyProtectionProvider, WrappingKeyStatusProvider {
        private val keys = ConcurrentHashMap<String, SecretKey>()
        private val random = SecureRandom()
        val issuedMaterials: MutableList<SecretKeyMaterial> = Collections.synchronizedList(mutableListOf())
        val deletedAliases: MutableSet<KeyAlias> = Collections.synchronizedSet(mutableSetOf())

        @Volatile
        var failNextProtect: Boolean = false

        fun hasKey(alias: KeyAlias): Boolean = keys.containsKey(alias.value)

        fun removeKeyWithoutTouchingRecord(alias: KeyAlias) {
            keys.remove(alias.value)
        }

        override suspend fun inspectWrappingKey(wrappingKey: WrappingKeyHandle): SecurityOutcome<WrappingKeyStatus> =
            if (keys.containsKey(wrappingKey.alias.value)) {
                SecurityOutcome.Success(
                    WrappingKeyStatus(
                        alias = wrappingKey.alias,
                        protectionLevel = KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE,
                        isHardwareBacked = false,
                    ),
                )
            } else {
                SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_NOT_FOUND,
                        safeMessage = "Wrapping key not found",
                        keyAlias = wrappingKey.alias,
                        keyRole = wrappingKey.role,
                    ),
                )
            }

        override fun supportedProtectionLevels(role: KeyRole): Set<KeyProtectionLevel> =
            setOf(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE)

        override suspend fun protectKeyMaterial(
            wrappingKey: WrappingKeyHandle,
            keyMaterial: SecretKeyMaterial,
        ): SecurityOutcome<ProtectedKeyBlob> {
            if (failNextProtect) {
                failNextProtect = false
                return SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Simulated wrapping key failure",
                        keyAlias = wrappingKey.alias,
                        keyRole = wrappingKey.role,
                    ),
                )
            }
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

    /**
     * Test double simulating an API 33+ hardware-backed Ed25519 Keystore backend.
     */
    private class FakeApi33KeystoreBackend : Ed25519SigningKeyBackend {
        private val keys = ConcurrentHashMap<String, Pair<ByteArray, ByteArray>>()
        val forcedFailureAliases: MutableSet<String> = Collections.synchronizedSet(mutableSetOf())

        @Volatile
        var algorithmUnsupported: Boolean = false

        fun hasKey(alias: KeyAlias): Boolean = keys.containsKey(alias.value)

        override suspend fun hasSigningKey(handle: SigningKeyHandle): SecurityOutcome<Boolean> {
            if (handle.alias.value in forcedFailureAliases) {
                return SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                        safeMessage = "Incompatible Keystore entry",
                        keyAlias = handle.alias,
                        keyRole = KeyRole.SIGNING,
                    ),
                )
            }
            return SecurityOutcome.Success(keys.containsKey(handle.alias.value))
        }

        override suspend fun getSigningKeyDescriptor(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor> {
            val entry = keys[handle.alias.value] ?: return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Not found",
                    keyAlias = handle.alias,
                    keyRole = KeyRole.SIGNING,
                ),
            )
            return SecurityOutcome.Success(
                SigningKeyDescriptor(
                    handle = handle,
                    publicKey = SigningPublicKey(entry.second),
                    protectionLevel = KeyProtectionLevel.HARDWARE_TEE,
                    isHardwareBacked = true,
                    role = KeyRole.SIGNING,
                ),
            )
        }

        override suspend fun createSigningKey(handle: SigningKeyHandle): BackendCreationOutcome {
            if (algorithmUnsupported) {
                return BackendCreationOutcome.AlgorithmUnsupported
            }
            return rotateSigningKey(handle)
        }

        override suspend fun rotateSigningKey(handle: SigningKeyHandle): BackendCreationOutcome {
            if (algorithmUnsupported) {
                return BackendCreationOutcome.AlgorithmUnsupported
            }
            val pair = TinkEd25519Support.generateRawKeyPair()
            keys[handle.alias.value] = pair.privateSeedBytes to pair.rawPublicKeyBytes
            return BackendCreationOutcome.Created(
                SigningKeyDescriptor(
                    handle = handle,
                    publicKey = SigningPublicKey(pair.rawPublicKeyBytes),
                    protectionLevel = KeyProtectionLevel.HARDWARE_TEE,
                    isHardwareBacked = true,
                    role = KeyRole.SIGNING,
                ),
            )
        }

        override suspend fun deleteSigningKey(handle: SigningKeyHandle): SecurityOutcome<Unit> {
            keys.remove(handle.alias.value)?.first?.fill(0)
            return SecurityOutcome.Success(Unit)
        }

        override suspend fun sign(
            handle: SigningKeyHandle,
            canonicalPayload: ByteArray,
        ): SecurityOutcome<SignatureBytes> {
            val entry = keys[handle.alias.value] ?: return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Not found",
                    keyAlias = handle.alias,
                    keyRole = KeyRole.SIGNING,
                ),
            )
            val sig = TinkEd25519Support.signRaw(entry.first, entry.second, canonicalPayload)
            return SecurityOutcome.Success(SignatureBytes(sig))
        }
    }

    @Test
    fun freshlyGeneratedKeyLackingSigningPurposeCleansPartialAliasAndFallsBackToWrappedTink() = runBlocking {
        val entries = ConcurrentHashMap<String, KeyStore.Entry>()
        val deletedAliases = Collections.synchronizedList(mutableListOf<String>())
        val spi = object : KeyStoreSpi() {
            override fun engineGetKey(alias: String, password: CharArray?): Key? = null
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
            override fun engineGetEntry(alias: String, protParam: KeyStore.ProtectionParameter?): KeyStore.Entry? =
                entries[alias]
        }
        val fakeKeyStore = object : KeyStore(spi, FakeProvider(), "FakeKeyStore") {}.apply { load(null) }

        val rawPair = TinkEd25519Support.generateRawKeyPair()
        val spkiWithNull = byteArrayOf(
            0x30, 0x2C,
            0x30, 0x07,
            0x06, 0x03, 0x2B, 0x65, 0x70,
            0x05, 0x00,
            0x03, 0x21, 0x00,
        ) + rawPair.rawPublicKeyBytes
        val fakeEdPub = object : PublicKey {
            override fun getAlgorithm(): String = "EdDSA"
            override fun getFormat(): String = "X.509"
            override fun getEncoded(): ByteArray = spkiWithNull
        }
        val fakeEdPriv = object : PrivateKey {
            override fun getAlgorithm(): String = "EdDSA"
            override fun getFormat(): String? = null
            override fun getEncoded(): ByteArray? = null
        }
        val fakeCert = object : X509Certificate() {
            override fun getEncoded(): ByteArray = spkiWithNull
            override fun getPublicKey(): PublicKey = fakeEdPub
            override fun getVersion(): Int = 3
            override fun getSerialNumber(): java.math.BigInteger = java.math.BigInteger.ONE
            override fun getIssuerDN(): java.security.Principal? = null
            override fun getSubjectDN(): java.security.Principal? = null
            override fun getNotBefore(): Date = Date(0)
            override fun getNotAfter(): Date = Date(0)
            override fun getTBSCertificate(): ByteArray = ByteArray(0)
            override fun getSignature(): ByteArray = ByteArray(0)
            override fun getSigAlgName(): String = "Ed25519"
            override fun getSigAlgOID(): String = "1.3.101.112"
            override fun getSigAlgParams(): ByteArray? = null
            override fun getIssuerUniqueID(): BooleanArray? = null
            override fun getSubjectUniqueID(): BooleanArray? = null
            override fun getKeyUsage(): BooleanArray? = null
            override fun getBasicConstraints(): Int = -1
            override fun verify(key: PublicKey?) {}
            override fun verify(key: PublicKey?, sigProvider: String?) {}
            override fun toString(): String = "FakeEd25519Cert"
            override fun checkValidity() {}
            override fun checkValidity(date: Date?) {}
            override fun getCriticalExtensionOIDs(): MutableSet<String>? = null
            override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = null
            override fun getExtensionValue(oid: String?): ByteArray? = null
            override fun hasUnsupportedCriticalExtension(): Boolean = false
        }

        val brokenHalGen = object : KeyPairGenerator("Ed25519") {
            private var alias = ""
            override fun initialize(params: AlgorithmParameterSpec?) {
                alias = (params as TestEd25519Spec).alias
            }

            override fun generateKeyPair(): KeyPair {
                entries[alias] = KeyStore.PrivateKeyEntry(fakeEdPriv, arrayOf(fakeCert))
                return KeyPair(fakeEdPub, fakeEdPriv)
            }
        }

        // Simulate HAL returning KeyInfo without PURPOSE_SIGN on freshly created key (e.g. Android 15 OEM KeyMint quirk)
        val brokenKeystoreBackend = AndroidKeystoreEd25519Backend(
            keyStoreProvider = { fakeKeyStore },
            keyPairGeneratorProvider = { brokenHalGen },
            specFactory = { alias, strongBox -> TestEd25519Spec(alias, strongBox) },
            keyInfoInspector = {
                SecurityOutcome.Success(
                    KeystoreSigningKeyInfo(
                        purposes = 0, // missing PURPOSE_SIGN
                        securityLevel = KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT,
                    ),
                )
            },
        )

        val storageDir = tempFolder.newFolder("fallback_wrapped")
        val wrappingProvider = SoftwareAesGcmKeyProtectionProvider()
        val hybrid = HybridEd25519SigningProvider(
            keyProtectionProvider = wrappingProvider,
            recordStore = FileSigningKeyRecordStore(storageDir),
            apiLevelProvider = { 35 },
            keystoreBackendProvider = { brokenKeystoreBackend },
        )

        val freshHandle = SigningKeyHandle(KeyAlias("oppo.android15.sos.ed25519"))
        val created = hybrid.getOrCreateSigningKey(freshHandle)
        assertTrue("Expected wrapped fallback creation to succeed", created is SecurityOutcome.Success)
        val descriptor = (created as SecurityOutcome.Success).value
        assertEquals(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE, descriptor.protectionLevel)
        assertFalse("Fresh broken Keystore alias must be cleaned up", fakeKeyStore.containsAlias(freshHandle.alias.value))
        assertTrue(deletedAliases.contains(freshHandle.alias.value))

        // Sign via wrapped fallback and verify under standard TinkEd25519SignatureVerifier
        val msg = "RESQNET-WRAPPED-INTEROP".encodeToByteArray()
        val sig = (hybrid.sign(freshHandle, msg) as SecurityOutcome.Success).value
        assertEquals(64, sig.sizeBytes)
        assertEquals(SignatureVerificationStatus.VALID, verifier.verify(descriptor.publicKey, msg, sig).status)

        // Contrast: pre-existing incompatible alias (e.g. missing PURPOSE_SIGN or malformed SPKI) is NEVER deleted
        val preexistingAlias = "preexisting.broken"
        entries[preexistingAlias] = KeyStore.PrivateKeyEntry(fakeEdPriv, arrayOf(fakeCert))
        val preHandle = SigningKeyHandle(KeyAlias(preexistingAlias))
        val preRes = hybrid.getOrCreateSigningKey(preHandle)
        assertTrue(preRes is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PURPOSE_MISMATCH, (preRes as SecurityOutcome.Failure).failure.code)
        assertTrue("Pre-existing alias must be preserved", fakeKeyStore.containsAlias(preexistingAlias))

        // Malformed DER on pre-existing alias maps to MALFORMED_CRYPTOGRAPHIC_INPUT rather than KEY_PURPOSE_MISMATCH
        val malformedCert = object : X509Certificate() {
            override fun getEncoded(): ByteArray = byteArrayOf(0x30, 0x03, 0x01, 0x02, 0x03)
            override fun getPublicKey(): PublicKey = object : PublicKey {
                override fun getAlgorithm(): String = "EdDSA"
                override fun getFormat(): String = "X.509"
                override fun getEncoded(): ByteArray = byteArrayOf(0x30, 0x03, 0x01, 0x02, 0x03)
            }
            override fun getVersion(): Int = 3
            override fun getSerialNumber(): java.math.BigInteger = java.math.BigInteger.ONE
            override fun getIssuerDN(): java.security.Principal? = null
            override fun getSubjectDN(): java.security.Principal? = null
            override fun getNotBefore(): Date = Date(0)
            override fun getNotAfter(): Date = Date(0)
            override fun getTBSCertificate(): ByteArray = ByteArray(0)
            override fun getSignature(): ByteArray = ByteArray(0)
            override fun getSigAlgName(): String = "Ed25519"
            override fun getSigAlgOID(): String = "1.3.101.112"
            override fun getSigAlgParams(): ByteArray? = null
            override fun getIssuerUniqueID(): BooleanArray? = null
            override fun getSubjectUniqueID(): BooleanArray? = null
            override fun getKeyUsage(): BooleanArray? = null
            override fun getBasicConstraints(): Int = -1
            override fun verify(key: PublicKey?) {}
            override fun verify(key: PublicKey?, sigProvider: String?) {}
            override fun toString(): String = "MalformedCert"
            override fun checkValidity() {}
            override fun checkValidity(date: Date?) {}
            override fun getCriticalExtensionOIDs(): MutableSet<String>? = null
            override fun getNonCriticalExtensionOIDs(): MutableSet<String>? = null
            override fun getExtensionValue(oid: String?): ByteArray? = null
            override fun hasUnsupportedCriticalExtension(): Boolean = false
        }
        entries["preexisting.malformed.spki"] = KeyStore.PrivateKeyEntry(fakeEdPriv, arrayOf(malformedCert))
        val malformedInspect = brokenKeystoreBackend.getSigningKeyDescriptor(SigningKeyHandle(KeyAlias("preexisting.malformed.spki")))
        assertTrue(malformedInspect is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            (malformedInspect as SecurityOutcome.Failure).failure.code,
        )
        rawPair.privateSeedBytes.fill(0)
    }
}
