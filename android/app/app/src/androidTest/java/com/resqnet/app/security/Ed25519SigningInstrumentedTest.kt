package com.resqnet.app.security

import android.content.Context
import android.os.Build
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.SignatureVerificationStatus
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.AndroidKeystoreEd25519Backend
import com.resqnet.app.security.keystore.AndroidKeystoreKeyProtectionProvider
import com.resqnet.app.security.keystore.FileSigningKeyRecordStore
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertTrue
import org.junit.Assume.assumeTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.security.KeyStore
import java.util.UUID

/**
 * Instrumented Android Keystore + Google Tink Ed25519 interoperability and lifecycle tests.
 */
@RunWith(AndroidJUnit4::class)
class Ed25519SigningInstrumentedTest {

    private lateinit var context: Context
    private lateinit var keyProtectionProvider: AndroidKeystoreKeyProtectionProvider
    private lateinit var verifier: TinkEd25519SignatureVerifier
    private val createdSigningAliases = mutableListOf<KeyAlias>()
    private val createdWrappingAliases = mutableListOf<KeyAlias>()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        keyProtectionProvider = AndroidKeystoreKeyProtectionProvider(context)
        verifier = TinkEd25519SignatureVerifier()
    }

    @After
    fun tearDown() {
        runBlocking {
            val provider = HybridEd25519SigningProvider(context, keyProtectionProvider)
            createdSigningAliases.forEach { alias ->
                provider.deleteSigningKey(SigningKeyHandle(alias))
            }
            createdWrappingAliases.forEach { alias ->
                keyProtectionProvider.deleteWrappingKey(WrappingKeyHandle(alias))
            }
        }
        val keyDir = File(context.filesDir, FileSigningKeyRecordStore.DEFAULT_SUBDIRECTORY)
        if (keyDir.exists()) {
            createdSigningAliases.forEach { alias ->
                File(keyDir, "${FileSigningKeyRecordStore.aliasDigestHex(alias)}.key").delete()
            }
        }
    }

    @Test
    fun keystoreWrappedTinkEd25519PathSignsAndVerifiesOnAllSupportedApiLevels() = runBlocking {
        val alias = uniqueAlias("wrapped")
        val wrappedProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtectionProvider,
            recordStore = FileSigningKeyRecordStore(
                File(context.filesDir, FileSigningKeyRecordStore.DEFAULT_SUBDIRECTORY),
            ),
            apiLevelProvider = { Build.VERSION_CODES.S_V2 },
            keystoreBackendProvider = { null },
        )

        val handle = SigningKeyHandle(alias)
        val created = wrappedProvider.getOrCreateSigningKey(handle)
        assertTrue(created is SecurityOutcome.Success)
        val descriptor = (created as SecurityOutcome.Success).value
        assertEquals(32, descriptor.publicKey.sizeBytes)

        val payload = "RESQNET-INSTRUMENTED-WRAPPED".encodeToByteArray()
        val sigOutcome = wrappedProvider.sign(handle, payload)
        assertTrue(sigOutcome is SecurityOutcome.Success)
        val signature = (sigOutcome as SecurityOutcome.Success).value
        assertEquals(64, signature.sizeBytes)

        val verifyResult = verifier.verify(descriptor.publicKey, payload, signature)
        assertEquals(SignatureVerificationStatus.VALID, verifyResult.status)

        val rotated = wrappedProvider.rotateSigningKey(handle)
        assertTrue(rotated is SecurityOutcome.Success)
        val rotatedDescriptor = (rotated as SecurityOutcome.Success).value
        assertNotEquals(descriptor.publicKey, rotatedDescriptor.publicKey)
        assertEquals(
            SignatureVerificationStatus.INVALID,
            verifier.verify(rotatedDescriptor.publicKey, payload, signature).status,
        )

        assertEquals(SecurityOutcome.Success(Unit), wrappedProvider.deleteSigningKey(handle))
        assertEquals(SecurityOutcome.Success(false), wrappedProvider.hasSigningKey(handle))
    }

    @Test
    fun api33NativeAndroidKeystoreEd25519InteroperatesWithTinkVerifier() = runBlocking {
        assumeTrue(
            "Native AndroidKeyStore Ed25519 requires API 33+",
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
        )

        val alias = uniqueAlias("native_ed25519")
        val provider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtectionProvider,
            recordStore = FileSigningKeyRecordStore(
                File(context.filesDir, FileSigningKeyRecordStore.DEFAULT_SUBDIRECTORY),
            ),
            apiLevelProvider = { Build.VERSION.SDK_INT },
            keystoreBackendProvider = { AndroidKeystoreEd25519Backend() },
        )

        val handle = SigningKeyHandle(alias)
        val created = provider.getOrCreateSigningKey(handle)
        assertTrue(created is SecurityOutcome.Success)
        val descriptor = (created as SecurityOutcome.Success).value
        assertEquals(32, descriptor.publicKey.sizeBytes)
        assertTrue(
            descriptor.protectionLevel == KeyProtectionLevel.HARDWARE_STRONGBOX ||
                descriptor.protectionLevel == KeyProtectionLevel.HARDWARE_TEE ||
                descriptor.protectionLevel == KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE,
        )

        // Idempotent reuse check
        assertEquals(created, provider.getOrCreateSigningKey(handle))

        // Verify raw <-> SPKI certificate consistency when backed by native AndroidKeyStore
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        if (keyStore.containsAlias(alias.value)) {
            val spkiCertBytes = keyStore.getCertificate(alias.value).publicKey.encoded
            val extractedOutcome = Ed25519PublicKeyCodec.extractRawFromSpki(spkiCertBytes)
            assertTrue(extractedOutcome is SecurityOutcome.Success)
            assertEquals(descriptor.publicKey, (extractedOutcome as SecurityOutcome.Success).value)

            val reEncodedOutcome = Ed25519PublicKeyCodec.encodeSpkiFromRaw(descriptor.publicKey)
            assertTrue(reEncodedOutcome is SecurityOutcome.Success)
            assertArrayEquals(spkiCertBytes, (reEncodedOutcome as SecurityOutcome.Success).value)
        }

        // Real Keystore signature -> TinkEd25519SignatureVerifier cross-path verification
        val payload = "RESQNET-SOS-INTEROP-PAYLOAD".encodeToByteArray()
        val sigOutcome = provider.sign(handle, payload)
        assertTrue(sigOutcome is SecurityOutcome.Success)
        val signature = (sigOutcome as SecurityOutcome.Success).value
        assertEquals(64, signature.sizeBytes)

        val verifyValid = verifier.verify(descriptor.publicKey, payload, signature)
        assertEquals(SignatureVerificationStatus.VALID, verifyValid.status)

        val tampered = payload.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }
        val verifyTampered = verifier.verify(descriptor.publicKey, tampered, signature)
        assertEquals(SignatureVerificationStatus.INVALID, verifyTampered.status)
        assertEquals(SecurityFailureCode.INVALID_SIGNATURE, verifyTampered.failure?.code)

        // Rotation & deletion lifecycle
        val rotatedOutcome = provider.rotateSigningKey(handle)
        assertTrue(rotatedOutcome is SecurityOutcome.Success)
        assertNotEquals(descriptor.publicKey, (rotatedOutcome as SecurityOutcome.Success).value.publicKey)

        assertEquals(SecurityOutcome.Success(Unit), provider.deleteSigningKey(handle))
        assertEquals(SecurityOutcome.Success(false), provider.hasSigningKey(handle))
    }

    @Test
    fun existingAesWrappingKeyAtSigningAliasIsNeverOverwrittenOnApi33Plus() = runBlocking {
        assumeTrue(
            "Keystore entry purpose-mismatch check targets API 33+",
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU,
        )

        val collisionAlias = uniqueWrappingAlias("aes_collision")
        val seed = SecretKeyMaterial.fromCopy(ByteArray(32) { 0x5A })
        seed.use {
            val protectOutcome = keyProtectionProvider.protectKeyMaterial(WrappingKeyHandle(collisionAlias), it)
            assertTrue(protectOutcome is SecurityOutcome.Success)
        }

        val provider = HybridEd25519SigningProvider(context, keyProtectionProvider)
        val handle = SigningKeyHandle(collisionAlias)

        val getOrCreate = provider.getOrCreateSigningKey(handle)
        assertTrue(getOrCreate is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PURPOSE_MISMATCH, (getOrCreate as SecurityOutcome.Failure).failure.code)

        val rotate = provider.rotateSigningKey(handle)
        assertTrue(rotate is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PURPOSE_MISMATCH, (rotate as SecurityOutcome.Failure).failure.code)
    }

    private fun uniqueAlias(prefix: String): KeyAlias {
        val alias = KeyAlias("resqnet_test_${prefix}_${UUID.randomUUID()}")
        createdSigningAliases.add(alias)
        return alias
    }

    private fun uniqueWrappingAlias(prefix: String): KeyAlias {
        val alias = KeyAlias("resqnet_test_${prefix}_${UUID.randomUUID()}")
        createdWrappingAliases.add(alias)
        return alias
    }
}
