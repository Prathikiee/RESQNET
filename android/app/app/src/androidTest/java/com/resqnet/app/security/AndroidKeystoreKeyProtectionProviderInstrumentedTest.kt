package com.resqnet.app.security

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyProperties
import androidx.test.ext.junit.runners.AndroidJUnit4
import androidx.test.platform.app.InstrumentationRegistry
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.AndroidKeystoreKeyProtectionProvider
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.security.KeyStore
import java.util.UUID
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory

/**
 * Instrumented tests exercising real Android Keystore AES-256-GCM wrapping keys on API 26+.
 * Uses unique per-run test aliases and cleans them up after each test.
 */
@RunWith(AndroidJUnit4::class)
class AndroidKeystoreKeyProtectionProviderInstrumentedTest {

    private lateinit var context: Context
    private lateinit var provider: AndroidKeystoreKeyProtectionProvider
    private lateinit var testHandle: WrappingKeyHandle
    private lateinit var otherHandle: WrappingKeyHandle
    private lateinit var incompatibleHandle: WrappingKeyHandle

    @Before
    fun setUp() = runBlocking {
        context = InstrumentationRegistry.getInstrumentation().targetContext
        provider = AndroidKeystoreKeyProtectionProvider(context)
        val suffix = UUID.randomUUID().toString()
        testHandle = WrappingKeyHandle(KeyAlias("resqnet-test-wrap-$suffix"))
        otherHandle = WrappingKeyHandle(KeyAlias("resqnet-test-other-$suffix"))
        incompatibleHandle = WrappingKeyHandle(KeyAlias("resqnet-test-incompat-$suffix"))
        cleanupAllTestAliases()
    }

    @After
    fun tearDown() = runBlocking {
        cleanupAllTestAliases()
    }

    private suspend fun cleanupAllTestAliases() {
        provider.deleteWrappingKey(testHandle)
        provider.deleteWrappingKey(otherHandle)
        provider.deleteWrappingKey(incompatibleHandle)
    }

    @Test
    fun androidKeystore_inspectBeforeCreateRepeatedWrapAndMetadataObservation() = runBlocking {
        // Key does not exist before first protectKeyMaterial call
        val preCreateInspect = provider.inspectWrappingKey(testHandle)
        assertTrue(preCreateInspect is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.KEY_NOT_FOUND,
            (preCreateInspect as SecurityOutcome.Failure).failure.code,
        )

        val secretAscii = "RESQNET_INSTRUMENTED_SECRET_KEY!"
        val rawSecret = secretAscii.encodeToByteArray()

        // Repeated wrapping with the same alias must reuse the key and randomize IVs
        val wrapped1 = SecretKeyMaterial.fromCopy(rawSecret).use { material ->
            provider.protectKeyMaterial(testHandle, material)
        }
        val wrapped2 = SecretKeyMaterial.fromCopy(rawSecret).use { material ->
            provider.protectKeyMaterial(testHandle, material)
        }
        assertTrue(wrapped1 is SecurityOutcome.Success)
        assertTrue(wrapped2 is SecurityOutcome.Success)

        val blob1 = (wrapped1 as SecurityOutcome.Success).value
        val blob2 = (wrapped2 as SecurityOutcome.Success).value
        assertNotEquals(blob1, blob2)
        assertFalse(blob1.toMetadataByteArray().contentEquals(blob2.toMetadataByteArray()))
        assertFalse(blob1.toCiphertextByteArray().contentEquals(blob2.toCiphertextByteArray()))

        // Observe StrongBox feature support & actual Keystore KeyInfo classification without assuming StrongBox
        val hasStrongBoxFeature = if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)
        } else {
            false
        }
        val statusOutcome = provider.inspectWrappingKey(testHandle)
        assertTrue(statusOutcome is SecurityOutcome.Success)
        val status = (statusOutcome as SecurityOutcome.Success).value
        assertEquals(testHandle.alias, status.alias)
        when (status.protectionLevel) {
            KeyProtectionLevel.HARDWARE_STRONGBOX -> {
                assertTrue(hasStrongBoxFeature)
                assertTrue(status.isHardwareBacked)
            }

            KeyProtectionLevel.HARDWARE_TEE -> {
                assertTrue(status.isHardwareBacked)
            }

            KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE -> {
                assertFalse(status.isHardwareBacked)
            }

            KeyProtectionLevel.EPHEMERAL_IN_MEMORY -> {
                throw AssertionError("Persisted Keystore wrapping key cannot be EPHEMERAL_IN_MEMORY")
            }
        }

        // Both blobs unwrap accurately and do not leak plaintext in toString()
        val unwrapped1 = provider.unprotectKeyMaterial(testHandle, blob1)
        val unwrapped2 = provider.unprotectKeyMaterial(testHandle, blob2)
        assertTrue(unwrapped1 is SecurityOutcome.Success)
        assertTrue(unwrapped2 is SecurityOutcome.Success)

        (unwrapped1 as SecurityOutcome.Success).value.use { recovered1 ->
            assertArrayEquals(rawSecret, recovered1.copyBytes())
            assertFalse(recovered1.toString().contains("INSTRUMENTED_SECRET"))
        }
        (unwrapped2 as SecurityOutcome.Success).value.use { recovered2 ->
            assertArrayEquals(rawSecret, recovered2.copyBytes())
            assertFalse(recovered2.toString().contains("INSTRUMENTED_SECRET"))
        }
    }

    @Test
    fun androidKeystore_rejectsTagIvMalformedMetadataWrongAliasAndDeletedKey() = runBlocking {
        val rawSecret = ByteArray(32) { (it + 11).toByte() }
        val blob = SecretKeyMaterial.fromCopy(rawSecret).use { material ->
            (provider.protectKeyMaterial(testHandle, material) as SecurityOutcome.Success).value
        }

        // 1. Ciphertext tampering
        val tamperedCt = blob.toCiphertextByteArray().apply { this[0] = (this[0].toInt() xor 0x01).toByte() }
        val ctFailure = provider.unprotectKeyMaterial(
            testHandle,
            ProtectedKeyBlob(ciphertext = tamperedCt, metadata = blob.toMetadataByteArray()),
        ) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, ctFailure.failure.code)

        // 2. Authentication tag tampering (last byte)
        val tamperedTag = blob.toCiphertextByteArray().apply {
            this[lastIndex] = (this[lastIndex].toInt() xor 0xFF).toByte()
        }
        val tagFailure = provider.unprotectKeyMaterial(
            testHandle,
            ProtectedKeyBlob(ciphertext = tamperedTag, metadata = blob.toMetadataByteArray()),
        ) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, tagFailure.failure.code)

        // 3. IV tampering inside metadata
        val tamperedIv = blob.toMetadataByteArray().apply {
            this[2] = (this[2].toInt() xor 0x01).toByte()
        }
        val ivFailure = provider.unprotectKeyMaterial(
            testHandle,
            ProtectedKeyBlob(ciphertext = blob.toCiphertextByteArray(), metadata = tamperedIv),
        ) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, ivFailure.failure.code)

        // 4. Malformed metadata
        val malformedFailure = provider.unprotectKeyMaterial(
            testHandle,
            ProtectedKeyBlob(ciphertext = blob.toCiphertextByteArray(), metadata = byteArrayOf(0x01, 0x04, 0x00)),
        ) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, malformedFailure.failure.code)

        // 5. Wrong wrapping alias (AAD + key mismatch)
        SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3)).use {
            provider.protectKeyMaterial(otherHandle, it)
        }
        val wrongAliasFailure = provider.unprotectKeyMaterial(otherHandle, blob) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, wrongAliasFailure.failure.code)

        // 6. Deleted wrapping key -> KEY_NOT_FOUND on both unprotect and inspect
        assertTrue(provider.deleteWrappingKey(testHandle) is SecurityOutcome.Success)
        val afterDeleteUnprotect = provider.unprotectKeyMaterial(testHandle, blob) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_NOT_FOUND, afterDeleteUnprotect.failure.code)
        val afterDeleteInspect = provider.inspectWrappingKey(testHandle) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_NOT_FOUND, afterDeleteInspect.failure.code)
    }

    @Test
    fun androidKeystore_rejectsAndPreservesPreExistingIncompatibleKey() = runBlocking {
        // Pre-create an incompatible AES-128 CBC key directly in AndroidKeyStore
        val keyGenerator = KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES, "AndroidKeyStore")
        val spec = KeyGenParameterSpec.Builder(
            incompatibleHandle.alias.value,
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
        )
            .setBlockModes(KeyProperties.BLOCK_MODE_CBC)
            .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_PKCS7)
            .setKeySize(128)
            .build()
        keyGenerator.init(spec)
        keyGenerator.generateKey()

        val inspectOutcome = provider.inspectWrappingKey(incompatibleHandle)
        assertTrue(inspectOutcome is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.KEY_PURPOSE_MISMATCH,
            (inspectOutcome as SecurityOutcome.Failure).failure.code,
        )

        val protectOutcome = SecretKeyMaterial.fromCopy(byteArrayOf(1, 2, 3, 4)).use { material ->
            provider.protectKeyMaterial(incompatibleHandle, material)
        }
        assertTrue(protectOutcome is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.KEY_PURPOSE_MISMATCH,
            (protectOutcome as SecurityOutcome.Failure).failure.code,
        )

        val dummyBlob = ProtectedKeyBlob(
            ciphertext = ByteArray(32) { 0x11 },
            metadata = ByteArray(14).apply {
                this[0] = 0x01
                this[1] = 12
            },
        )
        val unprotectOutcome = provider.unprotectKeyMaterial(incompatibleHandle, dummyBlob)
        assertTrue(unprotectOutcome is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.KEY_PURPOSE_MISMATCH,
            (unprotectOutcome as SecurityOutcome.Failure).failure.code,
        )

        // Verify the pre-existing key was NOT deleted or overwritten
        val keyStore = KeyStore.getInstance("AndroidKeyStore").apply { load(null) }
        assertTrue(keyStore.containsAlias(incompatibleHandle.alias.value))
        val existingKey = keyStore.getKey(incompatibleHandle.alias.value, null) as? SecretKey
        assertNotNull(existingKey)
        val factory = SecretKeyFactory.getInstance(existingKey!!.algorithm, "AndroidKeyStore")
        val keyInfo = factory.getKeySpec(existingKey, KeyInfo::class.java) as KeyInfo
        assertEquals(128, keyInfo.keySize)
    }
}
