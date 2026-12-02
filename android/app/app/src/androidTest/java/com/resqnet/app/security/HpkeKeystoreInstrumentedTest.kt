package com.resqnet.app.security

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.keystore.AndroidKeystoreKeyProtectionProvider
import com.resqnet.app.security.keystore.FileHpkeKeyRecordStore
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID

/**
 * Instrumented Android Keystore + Tink 1.24.0 RFC 9180 HPKE interoperability, storage protection,
 * and DEK-to-AEAD round-trip tests.
 */
@RunWith(AndroidJUnit4::class)
class HpkeKeystoreInstrumentedTest {

    private lateinit var context: Context
    private lateinit var keyProtectionProvider: AndroidKeystoreKeyProtectionProvider
    private lateinit var keyManager: KeystoreProtectedHpkeRecipientKeyManager
    private val createdAliases = mutableListOf<KeyAlias>()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        keyProtectionProvider = AndroidKeystoreKeyProtectionProvider(context)
        keyManager = KeystoreProtectedHpkeRecipientKeyManager(context, keyProtectionProvider)
    }

    @After
    fun tearDown() {
        runBlocking {
            createdAliases.forEach { alias ->
                keyManager.deleteRecipientKey(DecryptionKeyHandle(alias))
            }
        }
        val dir = File(context.filesDir, FileHpkeKeyRecordStore.DEFAULT_SUBDIRECTORY)
        if (dir.exists()) {
            createdAliases.forEach { alias ->
                File(dir, "${FileHpkeKeyRecordStore.aliasDigestHex(alias)}.hpke").delete()
            }
        }
    }

    @Test
    fun androidKeystoreProtectedHpkeKeyLifecycleAndDekEncapsulationRoundTrip() = runBlocking {
        val handleA = DecryptionKeyHandle(uniqueAlias("gw_a"))
        val handleB = DecryptionKeyHandle(uniqueAlias("gw_b"))

        val descA = (keyManager.getOrCreateRecipientKey(handleA) as SecurityOutcome.Success).value
        keyManager.getOrCreateRecipientKey(handleB)
        assertEquals(32, descA.publicKey!!.sizeBytes)

        val hpkeCipher = TinkHpkeDekCipher(keyManager)
        val dekGenerator = SecureRandomDekGenerator()
        val payloadCipher = TinkAesGcmPayloadCipher()

        val sosPlaintext = "RESQNET-INSTRUMENTED-HPKE-SOS".encodeToByteArray()
        val payloadAad = "PAYLOAD-AAD".encodeToByteArray()
        val contextInfo = "HPKE-CTX".encodeToByteArray()

        val dek = (dekGenerator.generateDek() as SecurityOutcome.Success).value
        lateinit var expectedDek: ByteArray
        val (sealedPayload, encapDek) = dek.use { material ->
            expectedDek = material.copyBytes()
            val sealed = (payloadCipher.encrypt(material, sosPlaintext, payloadAad) as SecurityOutcome.Success).value
            val encap = (hpkeCipher.encapsulateDek(descA.publicKey!!, material, contextInfo) as SecurityOutcome.Success).value
            sealed to encap
        }
        assertTrue(dek.isClosed)
        assertEquals(80, encapDek.sizeBytes)

        val recovered = (hpkeCipher.decapsulateDek(handleA, encapDek, contextInfo) as SecurityOutcome.Success).value
        recovered.use { recoveredDek ->
            assertArrayEquals(expectedDek, recoveredDek.copyBytes())
            val decrypted = (payloadCipher.decrypt(recoveredDek, sealedPayload, payloadAad) as SecurityOutcome.Success).value
            assertArrayEquals(sosPlaintext, decrypted)
        }
        assertTrue(recovered.isClosed)

        // Wrong recipient & wrong contextInfo & tampered ciphertext rejections
        val wrongRecipient = hpkeCipher.decapsulateDek(handleB, encapDek, contextInfo)
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, (wrongRecipient as SecurityOutcome.Failure).failure.code)

        val wrongContext = hpkeCipher.decapsulateDek(handleA, encapDek, "OTHER-CTX".encodeToByteArray())
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, (wrongContext as SecurityOutcome.Failure).failure.code)

        val tampered = encapDek.toByteArray().apply { this[40] = (this[40].toInt() xor 0x01).toByte() }
        val tamperedOutcome = hpkeCipher.decapsulateDek(handleA, HpkeEncapsulatedDek(tampered), contextInfo)
        assertEquals(SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH, (tamperedOutcome as SecurityOutcome.Failure).failure.code)

        // Delete removes recipient key and prevents further retrieval/decapsulation
        assertEquals(SecurityOutcome.Success(Unit), keyManager.deleteRecipientKey(handleA))
        assertEquals(SecurityOutcome.Success(false), keyManager.hasRecipientKey(handleA))
        assertFalse((keyManager.getRecipientPublicKey(handleA) is SecurityOutcome.Success))
        assertEquals(
            SecurityFailureCode.KEY_NOT_FOUND,
            (hpkeCipher.decapsulateDek(handleA, encapDek, contextInfo) as SecurityOutcome.Failure).failure.code,
        )
    }

    private fun uniqueAlias(prefix: String): KeyAlias {
        val alias = KeyAlias("resqnet_hpke_${prefix}_${UUID.randomUUID()}")
        createdAliases.add(alias)
        return alias
    }
}
