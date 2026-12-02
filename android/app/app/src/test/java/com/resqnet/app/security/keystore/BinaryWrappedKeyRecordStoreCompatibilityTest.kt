package com.resqnet.app.security.keystore

import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.EncryptionPublicKey
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SigningPublicKey
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.ByteArrayOutputStream
import java.io.DataOutputStream
import java.io.File

class BinaryWrappedKeyRecordStoreCompatibilityTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun signingFileStoreReadsLegacyExactBinaryFormatAndWritesCompatibleBytes() {
        val dir = tempFolder.newFolder("signing_compat")
        val store = FileSigningKeyRecordStore(dir)
        val alias = KeyAlias("compat.signing.key")
        val pubBytes = ByteArray(32) { (it + 1).toByte() }
        val ciphertext = ByteArray(48) { (it + 0x20).toByte() }
        val metadata = ByteArray(14) { (it + 0x10).toByte() }

        val target = File(dir, "${FileSigningKeyRecordStore.aliasDigestHex(alias)}.key")
        target.writeBytes(buildRawV1Bytes("RQSK", pubBytes, ciphertext, metadata))

        val loaded = store.get(alias)
        assertTrue(loaded is SecurityOutcome.Success)
        val record = (loaded as SecurityOutcome.Success).value!!
        assertEquals(SigningPublicKey(pubBytes), record.publicKey)
        assertArrayEquals(ciphertext, record.protectedPrivateSeed.toCiphertextByteArray())
        assertArrayEquals(metadata, record.protectedPrivateSeed.toMetadataByteArray())

        // Re-persisting under a different alias must produce the exact legacy byte layout
        val alias2 = KeyAlias("compat.signing.key.2")
        assertEquals(SecurityOutcome.Success(Unit), store.put(alias2, record))
        val target2 = File(dir, "${FileSigningKeyRecordStore.aliasDigestHex(alias2)}.key")
        assertArrayEquals(target.readBytes(), target2.readBytes())
    }

    @Test
    fun hpkeFileStoreReadsLegacyExactBinaryFormatRejectsCrossMagicAndInvalidKeys() {
        val dir = tempFolder.newFolder("hpke_compat")
        val store = FileHpkeKeyRecordStore(dir)
        val alias = KeyAlias("compat.hpke.key")
        val pubBytes = ByteArray(32) { (it + 5).toByte() }
        val ciphertext = ByteArray(64) { (it + 0x30).toByte() }
        val metadata = ByteArray(14) { (it + 0x05).toByte() }

        val target = File(dir, "${FileHpkeKeyRecordStore.aliasDigestHex(alias)}.hpke")
        target.writeBytes(buildRawV1Bytes("RQHK", pubBytes, ciphertext, metadata))

        val loaded = store.get(alias)
        assertTrue(loaded is SecurityOutcome.Success)
        val record = (loaded as SecurityOutcome.Success).value!!
        assertEquals(EncryptionPublicKey(pubBytes), record.publicKey)
        assertArrayEquals(ciphertext, record.protectedPrivateKeyset.toCiphertextByteArray())
        assertArrayEquals(metadata, record.protectedPrivateKeyset.toMetadataByteArray())

        val alias2 = KeyAlias("compat.hpke.key.2")
        assertEquals(SecurityOutcome.Success(Unit), store.put(alias2, record))
        val target2 = File(dir, "${FileHpkeKeyRecordStore.aliasDigestHex(alias2)}.hpke")
        assertArrayEquals(target.readBytes(), target2.readBytes())

        // Cross-magic file ("RQSK" written into .hpke file) must be rejected cleanly
        val crossAlias = KeyAlias("cross.magic")
        val crossTarget = File(dir, "${FileHpkeKeyRecordStore.aliasDigestHex(crossAlias)}.hpke")
        crossTarget.writeBytes(buildRawV1Bytes("RQSK", pubBytes, ciphertext, metadata))
        val crossOutcome = store.get(crossAlias) as SecurityOutcome.Failure
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, crossOutcome.failure.code)
        assertEquals(KeyRole.ENCRYPTION, (crossOutcome.failure as KeyManagementFailure).keyRole)

        // All-zero X25519 public key in .hpke record must be rejected
        val zeroPubTarget = File(dir, "${FileHpkeKeyRecordStore.aliasDigestHex(KeyAlias("zero.hpke"))}.hpke")
        zeroPubTarget.writeBytes(buildRawV1Bytes("RQHK", ByteArray(32), ciphertext, metadata))
        val zeroOutcome = store.get(KeyAlias("zero.hpke"))
        assertTrue(zeroOutcome is SecurityOutcome.Failure)
    }

    @Test
    fun atomicWriteFailureAndCorruptTargetDoNotDestroyExistingRecordOrLeaveTempFiles() {
        val dir = tempFolder.newFolder("atomic_guard")
        val store = FileSigningKeyRecordStore(dir)
        val alias = KeyAlias("atomic.alias")
        val validRecord = WrappedSigningKeyRecord(
            publicKey = SigningPublicKey(ByteArray(32) { 0x11 }),
            protectedPrivateSeed = ProtectedKeyBlob(
                ciphertext = ByteArray(48) { 0x22 },
                metadata = ByteArray(14) { 0x33 },
            ),
        )
        assertEquals(SecurityOutcome.Success(Unit), store.put(alias, validRecord))
        val targetFile = File(dir, "${FileSigningKeyRecordStore.aliasDigestHex(alias)}.key")
        val expectedBytes = targetFile.readBytes()

        // Oversized blob exceeding 65_536 limit fails encode validation without disturbing existing record or leaving .tmp
        val oversizedRecord = WrappedSigningKeyRecord(
            publicKey = SigningPublicKey(ByteArray(32) { 0x11 }),
            protectedPrivateSeed = ProtectedKeyBlob(
                ciphertext = ByteArray(70_000) { 0x44 },
                metadata = ByteArray(14) { 0x33 },
            ),
        )
        val failPut = store.put(alias, oversizedRecord)
        assertTrue(failPut is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE, (failPut as SecurityOutcome.Failure).failure.code)
        assertArrayEquals(expectedBytes, targetFile.readBytes())
        assertTrue(dir.listFiles()?.none { it.name.endsWith(".tmp") } == true)

        // Non-directory path where directory is expected fails cleanly
        val notADirFile = tempFolder.newFile("regular_file")
        val badDirStore = FileHpkeKeyRecordStore(notADirFile)
        val badPut = badDirStore.put(
            KeyAlias("x"),
            WrappedHpkeKeyRecord(
                publicKey = EncryptionPublicKey(ByteArray(32) { 0x55 }),
                protectedPrivateKeyset = ProtectedKeyBlob(ByteArray(40) { 0x66 }, ByteArray(14) { 0x77 }),
            ),
        )
        assertTrue(badPut is SecurityOutcome.Failure)
        assertFalse(notADirFile.isDirectory)
    }

    private fun buildRawV1Bytes(
        magicAscii: String,
        pubBytes: ByteArray,
        ciphertext: ByteArray,
        metadata: ByteArray,
    ): ByteArray {
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { data ->
            data.write(magicAscii.encodeToByteArray())
            data.writeByte(1)
            data.writeInt(pubBytes.size)
            data.write(pubBytes)
            data.writeInt(ciphertext.size)
            data.write(ciphertext)
            data.writeInt(metadata.size)
            data.write(metadata)
        }
        return out.toByteArray()
    }
}
