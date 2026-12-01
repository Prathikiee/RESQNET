package com.resqnet.app.security.key

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class KeyModelsTest {

    @Test
    fun keyIdentifiers_rejectBlankValues() {
        assertThrows(IllegalArgumentException::class.java) {
            KeyAlias("")
        }
        assertThrows(IllegalArgumentException::class.java) {
            KeyAlias("   \t ")
        }
        assertThrows(IllegalArgumentException::class.java) {
            KeyId("")
        }
        assertThrows(IllegalArgumentException::class.java) {
            KeyId("   ")
        }
    }

    @Test
    fun signingAndEncryptionKeyHandles_cannotBeInterchangedAndEnforceRoles() {
        val sharedAlias = KeyAlias("resqnet-shared-alias-name")
        val signingHandle = SigningKeyHandle(sharedAlias)
        val decryptionHandle = DecryptionKeyHandle(sharedAlias)
        val wrappingHandle = WrappingKeyHandle(sharedAlias)

        assertEquals(KeyRole.SIGNING, signingHandle.role)
        assertEquals(KeyRole.ENCRYPTION, decryptionHandle.role)
        assertEquals(KeyRole.ENCRYPTION, wrappingHandle.role)

        assertNotEquals(signingHandle as Any, decryptionHandle as Any)
        assertNotEquals(signingHandle as Any, wrappingHandle as Any)
        assertNotEquals(decryptionHandle as Any, wrappingHandle as Any)

        assertEquals(SigningKeyHandle(sharedAlias), signingHandle)
        assertEquals(SigningKeyHandle(sharedAlias).hashCode(), signingHandle.hashCode())
        assertEquals(DecryptionKeyHandle(sharedAlias), decryptionHandle)
        assertEquals(DecryptionKeyHandle(sharedAlias).hashCode(), decryptionHandle.hashCode())

        assertThrows(IllegalArgumentException::class.java) {
            SigningKeyHandle(sharedAlias, role = KeyRole.ENCRYPTION)
        }
        assertThrows(IllegalArgumentException::class.java) {
            DecryptionKeyHandle(sharedAlias, role = KeyRole.SIGNING)
        }
        assertThrows(IllegalArgumentException::class.java) {
            WrappingKeyHandle(sharedAlias, role = KeyRole.SIGNING)
        }
    }

    @Test
    fun signingAndEncryptionPublicKeys_enforceRoleSeparationDefensiveCopiesAndEquality() {
        val rawSigningBytes = byteArrayOf(1, 2, 3, 4)
        val rawEncryptionBytes = byteArrayOf(1, 2, 3, 4)

        val signingPub = SigningPublicKey(rawSigningBytes)
        val signingPubCopy = SigningPublicKey(byteArrayOf(1, 2, 3, 4))
        val signingPubDifferent = SigningPublicKey(byteArrayOf(1, 2, 3, 5))
        val encryptionPub = EncryptionPublicKey(rawEncryptionBytes)
        val encryptionPubCopy = EncryptionPublicKey(byteArrayOf(1, 2, 3, 4))
        val encryptionPubDifferent = EncryptionPublicKey(byteArrayOf(1, 2, 3, 9))

        // Mutating original input arrays must not mutate stored key bytes
        rawSigningBytes[0] = 99
        rawEncryptionBytes[0] = 88

        assertArrayEquals(byteArrayOf(1, 2, 3, 4), signingPub.toByteArray())
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), encryptionPub.toByteArray())

        // Mutating returned arrays must not mutate internally stored bytes
        signingPub.toByteArray()[1] = 77
        encryptionPub.toByteArray()[1] = 66
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), signingPub.toByteArray())
        assertArrayEquals(byteArrayOf(1, 2, 3, 4), encryptionPub.toByteArray())

        // equals / hashCode consistency and cross-role inequality
        assertEquals(signingPub, signingPubCopy)
        assertEquals(signingPub.hashCode(), signingPubCopy.hashCode())
        assertNotEquals(signingPub, signingPubDifferent)

        assertEquals(encryptionPub, encryptionPubCopy)
        assertEquals(encryptionPub.hashCode(), encryptionPubCopy.hashCode())
        assertNotEquals(encryptionPub, encryptionPubDifferent)

        assertNotEquals(signingPub as Any, encryptionPub as Any)
        assertEquals("SigningPublicKey(sizeBytes=4)", signingPub.toString())
        assertEquals("EncryptionPublicKey(sizeBytes=4)", encryptionPub.toString())
    }

    @Test
    fun keyDescriptors_rejectEmptyKeysAndMismatchedRolesAndSeparateRemoteFromLocal() {
        assertThrows(IllegalArgumentException::class.java) {
            SigningPublicKey(ByteArray(0))
        }
        assertThrows(IllegalArgumentException::class.java) {
            EncryptionPublicKey(ByteArray(0))
        }

        val signingHandle = SigningKeyHandle(KeyAlias("sign-key"))
        val decryptionHandle = DecryptionKeyHandle(KeyAlias("enc-key"), keyId = KeyId("gw-key-1"))

        assertThrows(IllegalArgumentException::class.java) {
            SigningKeyDescriptor(
                handle = signingHandle,
                publicKey = SigningPublicKey(byteArrayOf(1, 2, 3)),
                protectionLevel = KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE,
                isHardwareBacked = false,
                role = KeyRole.ENCRYPTION,
            )
        }

        assertThrows(IllegalArgumentException::class.java) {
            RecipientEncryptionKeyDescriptor(
                keyId = KeyId("gw-key-1"),
                publicKey = EncryptionPublicKey(byteArrayOf(5, 6, 7)),
                role = KeyRole.SIGNING,
            )
        }

        assertThrows(IllegalArgumentException::class.java) {
            LocalEncryptionKeyDescriptor(
                handle = decryptionHandle,
                protectionLevel = KeyProtectionLevel.HARDWARE_TEE,
                isHardwareBacked = true,
                role = KeyRole.SIGNING,
            )
        }

        val remoteDescriptor = RecipientEncryptionKeyDescriptor(
            keyId = KeyId("gw-key-1"),
            publicKey = EncryptionPublicKey(byteArrayOf(5, 6, 7)),
        )
        val localDescriptor = LocalEncryptionKeyDescriptor(
            handle = decryptionHandle,
            protectionLevel = KeyProtectionLevel.HARDWARE_TEE,
            isHardwareBacked = true,
        )
        assertEquals(KeyRole.ENCRYPTION, remoteDescriptor.role)
        assertEquals(KeyRole.ENCRYPTION, localDescriptor.role)
    }

    @Test
    fun protectedKeyBlob_rejectsEmptyCiphertextCopiesInputAndOutputAndChecksEquality() {
        assertThrows(IllegalArgumentException::class.java) {
            ProtectedKeyBlob(ciphertext = ByteArray(0))
        }

        val secretCiphertext = byteArrayOf(0x11, 0x22, 0x33, 0x44)
        val metadata = byteArrayOf(0x01, 0x02)
        val blob = ProtectedKeyBlob(secretCiphertext, metadata)
        val sameBlob = ProtectedKeyBlob(byteArrayOf(0x11, 0x22, 0x33, 0x44), byteArrayOf(0x01, 0x02))
        val differentBlob = ProtectedKeyBlob(byteArrayOf(0x11, 0x22, 0x33, 0x44), byteArrayOf(0x01, 0x03))

        // Mutating original arrays does not affect stored bytes
        secretCiphertext[0] = 0x7F
        metadata[0] = 0x7F
        assertArrayEquals(byteArrayOf(0x11, 0x22, 0x33, 0x44), blob.toCiphertextByteArray())
        assertArrayEquals(byteArrayOf(0x01, 0x02), blob.toMetadataByteArray())

        // Mutating returned arrays does not affect stored bytes
        blob.toCiphertextByteArray()[1] = 0x55
        blob.toMetadataByteArray()[1] = 0x55
        assertArrayEquals(byteArrayOf(0x11, 0x22, 0x33, 0x44), blob.toCiphertextByteArray())
        assertArrayEquals(byteArrayOf(0x01, 0x02), blob.toMetadataByteArray())

        // equals / hashCode / redacted toString
        assertEquals(blob, sameBlob)
        assertEquals(blob.hashCode(), sameBlob.hashCode())
        assertNotEquals(blob, differentBlob)
        assertEquals("ProtectedKeyBlob(ciphertextBytes=4, metadataBytes=2)", blob.toString())
        assertFalse(blob.toString().contains("17"))
        assertFalse(blob.toString().contains("34"))
    }

    @Test
    fun secretKeyMaterial_redactsToStringDefensivelyCopiesWipesAndBlocksUseAfterClose() {
        assertThrows(IllegalArgumentException::class.java) {
            SecretKeyMaterial.fromCopy(ByteArray(0))
        }
        assertThrows(IllegalArgumentException::class.java) {
            SecretKeyMaterial.takeOwnership(ByteArray(0))
        }

        val callerInput = byteArrayOf(0x41, 0x42, 0x43, 0x44)
        val copiedMaterial = SecretKeyMaterial.fromCopy(callerInput)
        callerInput[0] = 0x7F

        // Input array mutation does not affect fromCopy()
        assertArrayEquals(byteArrayOf(0x41, 0x42, 0x43, 0x44), copiedMaterial.copyBytes())

        // Returned copy mutation does not affect internal state
        val leakedCopy = copiedMaterial.copyBytes()
        leakedCopy[0] = 0x00
        assertArrayEquals(byteArrayOf(0x41, 0x42, 0x43, 0x44), copiedMaterial.copyBytes())

        // Redacted toString before close
        val openString = copiedMaterial.toString()
        assertEquals("SecretKeyMaterial(closed=false, sizeBytes=4)", openString)
        assertFalse(openString.contains("65"))
        assertFalse(openString.contains("ABCD"))

        copiedMaterial.use { material ->
            val seen = material.useBytes { it.copyOf() }
            assertArrayEquals(byteArrayOf(0x41, 0x42, 0x43, 0x44), seen)
            assertFalse(material.isClosed)
        }

        // Closed state redaction and use-after-close protection
        assertTrue(copiedMaterial.isClosed)
        assertEquals("SecretKeyMaterial(closed=true)", copiedMaterial.toString())
        assertThrows(IllegalStateException::class.java) {
            copiedMaterial.sizeBytes
        }
        assertThrows(IllegalStateException::class.java) {
            copiedMaterial.copyBytes()
        }
        assertThrows(IllegalStateException::class.java) {
            copiedMaterial.useBytes { }
        }

        // Idempotent close/wipe and zeroization of owned buffer
        val owned = byteArrayOf(0x10, 0x20, 0x30)
        val holder = SecretKeyMaterial.takeOwnership(owned)
        holder.close()
        holder.wipe()
        assertTrue(holder.isClosed)
        assertArrayEquals(byteArrayOf(0, 0, 0), owned)
    }
}
