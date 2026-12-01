package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.RecipientEncryptionKeyDescriptor

/**
 * Encrypts confidential incident payloads for an authorized recipient public key
 * (supporting symmetric AEAD or per-gateway hybrid encryption once finalized).
 */
interface PayloadEncryptor {
    suspend fun encrypt(
        recipientKey: RecipientEncryptionKeyDescriptor,
        plaintext: PlaintextPayload,
        associatedData: AssociatedData? = null,
    ): SecurityOutcome<EncryptedPayload>
}

/**
 * Decrypts confidential incident payloads on authorized decrypting nodes.
 */
interface PayloadDecryptor {
    suspend fun decrypt(
        decryptionKey: DecryptionKeyHandle,
        encryptedPayload: EncryptedPayload,
        associatedData: AssociatedData? = null,
    ): SecurityOutcome<PlaintextPayload>
}
