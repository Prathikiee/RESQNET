package com.resqnet.app.security.key

import com.resqnet.app.security.failure.SecurityOutcome

/**
 * Abstraction over device key-protection capabilities (such as Android Keystore TEE/StrongBox
 * wrapping for API 26+) without leaking JCA or Android Keystore APIs.
 */
interface KeyProtectionProvider {
    fun supportedProtectionLevels(role: KeyRole): Set<KeyProtectionLevel>

    suspend fun protectKeyMaterial(
        wrappingKey: WrappingKeyHandle,
        keyMaterial: SecretKeyMaterial,
    ): SecurityOutcome<ProtectedKeyBlob>

    suspend fun unprotectKeyMaterial(
        wrappingKey: WrappingKeyHandle,
        protectedBlob: ProtectedKeyBlob,
    ): SecurityOutcome<SecretKeyMaterial>

    suspend fun deleteWrappingKey(wrappingKey: WrappingKeyHandle): SecurityOutcome<Unit>
}

/**
 * Retrieves recipient/gateway public encryption key descriptors and device-local
 * decryption key metadata separately from signing keys.
 */
interface EncryptionKeyProvider {
    suspend fun getRecipientEncryptionKey(keyId: KeyId): SecurityOutcome<RecipientEncryptionKeyDescriptor>

    suspend fun listRecipientEncryptionKeys(): SecurityOutcome<List<RecipientEncryptionKeyDescriptor>>

    suspend fun getLocalDecryptionKey(handle: DecryptionKeyHandle): SecurityOutcome<LocalEncryptionKeyDescriptor>
}
