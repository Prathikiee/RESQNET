package com.resqnet.app.security.crypto

import com.google.crypto.tink.HybridDecrypt
import com.google.crypto.tink.HybridEncrypt
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.KeysetHandle
import com.google.crypto.tink.RegistryConfiguration
import com.google.crypto.tink.TinkProtoKeysetFormat
import com.google.crypto.tink.hybrid.HpkeParameters
import com.google.crypto.tink.hybrid.HpkePrivateKey
import com.google.crypto.tink.hybrid.HpkePublicKey
import com.google.crypto.tink.hybrid.HybridConfig
import com.google.crypto.tink.util.Bytes
import java.security.GeneralSecurityException

/**
 * Shared Google Tink 1.24.0 RFC 9180 HPKE support configured exclusively for:
 * - KEM: DHKEM(X25519, HKDF-SHA256)
 * - KDF: HKDF-SHA256
 * - AEAD: AES-256-GCM
 * - Variant: NO_PREFIX
 */
internal object TinkHpkeSupport {
    const val X25519_PUBLIC_KEY_SIZE_BYTES: Int = 32
    const val HPKE_ENC_SIZE_BYTES: Int = 32
    const val HPKE_AEAD_TAG_SIZE_BYTES: Int = 16
    const val MIN_ENCAPSULATED_SIZE_BYTES: Int = HPKE_ENC_SIZE_BYTES + HPKE_AEAD_TAG_SIZE_BYTES
    const val EXPECTED_DEK_SIZE_BYTES: Int = SecureRandomDekGenerator.DEK_SIZE_BYTES

    private val registrationLock = Any()

    @Volatile
    private var registered = false

    val HPKE_PARAMETERS: HpkeParameters by lazy {
        ensureRegistered()
        HpkeParameters.builder()
            .setKemId(HpkeParameters.KemId.DHKEM_X25519_HKDF_SHA256)
            .setKdfId(HpkeParameters.KdfId.HKDF_SHA256)
            .setAeadId(HpkeParameters.AeadId.AES_256_GCM)
            .setVariant(HpkeParameters.Variant.NO_PREFIX)
            .build()
    }

    fun ensureRegistered() {
        if (!registered) {
            synchronized(registrationLock) {
                if (!registered) {
                    HybridConfig.register()
                    registered = true
                }
            }
        }
    }

    fun isValidX25519PublicKeyBytes(bytes: ByteArray): Boolean =
        bytes.size == X25519_PUBLIC_KEY_SIZE_BYTES && !bytes.all { it == 0.toByte() }

    @Throws(GeneralSecurityException::class)
    fun generateRecipientKeyPair(): GeneratedHpkeKeyset {
        ensureRegistered()
        val privateHandle = KeysetHandle.generateNew(HPKE_PARAMETERS, RegistryConfiguration.get())
        val privateKey = extractValidatedPrivateKey(privateHandle)
        val rawPublicKey = privateKey.publicKey.publicKeyBytes.toByteArray()
        if (!isValidX25519PublicKeyBytes(rawPublicKey)) {
            throw GeneralSecurityException("Generated HPKE X25519 public key failed validation")
        }
        val serializedKeyset = TinkProtoKeysetFormat.serializeKeyset(
            privateHandle,
            InsecureSecretKeyAccess.get(),
            RegistryConfiguration.get(),
        )
        return GeneratedHpkeKeyset(
            rawPublicKeyBytes = rawPublicKey,
            serializedPrivateKeyset = serializedKeyset,
        )
    }

    @Throws(GeneralSecurityException::class)
    fun createHybridEncrypt(rawPublicKeyBytes: ByteArray): HybridEncrypt {
        if (!isValidX25519PublicKeyBytes(rawPublicKeyBytes)) {
            throw GeneralSecurityException("Invalid X25519 recipient public key")
        }
        ensureRegistered()
        val hpkePublicKey = HpkePublicKey.create(
            HPKE_PARAMETERS,
            Bytes.copyFrom(rawPublicKeyBytes),
            null,
        )
        val publicKeysetHandle = KeysetHandle.newBuilder()
            .addEntry(
                KeysetHandle.importKey(hpkePublicKey)
                    .withRandomId()
                    .makePrimary(),
            )
            .build()
        return publicKeysetHandle.getPrimitive(RegistryConfiguration.get(), HybridEncrypt::class.java)
    }

    @Throws(GeneralSecurityException::class)
    fun createHybridDecrypt(
        serializedPrivateKeyset: ByteArray,
        expectedPublicKeyBytes: ByteArray,
    ): HybridDecrypt {
        ensureRegistered()
        val privateHandle = TinkProtoKeysetFormat.parseKeyset(
            serializedPrivateKeyset,
            InsecureSecretKeyAccess.get(),
            RegistryConfiguration.get(),
        )
        val privateKey = extractValidatedPrivateKey(privateHandle)
        val actualPublicKeyBytes = privateKey.publicKey.publicKeyBytes.toByteArray()
        if (!actualPublicKeyBytes.contentEquals(expectedPublicKeyBytes)) {
            throw GeneralSecurityException("Stored HPKE private keyset does not match expected public key")
        }
        return privateHandle.getPrimitive(RegistryConfiguration.get(), HybridDecrypt::class.java)
    }

    @Throws(GeneralSecurityException::class)
    private fun extractValidatedPrivateKey(handle: KeysetHandle): HpkePrivateKey {
        if (handle.size() != 1) {
            throw GeneralSecurityException("HPKE recipient keyset must contain exactly one primary key")
        }
        val primaryKey = handle.primary.key
        if (primaryKey !is HpkePrivateKey) {
            throw GeneralSecurityException("Keyset primary entry is not an HPKE private key")
        }
        if (primaryKey.parameters != HPKE_PARAMETERS) {
            throw GeneralSecurityException("HPKE private key parameters do not match RESQNET suite")
        }
        return primaryKey
    }
}

internal class GeneratedHpkeKeyset(
    val rawPublicKeyBytes: ByteArray,
    val serializedPrivateKeyset: ByteArray,
)
