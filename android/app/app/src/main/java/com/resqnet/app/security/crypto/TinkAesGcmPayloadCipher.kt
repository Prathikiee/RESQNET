package com.resqnet.app.security.crypto

import com.google.crypto.tink.Aead
import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.aead.AeadConfig
import com.google.crypto.tink.aead.AesGcmKey
import com.google.crypto.tink.aead.AesGcmParameters
import com.google.crypto.tink.subtle.AesGcmJce
import com.google.crypto.tink.util.SecretBytes
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.SecretKeyMaterial
import java.security.GeneralSecurityException

/**
 * Symmetric AES-256-GCM authenticated encryption primitive using caller-provided per-payload DEKs.
 * Separated from [PayloadEncryptor]/[PayloadDecryptor] until DEC-02 finalizes recipient key distribution.
 */
interface DekPayloadCipher {
    suspend fun encrypt(
        dek: SecretKeyMaterial,
        plaintext: ByteArray,
        associatedData: ByteArray? = null,
    ): SecurityOutcome<AesGcmSealedPayload>

    suspend fun decrypt(
        dek: SecretKeyMaterial,
        encryptedData: AesGcmSealedPayload,
        associatedData: ByteArray? = null,
    ): SecurityOutcome<ByteArray>

    suspend fun encrypt(
        dek: SecretKeyMaterial,
        plaintext: PlaintextPayload,
        associatedData: AssociatedData? = null,
    ): SecurityOutcome<AesGcmSealedPayload> {
        val plaintextBytes = plaintext.toByteArray()
        return try {
            encrypt(
                dek = dek,
                plaintext = plaintextBytes,
                associatedData = associatedData?.toByteArray(),
            )
        } finally {
            plaintextBytes.fill(0)
        }
    }

    suspend fun decryptToPlaintextPayload(
        dek: SecretKeyMaterial,
        encryptedData: AesGcmSealedPayload,
        associatedData: AssociatedData? = null,
    ): SecurityOutcome<PlaintextPayload> {
        return when (
            val outcome = decrypt(
                dek = dek,
                encryptedData = encryptedData,
                associatedData = associatedData?.toByteArray(),
            )
        ) {
            is SecurityOutcome.Failure -> outcome
            is SecurityOutcome.Success -> {
                val decryptedBytes = outcome.value
                try {
                    if (decryptedBytes.isEmpty()) {
                        SecurityOutcome.Failure(
                            AuthenticationFailure(
                                code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                                safeMessage = "Decrypted payload is empty",
                            ),
                        )
                    } else {
                        SecurityOutcome.Success(PlaintextPayload(decryptedBytes))
                    }
                } finally {
                    decryptedBytes.fill(0)
                }
            }
        }
    }
}

/**
 * Google Tink 1.24.0 AES-256-GCM implementation using `AesGcmParameters` (`Variant.NO_PREFIX`,
 * 256-bit key, 96-bit random IV, 128-bit authentication tag) and `AesGcmJce`.
 */
class TinkAesGcmPayloadCipher : DekPayloadCipher {

    override suspend fun encrypt(
        dek: SecretKeyMaterial,
        plaintext: ByteArray,
        associatedData: ByteArray?,
    ): SecurityOutcome<AesGcmSealedPayload> {
        val plaintextCopy = plaintext.copyOf()
        val aadCopy = associatedData?.copyOf() ?: ByteArray(0)
        return try {
            val aeadOutcome = buildAeadForDek(dek)
            val aead = when (aeadOutcome) {
                is SecurityOutcome.Failure -> return aeadOutcome
                is SecurityOutcome.Success -> aeadOutcome.value
            }

            val combined = aead.encrypt(plaintextCopy, aadCopy)
            try {
                if (combined.size < NONCE_SIZE_BYTES + TAG_SIZE_BYTES) {
                    return SecurityOutcome.Failure(
                        CryptographicOperationFailure(
                            code = SecurityFailureCode.ENCRYPTION_FAILED,
                            safeMessage = "AES-256-GCM produced malformed output length",
                        ),
                    )
                }
                val nonce = combined.copyOfRange(0, NONCE_SIZE_BYTES)
                val ciphertextEnd = combined.size - TAG_SIZE_BYTES
                val ciphertext = combined.copyOfRange(NONCE_SIZE_BYTES, ciphertextEnd)
                val tag = combined.copyOfRange(ciphertextEnd, combined.size)
                SecurityOutcome.Success(
                    AesGcmSealedPayload(
                        nonce = nonce,
                        ciphertext = ciphertext,
                        authenticationTag = tag,
                        algorithm = SymmetricPayloadAlgorithm.AES_256_GCM_NO_PREFIX,
                        formatVersion = AesGcmSealedPayload.CURRENT_FORMAT_VERSION,
                    ),
                )
            } finally {
                combined.fill(0)
            }
        } catch (_: GeneralSecurityException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.ENCRYPTION_FAILED,
                    safeMessage = "AES-256-GCM payload encryption failed",
                ),
            )
        } catch (_: IllegalArgumentException) {
            SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Malformed input during AES-256-GCM encryption",
                ),
            )
        } finally {
            plaintextCopy.fill(0)
        }
    }

    override suspend fun decrypt(
        dek: SecretKeyMaterial,
        encryptedData: AesGcmSealedPayload,
        associatedData: ByteArray?,
    ): SecurityOutcome<ByteArray> {
        if (encryptedData.algorithm != SymmetricPayloadAlgorithm.AES_256_GCM_NO_PREFIX ||
            encryptedData.formatVersion != AesGcmSealedPayload.CURRENT_FORMAT_VERSION
        ) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Unsupported encrypted payload algorithm or format version",
                ),
            )
        }

        val nonce = encryptedData.nonceBytes()
        val ciphertext = encryptedData.ciphertextBytes()
        val tag = encryptedData.authenticationTagBytes()
        if (nonce.size != NONCE_SIZE_BYTES || tag.size != TAG_SIZE_BYTES) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Malformed AES-256-GCM nonce or authentication tag length",
                ),
            )
        }
        if (ciphertext.size > Int.MAX_VALUE - NONCE_SIZE_BYTES - TAG_SIZE_BYTES) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Encrypted payload exceeds supported size bounds",
                ),
            )
        }

        val aead = when (val aeadOutcome = buildAeadForDek(dek)) {
            is SecurityOutcome.Failure -> return aeadOutcome
            is SecurityOutcome.Success -> aeadOutcome.value
        }

        val combined = ByteArray(NONCE_SIZE_BYTES + ciphertext.size + TAG_SIZE_BYTES)
        nonce.copyInto(combined, destinationOffset = 0)
        ciphertext.copyInto(combined, destinationOffset = NONCE_SIZE_BYTES)
        tag.copyInto(combined, destinationOffset = NONCE_SIZE_BYTES + ciphertext.size)
        val aadCopy = associatedData?.copyOf() ?: ByteArray(0)

        return try {
            val decrypted = aead.decrypt(combined, aadCopy)
            SecurityOutcome.Success(decrypted)
        } catch (_: GeneralSecurityException) {
            SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
                    safeMessage = "AES-256-GCM authentication verification failed",
                ),
            )
        } catch (_: IllegalArgumentException) {
            SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Malformed input during AES-256-GCM decryption",
                ),
            )
        }
    }

    private fun buildAeadForDek(dek: SecretKeyMaterial): SecurityOutcome<Aead> {
        ensureRegistered()
        if (dek.isClosed) {
            return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Payload encryption key has already been wiped and closed",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        }

        return try {
            dek.useBytes { keyBytes ->
                if (keyBytes.size != DEK_SIZE_BYTES) {
                    return@useBytes SecurityOutcome.Failure(
                        AuthenticationFailure(
                            code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                            safeMessage = "Expected $DEK_SIZE_BYTES-byte AES-256 DEK, got ${keyBytes.size} bytes",
                        ),
                    )
                }
                val aesGcmKey = AesGcmKey.builder()
                    .setParameters(AES_256_GCM_PARAMETERS)
                    .setKeyBytes(SecretBytes.copyFrom(keyBytes, InsecureSecretKeyAccess.get()))
                    .build()
                SecurityOutcome.Success(AesGcmJce.create(aesGcmKey))
            }
        } catch (_: IllegalStateException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Payload encryption key has already been wiped and closed",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        } catch (_: GeneralSecurityException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.ENCRYPTION_FAILED,
                    safeMessage = "Unable to initialize Tink AES-256-GCM cipher",
                ),
            )
        }
    }

    companion object {
        const val DEK_SIZE_BYTES: Int = SecureRandomDekGenerator.DEK_SIZE_BYTES
        const val NONCE_SIZE_BYTES: Int = 12
        const val TAG_SIZE_BYTES: Int = 16

        private val registrationLock = Any()

        @Volatile
        private var registered = false

        private val AES_256_GCM_PARAMETERS: AesGcmParameters by lazy {
            ensureRegistered()
            AesGcmParameters.builder()
                .setKeySizeBytes(DEK_SIZE_BYTES)
                .setIvSizeBytes(NONCE_SIZE_BYTES)
                .setTagSizeBytes(TAG_SIZE_BYTES)
                .setVariant(AesGcmParameters.Variant.NO_PREFIX)
                .build()
        }

        private fun ensureRegistered() {
            if (!registered) {
                synchronized(registrationLock) {
                    if (!registered) {
                        AeadConfig.register()
                        registered = true
                    }
                }
            }
        }
    }
}
