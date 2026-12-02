package com.resqnet.app.security.keystore

import android.content.Context
import android.os.Build
import android.security.keystore.KeyPermanentlyInvalidatedException
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.WrappingKeyHandle
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.security.GeneralSecurityException
import java.security.ProviderException
import javax.crypto.AEADBadTagException
import javax.crypto.SecretKey

/**
 * Optional read-only capability for inspecting whether a local wrapping key already exists
 * and is compatible before wrapping or rolling back key-provisioning operations.
 */
interface WrappingKeyStatusProvider {
    suspend fun inspectWrappingKey(wrappingKey: WrappingKeyHandle): SecurityOutcome<WrappingKeyStatus>
}

/**
 * Local [KeyProtectionProvider] backed by Android Keystore AES-256-GCM wrapping keys.
 *
 * - Attempts StrongBox backing on API 28+ when supported and falls back to TEE / standard
 *   Android Keystore when StrongBox is unavailable.
 * - Uses randomized Keystore-generated 12-byte GCM IVs (`setRandomizedEncryptionRequired(true)`).
 * - Never overwrites or deletes existing keys on incompatibility or invalidation errors.
 * - Reports hardware-backed protection only when confirmed by Android Keystore key metadata.
 */
class AndroidKeystoreKeyProtectionProvider internal constructor(
    private val backend: WrappingKeyBackend,
    private val cipherEngine: AesGcmCipherEngine = JcaAesGcmCipherEngine(),
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val sdkIntProvider: () -> Int = { Build.VERSION.SDK_INT },
) : KeyProtectionProvider, WrappingKeyStatusProvider {

    constructor(
        context: Context,
        ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    ) : this(
        backend = AndroidKeystoreBackend(context.applicationContext),
        cipherEngine = JcaAesGcmCipherEngine(),
        ioDispatcher = ioDispatcher,
    )

    private val keyMutex = Mutex()

    override fun supportedProtectionLevels(role: KeyRole): Set<KeyProtectionLevel> {
        val strongBoxSupported = try {
            backend.isStrongBoxCandidateSupported()
        } catch (_: RuntimeException) {
            false
        }
        return when (role) {
            KeyRole.ENCRYPTION -> buildSet {
                if (strongBoxSupported) {
                    add(KeyProtectionLevel.HARDWARE_STRONGBOX)
                }
                add(KeyProtectionLevel.HARDWARE_TEE)
                add(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE)
            }

            KeyRole.SIGNING -> buildSet {
                if (sdkIntProvider() >= Build.VERSION_CODES.TIRAMISU) {
                    if (strongBoxSupported) {
                        add(KeyProtectionLevel.HARDWARE_STRONGBOX)
                    }
                    add(KeyProtectionLevel.HARDWARE_TEE)
                }
                add(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE)
            }
        }
    }

    /**
     * Inspects an existing wrapping key's actual protection level without creating or modifying it.
     */
    override suspend fun inspectWrappingKey(
        wrappingKey: WrappingKeyHandle,
    ): SecurityOutcome<WrappingKeyStatus> = withContext(ioDispatcher) {
        keyMutex.withLock {
            when (val load = safeLoadExistingWrappingKey(wrappingKey)) {
                is WrappingKeyLoadResult.Found -> SecurityOutcome.Success(
                    WrappingKeyStatus(
                        alias = wrappingKey.alias,
                        protectionLevel = load.protectionLevel,
                        isHardwareBacked = load.isHardwareBacked,
                    ),
                )

                WrappingKeyLoadResult.NotFound -> SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_NOT_FOUND,
                        safeMessage = "Wrapping key was not found",
                        keyAlias = wrappingKey.alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )

                WrappingKeyLoadResult.IncompatibleKey -> SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                        safeMessage = "Existing key entry is incompatible with AES-256-GCM wrapping",
                        keyAlias = wrappingKey.alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )

                WrappingKeyLoadResult.PermanentlyInvalidated -> SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Wrapping key has been permanently invalidated",
                        keyAlias = wrappingKey.alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )

                is WrappingKeyLoadResult.Unavailable -> SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Keystore wrapping key is unavailable",
                        keyAlias = wrappingKey.alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )
            }
        }
    }

    override suspend fun protectKeyMaterial(
        wrappingKey: WrappingKeyHandle,
        keyMaterial: SecretKeyMaterial,
    ): SecurityOutcome<ProtectedKeyBlob> = withContext(ioDispatcher) {
        if (keyMaterial.isClosed) {
            return@withContext SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.ENCRYPTION_FAILED,
                    safeMessage = "Secret key material is closed and cannot be wrapped",
                ),
            )
        }

        val secretKey = keyMutex.withLock {
            when (val resolved = getOrCreateWrappingKeyLocked(wrappingKey)) {
                is SecurityOutcome.Success -> resolved.value
                is SecurityOutcome.Failure -> return@withContext resolved
            }
        }

        val aad = buildWrapAad(wrappingKey)
        try {
            val encrypted = keyMaterial.useBytes { plaintext ->
                cipherEngine.encrypt(
                    key = secretKey,
                    plaintext = plaintext,
                    aad = aad,
                )
            }
            if (encrypted.iv.size !in MIN_IV_BYTES..MAX_IV_BYTES) {
                return@withContext SecurityOutcome.Failure(
                    CryptographicOperationFailure(
                        code = SecurityFailureCode.ENCRYPTION_FAILED,
                        safeMessage = "Wrapping cipher produced an invalid IV length",
                    ),
                )
            }
            val metadata = encodeMetadata(encrypted.iv)
            SecurityOutcome.Success(
                ProtectedKeyBlob(
                    ciphertext = encrypted.ciphertextWithTag,
                    metadata = metadata,
                ),
            )
        } catch (_: IllegalStateException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.ENCRYPTION_FAILED,
                    safeMessage = "Secret key material could not be accessed for wrapping",
                ),
            )
        } catch (_: KeyPermanentlyInvalidatedException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Wrapping key has been permanently invalidated",
                    keyAlias = wrappingKey.alias,
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        } catch (_: GeneralSecurityException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.ENCRYPTION_FAILED,
                    safeMessage = "Key material wrapping failed",
                ),
            )
        } catch (_: ProviderException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Keystore provider failed during key wrapping",
                    keyAlias = wrappingKey.alias,
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        }
    }

    override suspend fun unprotectKeyMaterial(
        wrappingKey: WrappingKeyHandle,
        protectedBlob: ProtectedKeyBlob,
    ): SecurityOutcome<SecretKeyMaterial> = withContext(ioDispatcher) {
        val iv = decodeMetadataIv(protectedBlob.toMetadataByteArray())
            ?: return@withContext SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Protected key blob metadata is malformed",
                ),
            )

        val ciphertextWithTag = protectedBlob.toCiphertextByteArray()
        if (ciphertextWithTag.size <= GCM_TAG_BYTES) {
            return@withContext SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
                    safeMessage = "Protected key blob ciphertext is truncated",
                ),
            )
        }

        val secretKey = keyMutex.withLock {
            when (val load = safeLoadExistingWrappingKey(wrappingKey)) {
                is WrappingKeyLoadResult.Found -> load.key
                WrappingKeyLoadResult.NotFound -> return@withContext SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_NOT_FOUND,
                        safeMessage = "Wrapping key was not found",
                        keyAlias = wrappingKey.alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )

                WrappingKeyLoadResult.IncompatibleKey -> return@withContext SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                        safeMessage = "Existing key entry is incompatible with AES-256-GCM unwrapping",
                        keyAlias = wrappingKey.alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )

                WrappingKeyLoadResult.PermanentlyInvalidated -> return@withContext SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Wrapping key has been permanently invalidated",
                        keyAlias = wrappingKey.alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )

                is WrappingKeyLoadResult.Unavailable -> return@withContext SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Keystore wrapping key is unavailable",
                        keyAlias = wrappingKey.alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )
            }
        }

        val aad = buildWrapAad(wrappingKey)
        try {
            val plaintext = cipherEngine.decrypt(
                key = secretKey,
                iv = iv,
                ciphertextWithTag = ciphertextWithTag,
                aad = aad,
            )
            if (plaintext.isEmpty()) {
                return@withContext SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                        safeMessage = "Unwrapped key material was empty",
                    ),
                )
            }
            SecurityOutcome.Success(SecretKeyMaterial.takeOwnership(plaintext))
        } catch (_: AEADBadTagException) {
            SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
                    safeMessage = "Wrapped key authentication tag verification failed",
                ),
            )
        } catch (_: KeyPermanentlyInvalidatedException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Wrapping key has been permanently invalidated",
                    keyAlias = wrappingKey.alias,
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        } catch (_: GeneralSecurityException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.DECRYPTION_FAILED,
                    safeMessage = "Key material unwrapping failed",
                ),
            )
        } catch (_: ProviderException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Keystore provider failed during key unwrapping",
                    keyAlias = wrappingKey.alias,
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        }
    }

    override suspend fun deleteWrappingKey(
        wrappingKey: WrappingKeyHandle,
    ): SecurityOutcome<Unit> = withContext(ioDispatcher) {
        keyMutex.withLock {
            when (safeLoadExistingWrappingKey(wrappingKey)) {
                WrappingKeyLoadResult.IncompatibleKey -> {
                    return@withContext SecurityOutcome.Failure(
                        KeyManagementFailure(
                            code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                            safeMessage = "Refusing to delete incompatible Keystore entry",
                            keyAlias = wrappingKey.alias,
                            keyRole = KeyRole.ENCRYPTION,
                        ),
                    )
                }

                is WrappingKeyLoadResult.Unavailable -> {
                    return@withContext SecurityOutcome.Failure(
                        KeyManagementFailure(
                            code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                            safeMessage = "Keystore entry could not be verified before deletion",
                            keyAlias = wrappingKey.alias,
                            keyRole = KeyRole.ENCRYPTION,
                        ),
                    )
                }

                is WrappingKeyLoadResult.Found,
                WrappingKeyLoadResult.NotFound,
                WrappingKeyLoadResult.PermanentlyInvalidated,
                -> Unit
            }

            val deleted = try {
                backend.deleteKey(wrappingKey.alias.value)
            } catch (_: GeneralSecurityException) {
                false
            } catch (_: ProviderException) {
                false
            }
            if (deleted) {
                SecurityOutcome.Success(Unit)
            } else {
                SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Failed to delete Keystore wrapping key",
                        keyAlias = wrappingKey.alias,
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )
            }
        }
    }

    private fun safeLoadExistingWrappingKey(wrappingKey: WrappingKeyHandle): WrappingKeyLoadResult =
        try {
            backend.loadExistingWrappingKey(wrappingKey.alias.value)
        } catch (_: KeyPermanentlyInvalidatedException) {
            WrappingKeyLoadResult.PermanentlyInvalidated
        } catch (_: GeneralSecurityException) {
            WrappingKeyLoadResult.Unavailable("Keystore wrapping key could not be accessed")
        } catch (_: ProviderException) {
            WrappingKeyLoadResult.Unavailable("Keystore provider failed accessing wrapping key")
        }

    private fun safeGenerateWrappingKey(
        alias: String,
        useStrongBox: Boolean,
    ): WrappingKeyGenerationResult = try {
        backend.generateWrappingKey(alias = alias, useStrongBox = useStrongBox)
    } catch (_: GeneralSecurityException) {
        WrappingKeyGenerationResult.Failed("Failed to generate Keystore wrapping key")
    } catch (_: ProviderException) {
        WrappingKeyGenerationResult.Failed("Keystore provider failed generating wrapping key")
    }

    private fun getOrCreateWrappingKeyLocked(
        wrappingKey: WrappingKeyHandle,
    ): SecurityOutcome<SecretKey> {
        val alias = wrappingKey.alias.value
        return when (val load = safeLoadExistingWrappingKey(wrappingKey)) {
            is WrappingKeyLoadResult.Found -> SecurityOutcome.Success(load.key)
            WrappingKeyLoadResult.IncompatibleKey -> SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                    safeMessage = "Existing key entry is incompatible with AES-256-GCM wrapping",
                    keyAlias = wrappingKey.alias,
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )

            WrappingKeyLoadResult.PermanentlyInvalidated -> SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Existing wrapping key has been permanently invalidated",
                    keyAlias = wrappingKey.alias,
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )

            is WrappingKeyLoadResult.Unavailable -> SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Keystore wrapping key is unavailable",
                    keyAlias = wrappingKey.alias,
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )

            WrappingKeyLoadResult.NotFound -> {
                val preferStrongBox = try {
                    backend.isStrongBoxCandidateSupported()
                } catch (_: RuntimeException) {
                    false
                }
                if (preferStrongBox) {
                    when (val strongBoxAttempt = safeGenerateWrappingKey(alias, useStrongBox = true)) {
                        is WrappingKeyGenerationResult.Created ->
                            return SecurityOutcome.Success(strongBoxAttempt.key)

                        WrappingKeyGenerationResult.StrongBoxUnavailable -> {
                            // Fall back to standard TEE / Android Keystore below.
                        }

                        is WrappingKeyGenerationResult.Failed -> return SecurityOutcome.Failure(
                            KeyManagementFailure(
                                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                                safeMessage = "Failed to create StrongBox wrapping key",
                                keyAlias = wrappingKey.alias,
                                keyRole = KeyRole.ENCRYPTION,
                            ),
                        )
                    }
                }

                when (val teeAttempt = safeGenerateWrappingKey(alias, useStrongBox = false)) {
                    is WrappingKeyGenerationResult.Created -> SecurityOutcome.Success(teeAttempt.key)
                    WrappingKeyGenerationResult.StrongBoxUnavailable,
                    is WrappingKeyGenerationResult.Failed,
                    -> SecurityOutcome.Failure(
                        KeyManagementFailure(
                            code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                            safeMessage = "Failed to create Android Keystore wrapping key",
                            keyAlias = wrappingKey.alias,
                            keyRole = KeyRole.ENCRYPTION,
                        ),
                    )
                }
            }
        }
    }

    internal companion object {
        private const val METADATA_VERSION: Byte = 0x01
        private const val MIN_IV_BYTES = 12
        private const val MAX_IV_BYTES = 16
        private const val GCM_TAG_BYTES = 16
        private const val AAD_PREFIX = "RESQNET-LOCAL-WRAP-V1:"

        internal fun buildWrapAad(wrappingKey: WrappingKeyHandle): ByteArray =
            (AAD_PREFIX + wrappingKey.alias.value).encodeToByteArray()

        internal fun encodeMetadata(iv: ByteArray): ByteArray {
            require(iv.size in MIN_IV_BYTES..MAX_IV_BYTES) {
                "Unsupported GCM IV length: ${iv.size}"
            }
            return ByteArray(2 + iv.size).apply {
                this[0] = METADATA_VERSION
                this[1] = iv.size.toByte()
                iv.copyInto(destination = this, destinationOffset = 2)
            }
        }

        internal fun decodeMetadataIv(metadata: ByteArray): ByteArray? {
            if (metadata.size < 2 + MIN_IV_BYTES) return null
            if (metadata[0] != METADATA_VERSION) return null
            val ivLength = metadata[1].toInt() and 0xFF
            if (ivLength !in MIN_IV_BYTES..MAX_IV_BYTES) return null
            if (metadata.size != 2 + ivLength) return null
            return metadata.copyOfRange(2, 2 + ivLength)
        }
    }
}
