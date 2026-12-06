package com.resqnet.app.security.keystore

import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.RequiresApi
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.SpkiParseOutcome
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.SigningKeyDescriptor
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.WrappingKeyHandle
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.withContext
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.InvalidAlgorithmParameterException
import java.security.InvalidKeyException
import java.security.KeyFactory
import java.security.KeyPairGenerator
import java.security.KeyStore
import java.security.NoSuchAlgorithmException
import java.security.NoSuchProviderException
import java.security.PrivateKey
import java.security.ProviderException
import java.security.Signature
import java.security.SignatureException
import java.security.UnrecoverableEntryException
import java.security.spec.InvalidKeySpecException

/**
 * Internal signing key backend contract shared by the API 33+ native Keystore backend
 * and the API 26-32 Keystore-wrapped Tink software backend.
 */
internal sealed interface BackendCreationOutcome {
    data class Created(val descriptor: SigningKeyDescriptor) : BackendCreationOutcome
    data object AlgorithmUnsupported : BackendCreationOutcome
    data class Failed(val failure: SecurityOutcome.Failure) : BackendCreationOutcome
}

internal interface Ed25519SigningKeyBackend {
    suspend fun hasSigningKey(handle: SigningKeyHandle): SecurityOutcome<Boolean>

    suspend fun getSigningKeyDescriptor(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor>

    suspend fun createSigningKey(handle: SigningKeyHandle): BackendCreationOutcome

    suspend fun rotateSigningKey(handle: SigningKeyHandle): BackendCreationOutcome

    suspend fun deleteSigningKey(handle: SigningKeyHandle): SecurityOutcome<Unit>

    suspend fun sign(handle: SigningKeyHandle, canonicalPayload: ByteArray): SecurityOutcome<SignatureBytes>
}

/**
 * API 26-32 signing backend storing Tink Ed25519 private seeds encrypted at rest via
 * [KeyProtectionProvider] (`KEYSTORE_WRAPPED_SOFTWARE`) and zeroizing unwrapped seeds after signing.
 */
internal class WrappedTinkEd25519Backend(
    private val keyProtectionProvider: KeyProtectionProvider,
    private val recordStore: SigningKeyRecordStore,
) : Ed25519SigningKeyBackend {

    override suspend fun hasSigningKey(handle: SigningKeyHandle): SecurityOutcome<Boolean> {
        return when (val recordOutcome = recordStore.get(handle.alias)) {
            is SecurityOutcome.Failure -> recordOutcome
            is SecurityOutcome.Success -> {
                if (recordOutcome.value == null) {
                    return SecurityOutcome.Success(false)
                }
                when (val desc = getSigningKeyDescriptor(handle)) {
                    is SecurityOutcome.Success -> SecurityOutcome.Success(true)
                    is SecurityOutcome.Failure -> desc
                }
            }
        }
    }

    override suspend fun getSigningKeyDescriptor(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor> {
        return when (val recordOutcome = recordStore.get(handle.alias)) {
            is SecurityOutcome.Failure -> recordOutcome
            is SecurityOutcome.Success -> {
                val record = recordOutcome.value ?: return SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_NOT_FOUND,
                        safeMessage = "Wrapped signing key not found",
                        keyAlias = handle.alias,
                        keyRole = KeyRole.SIGNING,
                    ),
                )
                when (Ed25519PublicKeyCodec.extractValidatedRawBytes(record.publicKey)) {
                    is SecurityOutcome.Failure -> return SecurityOutcome.Failure(
                        KeyManagementFailure(
                            code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                            safeMessage = "Stored wrapped signing public key is invalid",
                            keyAlias = handle.alias,
                            keyRole = KeyRole.SIGNING,
                        ),
                    )

                    is SecurityOutcome.Success -> Unit
                }

                if (keyProtectionProvider is WrappingKeyStatusProvider) {
                    when (val wrapStatus = keyProtectionProvider.inspectWrappingKey(wrappingHandleFor(handle.alias))) {
                        is SecurityOutcome.Success -> Unit
                        is SecurityOutcome.Failure -> {
                            val mappedCode = if (wrapStatus.failure.code == SecurityFailureCode.KEY_NOT_FOUND) {
                                SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE
                            } else {
                                wrapStatus.failure.code
                            }
                            return SecurityOutcome.Failure(
                                KeyManagementFailure(
                                    code = mappedCode,
                                    safeMessage = "Wrapping key for wrapped signing key is unavailable or incompatible",
                                    keyAlias = handle.alias,
                                    keyRole = KeyRole.SIGNING,
                                ),
                            )
                        }
                    }
                }

                SecurityOutcome.Success(descriptorFor(handle, record.publicKey))
            }
        }
    }

    override suspend fun createSigningKey(handle: SigningKeyHandle): BackendCreationOutcome =
        generateAndPersistWrappedKey(handle)

    override suspend fun rotateSigningKey(handle: SigningKeyHandle): BackendCreationOutcome =
        generateAndPersistWrappedKey(handle)

    override suspend fun deleteSigningKey(handle: SigningKeyHandle): SecurityOutcome<Unit> {
        val deleteRecordOutcome = recordStore.delete(handle.alias)
        val deleteWrappingOutcome = keyProtectionProvider.deleteWrappingKey(wrappingHandleFor(handle.alias))
        return when {
            deleteRecordOutcome is SecurityOutcome.Failure -> deleteRecordOutcome
            deleteWrappingOutcome is SecurityOutcome.Failure -> deleteWrappingOutcome
            else -> SecurityOutcome.Success(Unit)
        }
    }

    override suspend fun sign(
        handle: SigningKeyHandle,
        canonicalPayload: ByteArray,
    ): SecurityOutcome<SignatureBytes> {
        val record = when (val recordOutcome = recordStore.get(handle.alias)) {
            is SecurityOutcome.Failure -> return recordOutcome
            is SecurityOutcome.Success -> recordOutcome.value ?: return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Wrapped signing key not found",
                    keyAlias = handle.alias,
                    keyRole = KeyRole.SIGNING,
                ),
            )
        }

        val rawPublicKey = when (val pubOutcome = Ed25519PublicKeyCodec.extractValidatedRawBytes(record.publicKey)) {
            is SecurityOutcome.Failure -> return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Stored wrapped signing public key is invalid",
                    keyAlias = handle.alias,
                    keyRole = KeyRole.SIGNING,
                ),
            )

            is SecurityOutcome.Success -> pubOutcome.value
        }

        val wrappingHandle = wrappingHandleFor(handle.alias)
        return when (val unwrapOutcome = keyProtectionProvider.unprotectKeyMaterial(wrappingHandle, record.protectedPrivateSeed)) {
            is SecurityOutcome.Failure -> unwrapOutcome
            is SecurityOutcome.Success -> {
                unwrapOutcome.value.use { seedMaterial ->
                    try {
                        val signatureBytes = seedMaterial.useBytes { seed ->
                            if (seed.size != Ed25519PublicKeyCodec.ED25519_SEED_SIZE_BYTES) {
                                throw GeneralSecurityException("Unwrapped Ed25519 private seed has invalid length")
                            }
                            TinkEd25519Support.signRaw(
                                privateSeedBytes = seed,
                                rawPublicKeyBytes = rawPublicKey,
                                payload = canonicalPayload,
                            )
                        }
                        SecurityOutcome.Success(SignatureBytes(signatureBytes))
                    } catch (_: GeneralSecurityException) {
                        SecurityOutcome.Failure(
                            CryptographicOperationFailure(
                                code = SecurityFailureCode.SIGNING_FAILED,
                                safeMessage = "Failed to sign payload with wrapped Ed25519 key",
                            ),
                        )
                    } catch (_: IllegalArgumentException) {
                        SecurityOutcome.Failure(
                            CryptographicOperationFailure(
                                code = SecurityFailureCode.SIGNING_FAILED,
                                safeMessage = "Invalid input during wrapped Ed25519 signing",
                            ),
                        )
                    }
                }
            }
        }
    }

    private suspend fun generateAndPersistWrappedKey(handle: SigningKeyHandle): BackendCreationOutcome {
        val wrappingHandle = wrappingHandleFor(handle.alias)
        val wrappingKeyExistedBefore = if (keyProtectionProvider is WrappingKeyStatusProvider) {
            when (val wrapStatus = keyProtectionProvider.inspectWrappingKey(wrappingHandle)) {
                is SecurityOutcome.Success -> true
                is SecurityOutcome.Failure -> {
                    if (wrapStatus.failure.code == SecurityFailureCode.KEY_NOT_FOUND) {
                        false
                    } else {
                        return BackendCreationOutcome.Failed(wrapStatus)
                    }
                }
            }
        } else {
            (recordStore.get(handle.alias) as? SecurityOutcome.Success)?.value != null
        }

        val rawPair = try {
            TinkEd25519Support.generateRawKeyPair()
        } catch (_: GeneralSecurityException) {
            return BackendCreationOutcome.Failed(
                SecurityOutcome.Failure(
                    CryptographicOperationFailure(
                        code = SecurityFailureCode.SIGNING_FAILED,
                        safeMessage = "Failed to generate Tink Ed25519 key pair",
                    ),
                ),
            )
        }

        var rawSeedOwnedByMaterial = false
        val seedMaterial = try {
            val publicKey = com.resqnet.app.security.key.SigningPublicKey(rawPair.rawPublicKeyBytes)
            val owned = SecretKeyMaterial.takeOwnership(rawPair.privateSeedBytes)
            rawSeedOwnedByMaterial = true
            publicKey to owned
        } catch (_: IllegalArgumentException) {
            return BackendCreationOutcome.Failed(
                SecurityOutcome.Failure(
                    CryptographicOperationFailure(
                        code = SecurityFailureCode.SIGNING_FAILED,
                        safeMessage = "Generated Ed25519 public key is invalid",
                    ),
                ),
            )
        } finally {
            if (!rawSeedOwnedByMaterial) {
                rawPair.privateSeedBytes.fill(0)
            }
        }

        val (publicKey, ownedSeedMaterial) = seedMaterial
        return ownedSeedMaterial.use { ownedSeed ->
            when (val protectOutcome = keyProtectionProvider.protectKeyMaterial(wrappingHandle, ownedSeed)) {
                is SecurityOutcome.Failure -> BackendCreationOutcome.Failed(protectOutcome)
                is SecurityOutcome.Success -> {
                    val record = WrappedSigningKeyRecord(
                        publicKey = publicKey,
                        protectedPrivateSeed = protectOutcome.value,
                    )
                    var persisted = false
                    try {
                        when (val putOutcome = recordStore.put(handle.alias, record)) {
                            is SecurityOutcome.Success -> {
                                persisted = true
                                BackendCreationOutcome.Created(
                                    descriptorFor(handle, publicKey),
                                )
                            }

                            is SecurityOutcome.Failure -> BackendCreationOutcome.Failed(putOutcome)
                        }
                    } finally {
                        // Roll back ONLY if this operation created the wrapping key.
                        if (!persisted && !wrappingKeyExistedBefore) {
                            withContext(NonCancellable) {
                                keyProtectionProvider.deleteWrappingKey(wrappingHandle)
                            }
                        }
                    }
                }
            }
        }
    }

    private fun descriptorFor(
        handle: SigningKeyHandle,
        publicKey: com.resqnet.app.security.key.SigningPublicKey,
    ): SigningKeyDescriptor {
        val supported = keyProtectionProvider.supportedProtectionLevels(KeyRole.SIGNING)
        val level = if (KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE in supported) {
            KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE
        } else {
            supported.firstOrNull() ?: KeyProtectionLevel.EPHEMERAL_IN_MEMORY
        }
        return SigningKeyDescriptor(
            handle = handle,
            publicKey = publicKey,
            protectionLevel = level,
            isHardwareBacked = false,
            role = KeyRole.SIGNING,
        )
    }

    internal companion object {
        fun wrappingHandleFor(signingAlias: KeyAlias): WrappingKeyHandle =
            WrappingKeyHandle(
                alias = KeyAlias("resqnet.wrap.signing.${FileSigningKeyRecordStore.aliasDigestHex(signingAlias)}"),
                role = KeyRole.ENCRYPTION,
            )
    }
}

/**
 * API 33+ native Android Keystore Ed25519 backend using KeyMint (`HARDWARE_STRONGBOX` ->
 * `HARDWARE_TEE` fallback) and `Signature.getInstance("Ed25519")`.
 */
@RequiresApi(Build.VERSION_CODES.TIRAMISU)
internal data class KeystoreSigningKeyInfo(
    val purposes: Int,
    val securityLevel: Int?,
)

@RequiresApi(Build.VERSION_CODES.TIRAMISU)
internal class AndroidKeystoreEd25519Backend(
    private val keyStoreProvider: () -> KeyStore = {
        KeyStore.getInstance(KEYSTORE_PROVIDER).apply { load(null) }
    },
    private val keyPairGeneratorProvider: () -> KeyPairGenerator = {
        KeyPairGenerator.getInstance(KEYSTORE_ED25519_ALGORITHM, KEYSTORE_PROVIDER)
    },
    private val specFactory: (alias: String, strongBox: Boolean) -> java.security.spec.AlgorithmParameterSpec = { alias, strongBox ->
        KeyGenParameterSpec.Builder(
            alias,
            KeyProperties.PURPOSE_SIGN or KeyProperties.PURPOSE_VERIFY,
        )
            .setIsStrongBoxBacked(strongBox)
            .build()
    },
    private val keyInfoInspector: (PrivateKey) -> SecurityOutcome<KeystoreSigningKeyInfo> = { privateKey ->
        readPlatformKeyInfo(privateKey)
    },
) : Ed25519SigningKeyBackend {

    override suspend fun hasSigningKey(handle: SigningKeyHandle): SecurityOutcome<Boolean> {
        val keyStore = openKeyStoreOrNull()
            ?: return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Android Keystore is unavailable",
            )

        return try {
            if (!keyStore.containsAlias(handle.alias.value)) {
                return SecurityOutcome.Success(false)
            }
            when (val inspectOutcome = inspectExistingKeystoreEntry(keyStore, handle)) {
                is SecurityOutcome.Success -> SecurityOutcome.Success(true)
                is SecurityOutcome.Failure -> inspectOutcome
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exception: GeneralSecurityException) {
            mapKeystoreException(handle.alias, exception)
        } catch (exception: ProviderException) {
            mapKeystoreException(handle.alias, exception)
        }
    }

    override suspend fun getSigningKeyDescriptor(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor> {
        val keyStore = openKeyStoreOrNull()
            ?: return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Android Keystore is unavailable",
            )

        return try {
            if (!keyStore.containsAlias(handle.alias.value)) {
                return keyManagementFailure(
                    alias = handle.alias,
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    message = "Android Keystore signing key not found",
                )
            }
            when (val loaded = inspectExistingKeystoreEntry(keyStore, handle)) {
                is SecurityOutcome.Failure -> loaded
                is SecurityOutcome.Success -> SecurityOutcome.Success(loaded.value.descriptor)
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exception: GeneralSecurityException) {
            mapKeystoreException(handle.alias, exception)
        } catch (exception: ProviderException) {
            mapKeystoreException(handle.alias, exception)
        }
    }

    override suspend fun createSigningKey(handle: SigningKeyHandle): BackendCreationOutcome {
        return generateKeystoreEd25519(handle)
    }

    override suspend fun rotateSigningKey(handle: SigningKeyHandle): BackendCreationOutcome {
        val keyStore = openKeyStoreOrNull()
            ?: return BackendCreationOutcome.Failed(
                keyManagementFailure(
                    alias = handle.alias,
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    message = "Android Keystore is unavailable",
                ),
            )
        // Refuse to overwrite a non-signing or incompatible Keystore entry (for example, AES or ECDSA keys).
        try {
            if (keyStore.containsAlias(handle.alias.value)) {
                when (val inspectOutcome = inspectExistingKeystoreEntry(keyStore, handle)) {
                    is SecurityOutcome.Success -> Unit
                    is SecurityOutcome.Failure -> {
                        if (inspectOutcome.failure.code != SecurityFailureCode.KEY_NOT_FOUND) {
                            return BackendCreationOutcome.Failed(inspectOutcome)
                        }
                    }
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exception: GeneralSecurityException) {
            return BackendCreationOutcome.Failed(mapKeystoreException(handle.alias, exception))
        } catch (exception: ProviderException) {
            return BackendCreationOutcome.Failed(mapKeystoreException(handle.alias, exception))
        }
        return generateKeystoreEd25519(handle)
    }

    override suspend fun deleteSigningKey(handle: SigningKeyHandle): SecurityOutcome<Unit> {
        val keyStore = openKeyStoreOrNull()
            ?: return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Android Keystore is unavailable",
            )

        return try {
            if (!keyStore.containsAlias(handle.alias.value)) {
                return SecurityOutcome.Success(Unit)
            }
            when (val inspectOutcome = inspectExistingKeystoreEntry(keyStore, handle)) {
                is SecurityOutcome.Failure -> {
                    if (inspectOutcome.failure.code == SecurityFailureCode.KEY_NOT_FOUND) {
                        SecurityOutcome.Success(Unit)
                    } else {
                        // Preserve incompatible or unexpected Keystore entries rather than deleting blindly.
                        inspectOutcome
                    }
                }

                is SecurityOutcome.Success -> {
                    keyStore.deleteEntry(handle.alias.value)
                    SecurityOutcome.Success(Unit)
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exception: GeneralSecurityException) {
            mapKeystoreException(handle.alias, exception)
        } catch (exception: ProviderException) {
            mapKeystoreException(handle.alias, exception)
        }
    }

    override suspend fun sign(
        handle: SigningKeyHandle,
        canonicalPayload: ByteArray,
    ): SecurityOutcome<SignatureBytes> {
        val keyStore = openKeyStoreOrNull()
            ?: return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Android Keystore is unavailable",
            )

        val loaded = try {
            if (!keyStore.containsAlias(handle.alias.value)) {
                return keyManagementFailure(
                    alias = handle.alias,
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    message = "Android Keystore signing key not found",
                )
            }
            when (val outcome = inspectExistingKeystoreEntry(keyStore, handle)) {
                is SecurityOutcome.Failure -> return outcome
                is SecurityOutcome.Success -> outcome.value
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (exception: GeneralSecurityException) {
            return mapKeystoreException(handle.alias, exception)
        } catch (exception: ProviderException) {
            return mapKeystoreException(handle.alias, exception)
        }

        return try {
            val signer = Signature.getInstance(KEYSTORE_ED25519_ALGORITHM)
            signer.initSign(loaded.privateKey)
            signer.update(canonicalPayload)
            val signatureBytes = signer.sign()
            if (signatureBytes.size != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
                return SecurityOutcome.Failure(
                    CryptographicOperationFailure(
                        code = SecurityFailureCode.SIGNING_FAILED,
                        safeMessage = "Android Keystore produced unexpected Ed25519 signature size",
                    ),
                )
            }
            SecurityOutcome.Success(SignatureBytes(signatureBytes))
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: KeyPermanentlyInvalidatedException) {
            keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Android Keystore signing key has been permanently invalidated",
            )
        } catch (_: InvalidKeyException) {
            keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Android Keystore signing key is no longer valid",
            )
        } catch (_: SignatureException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.SIGNING_FAILED,
                    safeMessage = "Android Keystore Ed25519 signing failed",
                ),
            )
        } catch (_: NoSuchAlgorithmException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Ed25519 Signature algorithm is unavailable",
                ),
            )
        } catch (_: GeneralSecurityException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.SIGNING_FAILED,
                    safeMessage = "Android Keystore Ed25519 signing failed",
                ),
            )
        } catch (_: ProviderException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.SIGNING_FAILED,
                    safeMessage = "Android Keystore provider error during Ed25519 signing",
                ),
            )
        }
    }

    private fun generateKeystoreEd25519(handle: SigningKeyHandle): BackendCreationOutcome {
        val preCheckKeyStore = openKeyStoreOrNull()
            ?: return BackendCreationOutcome.Failed(
                keyManagementFailure(
                    alias = handle.alias,
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    message = "Android Keystore is unavailable",
                ),
            )
        val allowPartialCleanup = try {
            !preCheckKeyStore.containsAlias(handle.alias.value)
        } catch (exception: GeneralSecurityException) {
            return BackendCreationOutcome.Failed(mapKeystoreException(handle.alias, exception))
        } catch (exception: ProviderException) {
            return BackendCreationOutcome.Failed(mapKeystoreException(handle.alias, exception))
        }

        val generator = try {
            keyPairGeneratorProvider()
        } catch (_: NoSuchAlgorithmException) {
            return BackendCreationOutcome.AlgorithmUnsupported
        } catch (_: NoSuchProviderException) {
            return BackendCreationOutcome.Failed(
                keyManagementFailure(
                    alias = handle.alias,
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    message = "Android Keystore provider is unavailable",
                ),
            )
        } catch (_: ProviderException) {
            return BackendCreationOutcome.AlgorithmUnsupported
        }

        var creationCompleted = false
        var mayHaveCreatedAlias = false
        var cleanupHandled = false
        try {
            val generated = tryGenerateWithStrongBoxFallback(
                keyStore = preCheckKeyStore,
                generator = generator,
                handle = handle,
                allowPartialCleanup = allowPartialCleanup,
                onBeforeGenerateKeyPair = { mayHaveCreatedAlias = true },
                onCleanupHandled = { cleanupHandled = true },
            )
            if (generated != null) {
                return generated
            }

            val keyStore = openKeyStoreOrNull()
                ?: return BackendCreationOutcome.Failed(
                    keyManagementFailure(
                        alias = handle.alias,
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        message = "Android Keystore is unavailable after key generation",
                    ),
                )
            return when (val inspectOutcome = inspectExistingKeystoreEntry(keyStore, handle)) {
                is SecurityOutcome.Failure -> {
                    if (allowPartialCleanup) {
                        if (!cleanupPartialAlias(keyStore, handle.alias.value)) {
                            cleanupHandled = true
                            cleanupFailedOutcome(handle.alias)
                        } else {
                            // Freshly created native Keystore entry lacks valid Ed25519 signing metadata on
                            // this HAL; fall back cleanly to hardware-wrapped Tink Ed25519.
                            cleanupHandled = true
                            BackendCreationOutcome.AlgorithmUnsupported
                        }
                    } else {
                        BackendCreationOutcome.Failed(inspectOutcome)
                    }
                }

                is SecurityOutcome.Success -> {
                    creationCompleted = true
                    BackendCreationOutcome.Created(inspectOutcome.value.descriptor)
                }
            }
        } finally {
            if (allowPartialCleanup && mayHaveCreatedAlias && !creationCompleted && !cleanupHandled) {
                cleanupPartialAlias(preCheckKeyStore, handle.alias.value)
            }
        }
    }

    private fun tryGenerateWithStrongBoxFallback(
        keyStore: KeyStore,
        generator: KeyPairGenerator,
        handle: SigningKeyHandle,
        allowPartialCleanup: Boolean,
        onBeforeGenerateKeyPair: () -> Unit,
        onCleanupHandled: () -> Unit,
    ): BackendCreationOutcome? {
        val alias = handle.alias.value
        var strongBoxAttemptStarted = false
        return try {
            generator.initialize(buildEd25519Spec(alias, strongBox = true))
            strongBoxAttemptStarted = true
            onBeforeGenerateKeyPair()
            generator.generateKeyPair()
            null
        } catch (_: StrongBoxUnavailableException) {
            if (allowPartialCleanup && strongBoxAttemptStarted && !cleanupPartialAlias(keyStore, alias)) {
                onCleanupHandled()
                return cleanupFailedOutcome(handle.alias)
            }
            tryTeeGeneration(keyStore, generator, handle, allowPartialCleanup, onBeforeGenerateKeyPair, onCleanupHandled)
        } catch (_: InvalidAlgorithmParameterException) {
            // Some KeyMint HALs reject StrongBox Ed25519 via InvalidAlgorithmParameterException.
            if (allowPartialCleanup && strongBoxAttemptStarted && !cleanupPartialAlias(keyStore, alias)) {
                onCleanupHandled()
                return cleanupFailedOutcome(handle.alias)
            }
            tryTeeGeneration(keyStore, generator, handle, allowPartialCleanup, onBeforeGenerateKeyPair, onCleanupHandled)
        } catch (_: NoSuchAlgorithmException) {
            onCleanupHandled()
            if (allowPartialCleanup && strongBoxAttemptStarted && !cleanupPartialAlias(keyStore, alias)) {
                cleanupFailedOutcome(handle.alias)
            } else {
                BackendCreationOutcome.AlgorithmUnsupported
            }
        } catch (exception: ProviderException) {
            if (AndroidKeystoreBackend.isStrongBoxUnavailable(exception)) {
                if (allowPartialCleanup && strongBoxAttemptStarted && !cleanupPartialAlias(keyStore, alias)) {
                    onCleanupHandled()
                    return cleanupFailedOutcome(handle.alias)
                }
                tryTeeGeneration(keyStore, generator, handle, allowPartialCleanup, onBeforeGenerateKeyPair, onCleanupHandled)
            } else {
                // Do not downgrade to TEE on general Keystore/provider failures unrelated to StrongBox capability.
                onCleanupHandled()
                if (allowPartialCleanup && strongBoxAttemptStarted && !cleanupPartialAlias(keyStore, alias)) {
                    cleanupFailedOutcome(handle.alias)
                } else {
                    BackendCreationOutcome.Failed(mapKeystoreException(handle.alias, exception))
                }
            }
        }
    }

    private fun tryTeeGeneration(
        keyStore: KeyStore,
        generator: KeyPairGenerator,
        handle: SigningKeyHandle,
        allowPartialCleanup: Boolean,
        onBeforeGenerateKeyPair: () -> Unit,
        onCleanupHandled: () -> Unit,
    ): BackendCreationOutcome? {
        val alias = handle.alias.value
        var teeAttemptStarted = false
        return try {
            generator.initialize(buildEd25519Spec(alias, strongBox = false))
            teeAttemptStarted = true
            onBeforeGenerateKeyPair()
            generator.generateKeyPair()
            null
        } catch (_: NoSuchAlgorithmException) {
            onCleanupHandled()
            if (allowPartialCleanup && teeAttemptStarted && !cleanupPartialAlias(keyStore, alias)) {
                cleanupFailedOutcome(handle.alias)
            } else {
                BackendCreationOutcome.AlgorithmUnsupported
            }
        } catch (_: InvalidAlgorithmParameterException) {
            onCleanupHandled()
            if (allowPartialCleanup && teeAttemptStarted && !cleanupPartialAlias(keyStore, alias)) {
                cleanupFailedOutcome(handle.alias)
            } else {
                BackendCreationOutcome.AlgorithmUnsupported
            }
        } catch (_: ProviderException) {
            onCleanupHandled()
            if (allowPartialCleanup && teeAttemptStarted && !cleanupPartialAlias(keyStore, alias)) {
                cleanupFailedOutcome(handle.alias)
            } else {
                BackendCreationOutcome.AlgorithmUnsupported
            }
        }
    }

    private fun cleanupFailedOutcome(alias: KeyAlias): BackendCreationOutcome.Failed =
        BackendCreationOutcome.Failed(
            keyManagementFailure(
                alias = alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Failed to clean up partial Android Keystore signing key",
            ),
        )

    private fun cleanupPartialAlias(keyStore: KeyStore, alias: String): Boolean =
        try {
            if (keyStore.containsAlias(alias)) {
                keyStore.deleteEntry(alias)
                !keyStore.containsAlias(alias)
            } else {
                true
            }
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: ProviderException) {
            false
        }

    private fun buildEd25519Spec(alias: String, strongBox: Boolean): java.security.spec.AlgorithmParameterSpec =
        specFactory(alias, strongBox)

    private fun inspectExistingKeystoreEntry(
        keyStore: KeyStore,
        handle: SigningKeyHandle,
    ): SecurityOutcome<LoadedKeystoreSigningKey> {
        val entry = try {
            keyStore.getEntry(handle.alias.value, null)
        } catch (exception: GeneralSecurityException) {
            return mapKeystoreException(handle.alias, exception)
        } catch (exception: ProviderException) {
            return mapKeystoreException(handle.alias, exception)
        } ?: return keyManagementFailure(
            alias = handle.alias,
            code = SecurityFailureCode.KEY_NOT_FOUND,
            message = "Android Keystore signing key entry is missing",
        )

        if (entry !is KeyStore.PrivateKeyEntry) {
            return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                message = "Keystore entry is not an asymmetric signing key pair",
            )
        }

        val spkiBytes = entry.certificate?.publicKey?.encoded
            ?: return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Keystore signing certificate public key is missing",
            )

        val publicKey = when (val spkiOutcome = Ed25519PublicKeyCodec.extractRawFromSpkiDetailed(spkiBytes)) {
            is SpkiParseOutcome.Valid -> spkiOutcome.publicKey
            is SpkiParseOutcome.UnsupportedAlgorithmOid -> return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                message = "Existing Keystore asymmetric key is not an Ed25519 signing key",
            )
            is SpkiParseOutcome.MalformedDer -> return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = spkiOutcome.safeMessage,
                ),
            )
        }

        val privateKey = entry.privateKey
        val keyInfo = when (val infoOutcome = keyInfoInspector(privateKey)) {
            is SecurityOutcome.Failure -> return infoOutcome
            is SecurityOutcome.Success -> infoOutcome.value
        }

        if ((keyInfo.purposes and KeyProperties.PURPOSE_SIGN) == 0) {
            return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                message = "Existing Android Keystore key does not permit signing",
            )
        }

        val (protectionLevel, hardwareBacked) = classifySecurityLevel(keyInfo.securityLevel)
        return SecurityOutcome.Success(
            LoadedKeystoreSigningKey(
                privateKey = privateKey,
                descriptor = SigningKeyDescriptor(
                    handle = handle,
                    publicKey = publicKey,
                    protectionLevel = protectionLevel,
                    isHardwareBacked = hardwareBacked,
                    role = KeyRole.SIGNING,
                ),
            ),
        )
    }

    internal fun classifySecurityLevel(securityLevel: Int?): Pair<KeyProtectionLevel, Boolean> =
        when (securityLevel) {
            KeyProperties.SECURITY_LEVEL_STRONGBOX ->
                KeyProtectionLevel.HARDWARE_STRONGBOX to true

            KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ->
                KeyProtectionLevel.HARDWARE_TEE to true

            // Never infer hardware backing for SECURITY_LEVEL_UNKNOWN_SECURE or unknown/software tiers.
            else -> KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE to false
        }

    private fun openKeyStoreOrNull(): KeyStore? =
        try {
            keyStoreProvider()
        } catch (_: GeneralSecurityException) {
            null
        } catch (_: ProviderException) {
            null
        } catch (_: IOException) {
            null
        }

    private fun mapKeystoreException(
        alias: KeyAlias,
        exception: Exception,
    ): SecurityOutcome.Failure {
        val (code, message) = when (exception) {
            is KeyPermanentlyInvalidatedException ->
                SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE to "Android Keystore signing key was permanently invalidated"

            is UnrecoverableEntryException ->
                SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE to "Android Keystore signing key entry could not be recovered"

            is ProviderException ->
                SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE to "Android Keystore provider error accessing signing key"

            is GeneralSecurityException ->
                SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE to "Android Keystore error accessing signing key"

            else ->
                SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE to "Unexpected Android Keystore error"
        }
        return keyManagementFailure(alias, code, message)
    }

    private fun keyManagementFailure(
        alias: KeyAlias,
        code: SecurityFailureCode,
        message: String,
    ): SecurityOutcome.Failure = SecurityOutcome.Failure(
        KeyManagementFailure(
            code = code,
            safeMessage = message,
            keyAlias = alias,
            keyRole = KeyRole.SIGNING,
        ),
    )

    private data class LoadedKeystoreSigningKey(
        val privateKey: PrivateKey,
        val descriptor: SigningKeyDescriptor,
    )

    companion object {
        private const val KEYSTORE_PROVIDER = "AndroidKeyStore"
        private const val KEYSTORE_ED25519_ALGORITHM = "Ed25519"

        private fun readPlatformKeyInfo(privateKey: PrivateKey): SecurityOutcome<KeystoreSigningKeyInfo> = try {
            val factory = KeyFactory.getInstance(privateKey.algorithm, KEYSTORE_PROVIDER)
            val keyInfo = factory.getKeySpec(privateKey, KeyInfo::class.java)
            SecurityOutcome.Success(
                KeystoreSigningKeyInfo(
                    purposes = keyInfo.purposes,
                    securityLevel = keyInfo.securityLevel,
                ),
            )
        } catch (_: NoSuchAlgorithmException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Android Keystore KeyInfo inspection is unavailable for signing key",
                    keyRole = KeyRole.SIGNING,
                ),
            )
        } catch (_: NoSuchProviderException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Android Keystore provider is unavailable for KeyInfo inspection",
                    keyRole = KeyRole.SIGNING,
                ),
            )
        } catch (_: InvalidKeySpecException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Unable to inspect Android Keystore signing key metadata",
                    keyRole = KeyRole.SIGNING,
                ),
            )
        } catch (_: ProviderException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Android Keystore provider failure inspecting signing key metadata",
                    keyRole = KeyRole.SIGNING,
                ),
            )
        }
    }
}
