package com.resqnet.app.security.keystore

import android.content.Context
import android.os.Build
import com.resqnet.app.security.crypto.MessageSigner
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.SigningKeyDescriptor
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.SigningKeyManager
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Unified [SigningKeyManager] and [MessageSigner] providing interoperable Ed25519 signing
 * across Android API 26+:
 * - API 33+: native `AndroidKeyStore` Ed25519 keys with StrongBox -> TEE fallback
 * - API 26-32 (or API 33+ devices lacking KeyMint Curve25519 HAL): Google Tink Ed25519 seeds
 *   encrypted at rest via [KeyProtectionProvider] (`KEYSTORE_WRAPPED_SOFTWARE`) and zeroized in memory
 *   immediately after signing.
 *
 * Existing wrapped keys created prior to an OS upgrade from API <=32 to API 33+ remain usable
 * until rotated via [rotateSigningKey]. Existing incompatible or invalidated keys are never
 * silently overwritten.
 */
class HybridEd25519SigningProvider internal constructor(
    private val keyProtectionProvider: KeyProtectionProvider,
    private val recordStore: SigningKeyRecordStore,
    private val apiLevelProvider: () -> Int,
    private val keystoreBackendProvider: () -> Ed25519SigningKeyBackend?,
) : SigningKeyManager, MessageSigner {

    private val wrappedBackend = WrappedTinkEd25519Backend(
        keyProtectionProvider = keyProtectionProvider,
        recordStore = recordStore,
    )
    private val aliasLocks = ConcurrentHashMap<String, Mutex>()

    constructor(
        context: Context,
        keyProtectionProvider: KeyProtectionProvider = AndroidKeystoreKeyProtectionProvider(context),
    ) : this(
        keyProtectionProvider = keyProtectionProvider,
        recordStore = FileSigningKeyRecordStore(
            File(context.applicationContext.filesDir, FileSigningKeyRecordStore.DEFAULT_SUBDIRECTORY),
        ),
        apiLevelProvider = { Build.VERSION.SDK_INT },
        keystoreBackendProvider = {
            if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                AndroidKeystoreEd25519Backend()
            } else {
                null
            }
        },
    )

    override suspend fun getOrCreateSigningKey(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor> =
        withAliasLock(handle) {
            when (val resolution = resolveExistingBackend(handle)) {
                is ExistingKeyResolution.Found -> {
                    resolution.backend.getSigningKeyDescriptor(handle)
                }

                is ExistingKeyResolution.Error -> resolution.failure

                ExistingKeyResolution.NotFound -> createKeyForCurrentPlatform(handle)
            }
        }

    override suspend fun getSigningKeyDescriptor(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor> =
        withAliasLock(handle) {
            when (val resolution = resolveExistingBackend(handle)) {
                is ExistingKeyResolution.Found -> resolution.backend.getSigningKeyDescriptor(handle)
                is ExistingKeyResolution.Error -> resolution.failure
                ExistingKeyResolution.NotFound -> keyNotFoundFailure(handle)
            }
        }

    override suspend fun hasSigningKey(handle: SigningKeyHandle): SecurityOutcome<Boolean> =
        withAliasLock(handle) {
            when (val resolution = resolveExistingBackend(handle)) {
                is ExistingKeyResolution.Found -> SecurityOutcome.Success(true)
                is ExistingKeyResolution.Error -> resolution.failure
                ExistingKeyResolution.NotFound -> SecurityOutcome.Success(false)
            }
        }

    override suspend fun rotateSigningKey(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor> =
        withAliasLock(handle) {
            val keystoreBackend = activeKeystoreBackendOrNull()
            if (keystoreBackend != null) {
                when (val outcome = keystoreBackend.rotateSigningKey(handle)) {
                    is BackendCreationOutcome.Created -> {
                        return@withAliasLock when (val cleanupOutcome = wrappedBackend.deleteSigningKey(handle)) {
                            is SecurityOutcome.Success -> SecurityOutcome.Success(outcome.descriptor)
                            is SecurityOutcome.Failure -> cleanupOutcome
                        }
                    }

                    BackendCreationOutcome.AlgorithmUnsupported -> {
                        // Fall through to wrapped Tink rotation if HAL lacks KeyMint Ed25519.
                    }

                    is BackendCreationOutcome.Failed -> return@withAliasLock outcome.failure
                }
            }

            when (val outcome = wrappedBackend.rotateSigningKey(handle)) {
                is BackendCreationOutcome.Created -> SecurityOutcome.Success(outcome.descriptor)
                BackendCreationOutcome.AlgorithmUnsupported -> keyNotFoundFailure(handle)
                is BackendCreationOutcome.Failed -> outcome.failure
            }
        }

    override suspend fun deleteSigningKey(handle: SigningKeyHandle): SecurityOutcome<Unit> =
        withAliasLock(handle) {
            val keystoreBackend = activeKeystoreBackendOrNull()
            val keystoreOutcome = keystoreBackend?.deleteSigningKey(handle)
            val wrappedOutcome = wrappedBackend.deleteSigningKey(handle)
            when {
                keystoreOutcome is SecurityOutcome.Failure -> keystoreOutcome
                wrappedOutcome is SecurityOutcome.Failure -> wrappedOutcome
                else -> SecurityOutcome.Success(Unit)
            }
        }

    override suspend fun sign(
        signingKey: SigningKeyHandle,
        canonicalPayload: ByteArray,
    ): SecurityOutcome<SignatureBytes> =
        withAliasLock(signingKey) {
            when (val resolution = resolveExistingBackend(signingKey)) {
                is ExistingKeyResolution.Found -> resolution.backend.sign(signingKey, canonicalPayload)
                is ExistingKeyResolution.Error -> resolution.failure
                ExistingKeyResolution.NotFound -> keyNotFoundFailure(signingKey)
            }
        }

    private suspend fun createKeyForCurrentPlatform(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor> {
        val keystoreBackend = activeKeystoreBackendOrNull()
        if (keystoreBackend != null) {
            when (val outcome = keystoreBackend.createSigningKey(handle)) {
                is BackendCreationOutcome.Created -> return SecurityOutcome.Success(outcome.descriptor)
                BackendCreationOutcome.AlgorithmUnsupported -> {
                    // Fallback to hardware-wrapped Tink Ed25519 when HAL does not support Curve25519.
                }

                is BackendCreationOutcome.Failed -> return outcome.failure
            }
        }

        return when (val wrappedOutcome = wrappedBackend.createSigningKey(handle)) {
            is BackendCreationOutcome.Created -> SecurityOutcome.Success(wrappedOutcome.descriptor)
            BackendCreationOutcome.AlgorithmUnsupported -> SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Ed25519 signing key generation is unavailable on this device",
                    keyAlias = handle.alias,
                    keyRole = KeyRole.SIGNING,
                ),
            )

            is BackendCreationOutcome.Failed -> wrappedOutcome.failure
        }
    }

    private suspend fun resolveExistingBackend(handle: SigningKeyHandle): ExistingKeyResolution {
        val keystoreBackend = activeKeystoreBackendOrNull()
        if (keystoreBackend != null) {
            when (val ksHas = keystoreBackend.hasSigningKey(handle)) {
                is SecurityOutcome.Success -> {
                    if (ksHas.value) {
                        return ExistingKeyResolution.Found(keystoreBackend)
                    }
                }

                is SecurityOutcome.Failure -> return ExistingKeyResolution.Error(ksHas)
            }
        }

        return when (val wrappedHas = wrappedBackend.hasSigningKey(handle)) {
            is SecurityOutcome.Success -> {
                if (wrappedHas.value) {
                    ExistingKeyResolution.Found(wrappedBackend)
                } else {
                    ExistingKeyResolution.NotFound
                }
            }

            is SecurityOutcome.Failure -> ExistingKeyResolution.Error(wrappedHas)
        }
    }

    private fun activeKeystoreBackendOrNull(): Ed25519SigningKeyBackend? {
        if (apiLevelProvider() < Build.VERSION_CODES.TIRAMISU) {
            return null
        }
        return keystoreBackendProvider()
    }

    private suspend fun <T> withAliasLock(
        handle: SigningKeyHandle,
        block: suspend () -> T,
    ): T {
        val lock = aliasLocks.computeIfAbsent(handle.alias.value) { Mutex() }
        return lock.withLock { block() }
    }

    private fun keyNotFoundFailure(handle: SigningKeyHandle): SecurityOutcome.Failure =
        SecurityOutcome.Failure(
            KeyManagementFailure(
                code = SecurityFailureCode.KEY_NOT_FOUND,
                safeMessage = "Signing key not found",
                keyAlias = handle.alias,
                keyRole = KeyRole.SIGNING,
            ),
        )

    private sealed interface ExistingKeyResolution {
        data class Found(val backend: Ed25519SigningKeyBackend) : ExistingKeyResolution
        data object NotFound : ExistingKeyResolution
        data class Error(val failure: SecurityOutcome.Failure) : ExistingKeyResolution
    }
}
