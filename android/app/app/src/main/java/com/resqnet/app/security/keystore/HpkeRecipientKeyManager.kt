package com.resqnet.app.security.keystore

import android.content.Context
import com.google.crypto.tink.HybridDecrypt
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.EncryptionPublicKey
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.LocalEncryptionKeyDescriptor
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.WrappingKeyHandle
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlinx.coroutines.withContext
import java.io.File
import java.security.GeneralSecurityException
import java.util.concurrent.ConcurrentHashMap

/**
 * Manages recipient X25519 HPKE key pairs without exposing raw private key material to callers
 * and without encoding unresolved DEC-02 distribution, rotation, or escrow policies.
 */
interface HpkeRecipientKeyManager {
    suspend fun getOrCreateRecipientKey(handle: DecryptionKeyHandle): SecurityOutcome<LocalEncryptionKeyDescriptor>

    suspend fun getRecipientKeyDescriptor(handle: DecryptionKeyHandle): SecurityOutcome<LocalEncryptionKeyDescriptor>

    suspend fun getRecipientPublicKey(handle: DecryptionKeyHandle): SecurityOutcome<EncryptionPublicKey>

    suspend fun hasRecipientKey(handle: DecryptionKeyHandle): SecurityOutcome<Boolean>

    suspend fun rotateRecipientKey(handle: DecryptionKeyHandle): SecurityOutcome<LocalEncryptionKeyDescriptor>

    suspend fun deleteRecipientKey(handle: DecryptionKeyHandle): SecurityOutcome<Unit>
}

/**
 * Scoped private-key session capability allowing trusted internal crypto primitives to execute
 * decapsulation inside [KeyProtectionProvider]-guarded memory without exposing raw private keys.
 */
interface HpkePrivateKeySessionProvider {
    suspend fun <T> withHybridDecrypt(
        handle: DecryptionKeyHandle,
        block: (HybridDecrypt) -> SecurityOutcome<T>,
    ): SecurityOutcome<T>
}

/**
 * Stores Tink serialized RFC 9180 X25519 HPKE private keysets encrypted at rest under Android Keystore
 * AES-256-GCM wrapping keys via [KeyProtectionProvider].
 */
class KeystoreProtectedHpkeRecipientKeyManager internal constructor(
    private val keyProtectionProvider: KeyProtectionProvider,
    private val recordStore: HpkeKeyRecordStore,
) : HpkeRecipientKeyManager, HpkePrivateKeySessionProvider {

    private val aliasLocks = ConcurrentHashMap<String, Mutex>()

    constructor(
        context: Context,
        keyProtectionProvider: KeyProtectionProvider = AndroidKeystoreKeyProtectionProvider(context),
    ) : this(
        keyProtectionProvider = keyProtectionProvider,
        recordStore = FileHpkeKeyRecordStore(
            File(context.applicationContext.filesDir, FileHpkeKeyRecordStore.DEFAULT_SUBDIRECTORY),
        ),
    )

    override suspend fun getOrCreateRecipientKey(
        handle: DecryptionKeyHandle,
    ): SecurityOutcome<LocalEncryptionKeyDescriptor> = withAliasLock(handle) {
        when (val existingOutcome = recordStore.get(handle.alias)) {
            is SecurityOutcome.Failure -> existingOutcome
            is SecurityOutcome.Success -> {
                val existing = existingOutcome.value
                if (existing != null) {
                    validateExistingRecord(handle, existing)
                } else {
                    generateAndPersistRecipientKey(handle)
                }
            }
        }
    }

    override suspend fun getRecipientKeyDescriptor(
        handle: DecryptionKeyHandle,
    ): SecurityOutcome<LocalEncryptionKeyDescriptor> = withAliasLock(handle) {
        when (val existingOutcome = recordStore.get(handle.alias)) {
            is SecurityOutcome.Failure -> existingOutcome
            is SecurityOutcome.Success -> {
                val existing = existingOutcome.value ?: return@withAliasLock keyNotFoundFailure(handle)
                validateExistingRecord(handle, existing)
            }
        }
    }

    override suspend fun getRecipientPublicKey(
        handle: DecryptionKeyHandle,
    ): SecurityOutcome<EncryptionPublicKey> =
        when (val descOutcome = getRecipientKeyDescriptor(handle)) {
            is SecurityOutcome.Failure -> descOutcome
            is SecurityOutcome.Success -> {
                val publicKey = descOutcome.value.publicKey
                    ?: return keyManagementFailure(
                        alias = handle.alias,
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        message = "Recipient HPKE public key is missing",
                    )
                SecurityOutcome.Success(publicKey)
            }
        }

    override suspend fun hasRecipientKey(handle: DecryptionKeyHandle): SecurityOutcome<Boolean> =
        withAliasLock(handle) {
            when (val getOutcome = recordStore.get(handle.alias)) {
                is SecurityOutcome.Failure -> getOutcome
                is SecurityOutcome.Success -> {
                    val existing = getOutcome.value ?: return@withAliasLock SecurityOutcome.Success(false)
                    when (val validation = validateExistingRecord(handle, existing)) {
                        is SecurityOutcome.Success -> SecurityOutcome.Success(true)
                        is SecurityOutcome.Failure -> validation
                    }
                }
            }
        }

    override suspend fun rotateRecipientKey(
        handle: DecryptionKeyHandle,
    ): SecurityOutcome<LocalEncryptionKeyDescriptor> = withAliasLock(handle) {
        generateAndPersistRecipientKey(handle)
    }

    override suspend fun deleteRecipientKey(handle: DecryptionKeyHandle): SecurityOutcome<Unit> =
        withAliasLock(handle) {
            val deleteRecordOutcome = recordStore.delete(handle.alias)
            val deleteWrappingOutcome = keyProtectionProvider.deleteWrappingKey(wrappingHandleFor(handle.alias))
            when {
                deleteRecordOutcome is SecurityOutcome.Failure -> deleteRecordOutcome
                deleteWrappingOutcome is SecurityOutcome.Failure -> deleteWrappingOutcome
                else -> SecurityOutcome.Success(Unit)
            }
        }

    override suspend fun <T> withHybridDecrypt(
        handle: DecryptionKeyHandle,
        block: (HybridDecrypt) -> SecurityOutcome<T>,
    ): SecurityOutcome<T> = withAliasLock(handle) {
        val record = when (val getOutcome = recordStore.get(handle.alias)) {
            is SecurityOutcome.Failure -> return@withAliasLock getOutcome
            is SecurityOutcome.Success -> getOutcome.value ?: return@withAliasLock keyNotFoundFailure(handle)
        }
        executeWithUnlockedRecord(handle, record, block)
    }

    private suspend fun validateExistingRecord(
        handle: DecryptionKeyHandle,
        record: WrappedHpkeKeyRecord,
    ): SecurityOutcome<LocalEncryptionKeyDescriptor> {
        // Verify the stored public key and protected keyset unwrap cleanly and match our HPKE suite.
        return executeWithUnlockedRecord(handle, record) {
            SecurityOutcome.Success(descriptorFor(handle, record.publicKey))
        }
    }

    private suspend fun <T> executeWithUnlockedRecord(
        handle: DecryptionKeyHandle,
        record: WrappedHpkeKeyRecord,
        block: (HybridDecrypt) -> SecurityOutcome<T>,
    ): SecurityOutcome<T> {
        val publicKeyBytes = record.publicKey.toByteArray()
        if (!TinkHpkeSupport.isValidX25519PublicKeyBytes(publicKeyBytes)) {
            return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                message = "Stored recipient public key is not a valid X25519 HPKE key",
            )
        }

        val wrappingHandle = wrappingHandleFor(handle.alias)
        return when (
            val unwrapOutcome = keyProtectionProvider.unprotectKeyMaterial(
                wrappingHandle,
                record.protectedPrivateKeyset,
            )
        ) {
            is SecurityOutcome.Failure -> unwrapOutcome
            is SecurityOutcome.Success -> {
                unwrapOutcome.value.use { keysetMaterial ->
                    val hybridDecrypt = try {
                        keysetMaterial.useBytes { keysetBytes ->
                            TinkHpkeSupport.createHybridDecrypt(
                                serializedPrivateKeyset = keysetBytes,
                                expectedPublicKeyBytes = publicKeyBytes,
                            )
                        }
                    } catch (_: GeneralSecurityException) {
                        return@use keyManagementFailure(
                            alias = handle.alias,
                            code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                            message = "Stored HPKE recipient keyset is incompatible or corrupted",
                        )
                    } catch (_: IllegalArgumentException) {
                        return@use keyManagementFailure(
                            alias = handle.alias,
                            code = SecurityFailureCode.KEY_PURPOSE_MISMATCH,
                            message = "Stored HPKE recipient keyset is malformed",
                        )
                    }
                    block(hybridDecrypt)
                }
            }
        }
    }

    private suspend fun generateAndPersistRecipientKey(
        handle: DecryptionKeyHandle,
    ): SecurityOutcome<LocalEncryptionKeyDescriptor> {
        val wrappingHandle = wrappingHandleFor(handle.alias)
        val wrappingKeyExistedBefore = if (keyProtectionProvider is WrappingKeyStatusProvider) {
            when (val wrapStatus = keyProtectionProvider.inspectWrappingKey(wrappingHandle)) {
                is SecurityOutcome.Success -> true
                is SecurityOutcome.Failure -> {
                    if (wrapStatus.failure.code == SecurityFailureCode.KEY_NOT_FOUND) {
                        false
                    } else {
                        return wrapStatus
                    }
                }
            }
        } else {
            (recordStore.get(handle.alias) as? SecurityOutcome.Success)?.value != null
        }

        val generated = try {
            TinkHpkeSupport.generateRecipientKeyPair()
        } catch (_: GeneralSecurityException) {
            return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Failed to generate Tink X25519 HPKE key pair",
            )
        }

        val publicKey = try {
            EncryptionPublicKey(generated.rawPublicKeyBytes)
        } catch (_: IllegalArgumentException) {
            generated.serializedPrivateKeyset.fill(0)
            return keyManagementFailure(
                alias = handle.alias,
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                message = "Generated HPKE public key is invalid",
            )
        }

        return SecretKeyMaterial.takeOwnership(generated.serializedPrivateKeyset).use { keysetMaterial ->
            when (val protectOutcome = keyProtectionProvider.protectKeyMaterial(wrappingHandle, keysetMaterial)) {
                is SecurityOutcome.Failure -> protectOutcome
                is SecurityOutcome.Success -> {
                    val record = WrappedHpkeKeyRecord(
                        publicKey = publicKey,
                        protectedPrivateKeyset = protectOutcome.value,
                    )
                    var persisted = false
                    try {
                        when (val putOutcome = recordStore.put(handle.alias, record)) {
                            is SecurityOutcome.Success -> {
                                persisted = true
                                SecurityOutcome.Success(descriptorFor(handle, publicKey))
                            }

                            is SecurityOutcome.Failure -> putOutcome
                        }
                    } finally {
                        // Partial creation rollback: remove ONLY newly created wrapping keys even on cancellation.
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
        handle: DecryptionKeyHandle,
        publicKey: EncryptionPublicKey,
    ): LocalEncryptionKeyDescriptor {
        val supported = keyProtectionProvider.supportedProtectionLevels(KeyRole.ENCRYPTION)
        val level = if (KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE in supported) {
            KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE
        } else {
            supported.firstOrNull() ?: KeyProtectionLevel.EPHEMERAL_IN_MEMORY
        }
        return LocalEncryptionKeyDescriptor(
            handle = handle,
            protectionLevel = level,
            isHardwareBacked = false,
            publicKey = publicKey,
            role = KeyRole.ENCRYPTION,
        )
    }

    private suspend fun <T> withAliasLock(
        handle: DecryptionKeyHandle,
        block: suspend () -> T,
    ): T {
        val lock = aliasLocks.computeIfAbsent(handle.alias.value) { Mutex() }
        return lock.withLock { block() }
    }

    private fun keyNotFoundFailure(handle: DecryptionKeyHandle): SecurityOutcome.Failure =
        keyManagementFailure(
            alias = handle.alias,
            code = SecurityFailureCode.KEY_NOT_FOUND,
            message = "HPKE recipient key not found",
        )

    private fun keyManagementFailure(
        alias: KeyAlias,
        code: SecurityFailureCode,
        message: String,
    ): SecurityOutcome.Failure = SecurityOutcome.Failure(
        KeyManagementFailure(
            code = code,
            safeMessage = message,
            keyAlias = alias,
            keyRole = KeyRole.ENCRYPTION,
        ),
    )

    internal companion object {
        fun wrappingHandleFor(recipientAlias: KeyAlias): WrappingKeyHandle =
            WrappingKeyHandle(
                alias = KeyAlias("resqnet.wrap.hpke.${FileHpkeKeyRecordStore.aliasDigestHex(recipientAlias)}"),
                role = KeyRole.ENCRYPTION,
            )
    }
}
