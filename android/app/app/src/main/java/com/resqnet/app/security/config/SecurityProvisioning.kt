package com.resqnet.app.security.config

import com.resqnet.app.BuildConfig
import com.resqnet.app.mesh.gatt.BleGattIncomingReceiver
import com.resqnet.app.mesh.ingress.FrameReassemblyConfig
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.EncryptionKeyProvider
import com.resqnet.app.security.key.EncryptionPublicKey
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.LocalEncryptionKeyDescriptor
import com.resqnet.app.security.key.RecipientEncryptionKeyDescriptor
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.trust.OfflineAuthorityTrustAnchorProvider
import kotlinx.coroutines.CancellationException
import java.util.UUID

/**
 * Provenance classification for externally provisioned cryptographic material.
 *
 * [DEBUG_TEST_ONLY] material must never be accepted in non-debug (`!BuildConfig.DEBUG`) builds.
 */
enum class KeyProvisioningOrigin {
    UNPROVISIONED,
    PROVISIONED_PRODUCTION,
    DEBUG_TEST_ONLY,
}

data class ProvisionedRecipientEncryptionKey(
    val keyId: String,
    val recipientPublicKeyBytes: ByteArray,
    val origin: KeyProvisioningOrigin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
) {
    init {
        require(keyId.isNotBlank() && keyId.trim() == keyId) {
            "recipient keyId must not be blank or padded"
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is ProvisionedRecipientEncryptionKey &&
                keyId == other.keyId &&
                origin == other.origin &&
                recipientPublicKeyBytes.contentEquals(other.recipientPublicKeyBytes)
            )

    override fun hashCode(): Int {
        var result = keyId.hashCode()
        result = 31 * result + origin.hashCode()
        result = 31 * result + recipientPublicKeyBytes.contentHashCode()
        return result
    }
}

data class ProvisionedAuthorityTrustAnchor(
    val authorityKeyId: String,
    val authorityPublicKeyBytes: ByteArray,
    val origin: KeyProvisioningOrigin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
) {
    init {
        require(authorityKeyId.isNotBlank() && authorityKeyId.trim() == authorityKeyId) {
            "authorityKeyId must not be blank or padded"
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is ProvisionedAuthorityTrustAnchor &&
                authorityKeyId == other.authorityKeyId &&
                origin == other.origin &&
                authorityPublicKeyBytes.contentEquals(other.authorityPublicKeyBytes)
            )

    override fun hashCode(): Int {
        var result = authorityKeyId.hashCode()
        result = 31 * result + origin.hashCode()
        result = 31 * result + authorityPublicKeyBytes.contentHashCode()
        return result
    }
}

/**
 * Explicit caller-supplied BLE mesh GATT service and framing parameters (`DEC-06` / `DEC-07`).
 */
data class BleMeshEndpointConfig(
    val serviceUuid: UUID,
    val incomingCharacteristicUuid: UUID,
    val maxWriteChunkBytes: Int = BleGattIncomingReceiver.DEFAULT_MAX_WRITE_CHUNK_BYTES,
    val frameReassemblyConfig: FrameReassemblyConfig = FrameReassemblyConfig(),
) {
    init {
        require(serviceUuid != incomingCharacteristicUuid) {
            "BLE serviceUuid and incomingCharacteristicUuid must differ"
        }
        require(maxWriteChunkBytes > 0) {
            "maxWriteChunkBytes must be > 0"
        }
    }
}

/**
 * Enforces that debug/test keys or trust anchors cannot be enabled in release builds.
 */
object SecurityProvisioningGuard {
    fun requireAllowedOrigin(
        origin: KeyProvisioningOrigin,
        isDebugBuild: Boolean = BuildConfig.DEBUG,
        contextLabel: String,
    ): SecurityOutcome<Unit> {
        if (origin == KeyProvisioningOrigin.UNPROVISIONED) {
            return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "$contextLabel is not provisioned",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        }
        if (origin == KeyProvisioningOrigin.DEBUG_TEST_ONLY && !isDebugBuild) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "$contextLabel debug/test provisioning is forbidden in release builds",
                ),
            )
        }
        return SecurityOutcome.Success(Unit)
    }
}

/**
 * External-provisioning adapter for gateway HPKE recipient X25519 encryption public keys.
 * Fails closed when unprovisioned or when [KeyProvisioningOrigin.DEBUG_TEST_ONLY] is supplied in
 * a release build (`!isDebugBuild`).
 */
class ProvisionedEncryptionKeyProvider(
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
    private val recipientsSupplier: suspend () -> List<ProvisionedRecipientEncryptionKey>,
) : EncryptionKeyProvider {

    override suspend fun getRecipientEncryptionKey(
        keyId: KeyId,
    ): SecurityOutcome<RecipientEncryptionKeyDescriptor> {
        val listOutcome = listRecipientEncryptionKeys()
        if (listOutcome is SecurityOutcome.Failure) {
            return listOutcome
        }
        val match = (listOutcome as SecurityOutcome.Success).value.firstOrNull { it.keyId == keyId }
            ?: return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Requested gateway recipient encryption key is not provisioned",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        return SecurityOutcome.Success(match)
    }

    override suspend fun listRecipientEncryptionKeys(): SecurityOutcome<List<RecipientEncryptionKeyDescriptor>> {
        val provisioned = try {
            recipientsSupplier()
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Failed to load provisioned gateway encryption public keys",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        }
        if (provisioned.isEmpty()) {
            return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "No gateway recipient encryption public keys have been provisioned",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        }

        val descriptors = ArrayList<RecipientEncryptionKeyDescriptor>(provisioned.size)
        for (entry in provisioned) {
            val guard = SecurityProvisioningGuard.requireAllowedOrigin(
                origin = entry.origin,
                isDebugBuild = isDebugBuild,
                contextLabel = "Gateway recipient encryption key",
            )
            if (guard is SecurityOutcome.Failure) {
                return guard
            }

            val rawPublicKey = entry.recipientPublicKeyBytes.copyOf()
            if (!TinkHpkeSupport.isValidX25519PublicKeyBytes(rawPublicKey)) {
                rawPublicKey.fill(0)
                return SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                        safeMessage = "Provisioned gateway recipient encryption key is not a valid non-zero 32-byte X25519 key",
                    ),
                )
            }
            descriptors.add(
                RecipientEncryptionKeyDescriptor(
                    keyId = KeyId(entry.keyId),
                    publicKey = EncryptionPublicKey(rawPublicKey),
                    role = KeyRole.ENCRYPTION,
                ),
            )
            rawPublicKey.fill(0)
        }
        return SecurityOutcome.Success(descriptors)
    }

    override suspend fun getLocalDecryptionKey(
        handle: DecryptionKeyHandle,
    ): SecurityOutcome<LocalEncryptionKeyDescriptor> = SecurityOutcome.Failure(
        KeyManagementFailure(
            code = SecurityFailureCode.KEY_NOT_FOUND,
            safeMessage = "Local decryption key resolution is handled by Keystore-backed recipient manager",
            keyAlias = handle.alias,
            keyRole = KeyRole.ENCRYPTION,
        ),
    )
}

/**
 * External-provisioning adapter for agency Ed25519 authority public keys used by offline responder
 * credential verification and signed revocation snapshots.
 */
class ProvisionedAuthorityTrustAnchorProvider(
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
    private val anchorsSupplier: suspend () -> Map<String, ProvisionedAuthorityTrustAnchor>,
) : OfflineAuthorityTrustAnchorProvider {

    override suspend fun resolveAuthorityPublicKey(authorityKeyId: KeyId): SigningPublicKey? {
        val rawId = authorityKeyId.value
        if (rawId.isBlank() || rawId.trim() != rawId) {
            return null
        }
        val anchor = try {
            anchorsSupplier()[rawId]
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            null
        } ?: return null

        val guard = SecurityProvisioningGuard.requireAllowedOrigin(
            origin = anchor.origin,
            isDebugBuild = isDebugBuild,
            contextLabel = "Authority trust anchor",
        )
        if (guard is SecurityOutcome.Failure) {
            return null
        }

        val candidate = SigningPublicKey(anchor.authorityPublicKeyBytes)
        val rawValidation = Ed25519PublicKeyCodec.extractValidatedRawBytes(candidate)
        return if (rawValidation is SecurityOutcome.Success) candidate else null
    }
}
