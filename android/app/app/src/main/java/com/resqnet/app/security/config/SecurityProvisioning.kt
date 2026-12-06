package com.resqnet.app.security.config

import com.resqnet.app.BuildConfig
import com.resqnet.app.mesh.gatt.BleGattIncomingReceiver
import com.resqnet.app.mesh.ingress.FrameReassemblyConfig
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.SignatureVerificationStatus
import com.resqnet.app.security.crypto.SignatureVerifier
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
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
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest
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

/**
 * Canonical claims for an agency-signed gateway X25519 recipient public-key enrollment bundle
 * (`DEC-02`, domain `"RESQNET-GWKEY-V1"`). Contains strictly non-secret public key material.
 */
class GatewayRecipientKeyClaims(
    val version: Int = GatewayRecipientKeyBundleCodec.BUNDLE_VERSION_V1,
    val authorityKeyId: KeyId,
    val recipientKeyId: String,
    recipientPublicKeyBytes: ByteArray,
    val origin: KeyProvisioningOrigin,
    val keyEpoch: Int,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
) {
    private val encodedPublicKey: ByteArray = recipientPublicKeyBytes.copyOf()

    fun recipientPublicKeyBytes(): ByteArray = encodedPublicKey.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is GatewayRecipientKeyClaims &&
                version == other.version &&
                authorityKeyId == other.authorityKeyId &&
                recipientKeyId == other.recipientKeyId &&
                encodedPublicKey.contentEquals(other.encodedPublicKey) &&
                origin == other.origin &&
                keyEpoch == other.keyEpoch &&
                issuedAtMillis == other.issuedAtMillis &&
                expiresAtMillis == other.expiresAtMillis
            )

    override fun hashCode(): Int {
        var result = version
        result = 31 * result + authorityKeyId.hashCode()
        result = 31 * result + recipientKeyId.hashCode()
        result = 31 * result + encodedPublicKey.contentHashCode()
        result = 31 * result + origin.hashCode()
        result = 31 * result + keyEpoch
        result = 31 * result + issuedAtMillis.hashCode()
        result = 31 * result + expiresAtMillis.hashCode()
        return result
    }

    override fun toString(): String =
        "GatewayRecipientKeyClaims(version=$version, authorityKeyId=$authorityKeyId, " +
            "recipientKeyId=$recipientKeyId, origin=$origin, keyEpoch=$keyEpoch, " +
            "issuedAtMillis=$issuedAtMillis, expiresAtMillis=$expiresAtMillis)"
}

class SignedGatewayRecipientKeyBundle(
    bodyBytes: ByteArray,
    val signature: SignatureBytes,
) {
    private val encodedBody: ByteArray = bodyBytes.copyOf()

    fun bodyBytes(): ByteArray = encodedBody.copyOf()
}

/**
 * Deterministic binary codec for agency-signed gateway recipient public-key enrollment bundles.
 */
object GatewayRecipientKeyBundleCodec {
    const val BUNDLE_VERSION_V1: Int = 1
    private val DOMAIN_TAG: ByteArray = "RESQNET-GWKEY-V1".toByteArray(Charsets.US_ASCII)
    private const val MAX_ID_BYTES: Int = 256
    private const val MAX_BUNDLE_BYTES: Int = 4096
    private const val ORIGIN_PRODUCTION_CODE: Int = 1
    private const val ORIGIN_DEBUG_TEST_ONLY_CODE: Int = 2

    fun encodeBody(claims: GatewayRecipientKeyClaims): SecurityOutcome<ByteArray> {
        if (claims.version != BUNDLE_VERSION_V1) {
            return malformed("Unsupported gateway recipient key bundle version=${claims.version}")
        }
        val authorityBytes = validateAndEncodeId(claims.authorityKeyId.value, "authorityKeyId")
            ?: return malformed("Invalid authorityKeyId in gateway recipient key bundle")
        val recipientIdBytes = validateAndEncodeId(claims.recipientKeyId, "recipientKeyId")
            ?: return malformed("Invalid recipientKeyId in gateway recipient key bundle")
        val rawPub = claims.recipientPublicKeyBytes()
        if (!TinkHpkeSupport.isValidX25519PublicKeyBytes(rawPub)) {
            rawPub.fill(0)
            return malformed("Gateway recipient public key must be a valid non-zero 32-byte X25519 key")
        }
        val originCode = when (claims.origin) {
            KeyProvisioningOrigin.PROVISIONED_PRODUCTION -> ORIGIN_PRODUCTION_CODE
            KeyProvisioningOrigin.DEBUG_TEST_ONLY -> ORIGIN_DEBUG_TEST_ONLY_CODE
            KeyProvisioningOrigin.UNPROVISIONED -> {
                rawPub.fill(0)
                return malformed("UNPROVISIONED origin is invalid in signed gateway key bundle")
            }
        }
        if (claims.keyEpoch < 0 || claims.issuedAtMillis < 0L || claims.expiresAtMillis <= claims.issuedAtMillis) {
            rawPub.fill(0)
            return malformed("Invalid keyEpoch or validity timestamps in gateway key bundle")
        }

        val out = ByteArrayOutputStream(160)
        DataOutputStream(out).use { d ->
            d.write(DOMAIN_TAG)
            d.writeShort(claims.version)
            d.writeShort(authorityBytes.size); d.write(authorityBytes)
            d.writeShort(recipientIdBytes.size); d.write(recipientIdBytes)
            d.writeShort(rawPub.size); d.write(rawPub)
            d.writeByte(originCode)
            d.writeInt(claims.keyEpoch)
            d.writeLong(claims.issuedAtMillis)
            d.writeLong(claims.expiresAtMillis)
            d.flush()
        }
        rawPub.fill(0)
        return SecurityOutcome.Success(out.toByteArray())
    }

    fun encodeSignedBundle(bundle: SignedGatewayRecipientKeyBundle): SecurityOutcome<ByteArray> {
        val body = bundle.bodyBytes()
        val decoded = decodeBody(body)
        if (decoded is SecurityOutcome.Failure) {
            return decoded
        }
        val sigBytes = bundle.signature.toByteArray()
        if (sigBytes.size != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
            return malformed("Gateway recipient bundle signature must be 64 bytes")
        }
        return SecurityOutcome.Success(body + sigBytes)
    }

    fun decodeSignedBundleBytes(encodedBundle: ByteArray): SecurityOutcome<SignedGatewayRecipientKeyBundle> {
        val sigSize = Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES
        if (encodedBundle.size <= DOMAIN_TAG.size + sigSize || encodedBundle.size > MAX_BUNDLE_BYTES) {
            return malformed("Signed gateway recipient key bundle length is out of bounds")
        }
        val splitIndex = encodedBundle.size - sigSize
        val body = encodedBundle.copyOfRange(0, splitIndex)
        val sig = encodedBundle.copyOfRange(splitIndex, encodedBundle.size)
        val decoded = decodeBody(body)
        if (decoded is SecurityOutcome.Failure) {
            return decoded
        }
        return SecurityOutcome.Success(
            SignedGatewayRecipientKeyBundle(
                bodyBytes = body,
                signature = SignatureBytes(sig),
            ),
        )
    }

    fun decodeBody(bodyBytes: ByteArray): SecurityOutcome<GatewayRecipientKeyClaims> {
        if (bodyBytes.size <= DOMAIN_TAG.size || bodyBytes.size > MAX_BUNDLE_BYTES) {
            return malformed("Gateway recipient key bundle body length is out of bounds")
        }
        return try {
            DataInputStream(ByteArrayInputStream(bodyBytes)).use { d ->
                val tag = ByteArray(DOMAIN_TAG.size).also { d.readFully(it) }
                if (!tag.contentEquals(DOMAIN_TAG)) {
                    return malformed("Invalid gateway recipient key bundle domain tag")
                }
                val version = d.readUnsignedShort()
                if (version != BUNDLE_VERSION_V1) {
                    return malformed("Unsupported gateway recipient key bundle version=$version")
                }
                val authorityId = readStrictId(d) ?: return malformed("Malformed authorityKeyId")
                val recipientId = readStrictId(d) ?: return malformed("Malformed recipientKeyId")
                val pubLen = d.readUnsignedShort()
                if (pubLen != TinkHpkeSupport.X25519_PUBLIC_KEY_SIZE_BYTES) {
                    return malformed("Invalid gateway X25519 public key length")
                }
                val pubBytes = ByteArray(pubLen).also { d.readFully(it) }
                if (!TinkHpkeSupport.isValidX25519PublicKeyBytes(pubBytes)) {
                    return malformed("Gateway X25519 public key must not be all zeros")
                }
                val origin = when (d.readUnsignedByte()) {
                    ORIGIN_PRODUCTION_CODE -> KeyProvisioningOrigin.PROVISIONED_PRODUCTION
                    ORIGIN_DEBUG_TEST_ONLY_CODE -> KeyProvisioningOrigin.DEBUG_TEST_ONLY
                    else -> return malformed("Invalid provisioning origin code")
                }
                val epoch = d.readInt()
                val issued = d.readLong()
                val expires = d.readLong()
                if (epoch < 0 || issued < 0L || expires <= issued) {
                    return malformed("Invalid keyEpoch or validity timestamps")
                }
                if (d.read() != -1) {
                    return malformed("Unexpected trailing bytes in gateway recipient key bundle")
                }
                SecurityOutcome.Success(
                    GatewayRecipientKeyClaims(
                        version = version,
                        authorityKeyId = KeyId(authorityId),
                        recipientKeyId = recipientId,
                        recipientPublicKeyBytes = pubBytes,
                        origin = origin,
                        keyEpoch = epoch,
                        issuedAtMillis = issued,
                        expiresAtMillis = expires,
                    ),
                )
            }
        } catch (_: EOFException) {
            malformed("Truncated gateway recipient key bundle")
        } catch (_: IOException) {
            malformed("Malformed gateway recipient key bundle stream")
        }
    }

    private fun validateAndEncodeId(value: String, @Suppress("UNUSED_PARAMETER") label: String): ByteArray? {
        if (value.isBlank() || value.trim() != value || value.any { it.isISOControl() }) {
            return null
        }
        val bytes = value.toByteArray(Charsets.UTF_8)
        return if (bytes.isEmpty() || bytes.size > MAX_ID_BYTES) null else bytes
    }

    private fun readStrictId(d: DataInputStream): String? {
        val len = d.readUnsignedShort()
        if (len <= 0 || len > MAX_ID_BYTES) return null
        val bytes = ByteArray(len).also { d.readFully(it) }
        val decoded = try {
            Charsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            return null
        }
        if (decoded.isBlank() || decoded.trim() != decoded || decoded.any { it.isISOControl() }) {
            return null
        }
        return decoded
    }

    private fun malformed(message: String): SecurityOutcome.Failure = SecurityOutcome.Failure(
        AuthenticationFailure(
            code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            safeMessage = message,
        ),
    )
}

/**
 * Non-secret persisted record for a validated gateway recipient X25519 encryption key.
 */
data class PersistedRecipientKeyRecord(
    val keyId: String,
    val recipientPublicKeyBytes: ByteArray,
    val origin: KeyProvisioningOrigin,
    val keyEpoch: Int,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
) {
    init {
        require(keyId.isNotBlank() && keyId.trim() == keyId) {
            "recipient keyId must not be blank or padded"
        }
        require(keyEpoch >= 0) { "keyEpoch must be >= 0" }
        require(issuedAtMillis >= 0L && expiresAtMillis > issuedAtMillis) {
            "Invalid validity timestamps"
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is PersistedRecipientKeyRecord &&
                keyId == other.keyId &&
                recipientPublicKeyBytes.contentEquals(other.recipientPublicKeyBytes) &&
                origin == other.origin &&
                keyEpoch == other.keyEpoch &&
                issuedAtMillis == other.issuedAtMillis &&
                expiresAtMillis == other.expiresAtMillis
            )

    override fun hashCode(): Int {
        var result = keyId.hashCode()
        result = 31 * result + recipientPublicKeyBytes.contentHashCode()
        result = 31 * result + origin.hashCode()
        result = 31 * result + keyEpoch
        result = 31 * result + issuedAtMillis.hashCode()
        result = 31 * result + expiresAtMillis.hashCode()
        return result
    }
}

/**
 * Persistent atomic citizen-side recipient public-key store (`"RQRP"` + trailing SHA-256 checksum)
 * located in backup-excluded `filesDir/resqnet_trust/recipient_keys.bin`.
 *
 * Stores strictly non-secret X25519 gateway public keys and metadata, preserves rotated prior
 * keys within their TTL so in-flight DTN packets remain decryptable, enforces [SecurityProvisioningGuard],
 * and fails closed (`KEY_NOT_FOUND` or `KEY_PROTECTION_UNAVAILABLE`) when empty, expired, or corrupted.
 */
class FileProvisionedRecipientKeyStore(
    private val trustDirectory: File,
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
) : EncryptionKeyProvider {

    private val lock = Any()

    data class StoredState(
        val activeKeyId: String?,
        val records: List<PersistedRecipientKeyRecord>,
    )

    fun upsertRecord(
        record: PersistedRecipientKeyRecord,
        makeActive: Boolean = true,
    ): SecurityOutcome<Unit> {
        val originCheck = SecurityProvisioningGuard.requireAllowedOrigin(
            origin = record.origin,
            isDebugBuild = isDebugBuild,
            contextLabel = "Gateway recipient encryption key",
        )
        if (originCheck is SecurityOutcome.Failure) {
            return originCheck
        }
        val rawPub = record.recipientPublicKeyBytes.copyOf()
        if (!TinkHpkeSupport.isValidX25519PublicKeyBytes(rawPub)) {
            rawPub.fill(0)
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Recipient public key must be a valid non-zero 32-byte X25519 key",
                ),
            )
        }
        rawPub.fill(0)

        return synchronized(lock) {
            val currentState = when (val load = loadStateLocked()) {
                is SecurityOutcome.Failure -> return@synchronized load
                is SecurityOutcome.Success -> load.value
            }
            val currentMap = LinkedHashMap<String, PersistedRecipientKeyRecord>()
            currentState?.records?.forEach { existing ->
                currentMap[existing.keyId] = existing
            }
            val existingSameId = currentMap[record.keyId]
            if (existingSameId != null && record.keyEpoch < existingSameId.keyEpoch) {
                return@synchronized SecurityOutcome.Failure(
                    AuthorizationFailure(
                        code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                        safeMessage = "Rejected gateway recipient key rollback to older epoch",
                    ),
                )
            }
            currentMap[record.keyId] = record
            if (currentMap.size > MAX_RECIPIENT_RECORDS) {
                return@synchronized SecurityOutcome.Failure(
                    KeyManagementFailure(
                        code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                        safeMessage = "Provisioned recipient key store capacity exceeded",
                        keyRole = KeyRole.ENCRYPTION,
                    ),
                )
            }
            val nextActive = if (makeActive || currentState?.activeKeyId == null) {
                record.keyId
            } else {
                currentState.activeKeyId
            }
            persistStateLocked(
                StoredState(
                    activeKeyId = nextActive,
                    records = currentMap.values.toList(),
                ),
            )
        }
    }

    fun removeKey(keyId: KeyId): SecurityOutcome<Unit> = synchronized(lock) {
        val currentState = when (val load = loadStateLocked()) {
            is SecurityOutcome.Failure -> return@synchronized load
            is SecurityOutcome.Success -> load.value ?: return@synchronized SecurityOutcome.Success(Unit)
        }
        val remaining = currentState.records.filterNot { it.keyId == keyId.value }
        if (remaining.isEmpty()) {
            val target = storeFile()
            return@synchronized try {
                if (target.exists() && !target.delete()) {
                    storageFailure("Failed to delete empty provisioned recipient key file")
                } else {
                    SecurityOutcome.Success(Unit)
                }
            } catch (_: SecurityException) {
                storageFailure("Access denied deleting provisioned recipient key file")
            }
        }
        val nextActive = if (currentState.activeKeyId == keyId.value) {
            remaining.first().keyId
        } else {
            currentState.activeKeyId
        }
        persistStateLocked(StoredState(activeKeyId = nextActive, records = remaining))
    }

    fun readState(): SecurityOutcome<StoredState?> = synchronized(lock) {
        loadStateLocked()
    }

    override suspend fun getRecipientEncryptionKey(
        keyId: KeyId,
    ): SecurityOutcome<RecipientEncryptionKeyDescriptor> {
        val listed = listRecipientEncryptionKeys()
        if (listed is SecurityOutcome.Failure) {
            return listed
        }
        val match = (listed as SecurityOutcome.Success).value.firstOrNull { it.keyId == keyId }
            ?: return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Requested gateway recipient encryption key is not provisioned or has expired",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        return SecurityOutcome.Success(match)
    }

    override suspend fun listRecipientEncryptionKeys(): SecurityOutcome<List<RecipientEncryptionKeyDescriptor>> {
        val state = synchronized(lock) {
            when (val load = loadStateLocked()) {
                is SecurityOutcome.Failure -> return@listRecipientEncryptionKeys load
                is SecurityOutcome.Success -> load.value
            }
        } ?: return SecurityOutcome.Failure(
            KeyManagementFailure(
                code = SecurityFailureCode.KEY_NOT_FOUND,
                safeMessage = "No trusted gateway encryption key is provisioned for DEC-02",
                keyRole = KeyRole.ENCRYPTION,
            ),
        )

        val now = currentTimeMillis()
        val ordered = ArrayList<PersistedRecipientKeyRecord>(state.records.size)
        state.activeKeyId?.let { activeId ->
            state.records.firstOrNull { it.keyId == activeId }?.let { ordered.add(it) }
        }
        state.records.forEach { rec ->
            if (rec.keyId != state.activeKeyId) {
                ordered.add(rec)
            }
        }

        val activeDescriptors = ArrayList<RecipientEncryptionKeyDescriptor>(ordered.size)
        for (record in ordered) {
            val originCheck = SecurityProvisioningGuard.requireAllowedOrigin(
                origin = record.origin,
                isDebugBuild = isDebugBuild,
                contextLabel = "Gateway recipient encryption key",
            )
            if (originCheck is SecurityOutcome.Failure) {
                return originCheck
            }
            if (now >= 0L && record.expiresAtMillis > now && record.issuedAtMillis <= now + MAX_CLOCK_SKEW_MILLIS) {
                activeDescriptors.add(
                    RecipientEncryptionKeyDescriptor(
                        keyId = KeyId(record.keyId),
                        publicKey = EncryptionPublicKey(record.recipientPublicKeyBytes),
                        role = KeyRole.ENCRYPTION,
                    ),
                )
            }
        }

        if (activeDescriptors.isEmpty()) {
            return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "All provisioned gateway encryption keys are missing or expired",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        }
        return SecurityOutcome.Success(activeDescriptors)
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

    private fun persistStateLocked(state: StoredState): SecurityOutcome<Unit> {
        return try {
            if (!trustDirectory.exists() && !trustDirectory.mkdirs() && !trustDirectory.isDirectory) {
                return storageFailure("Unable to initialize recipient key trust directory")
            }
            val encoded = encodeStateWithDigest(state)
            val target = storeFile()
            val temp = File.createTempFile("recipient_keys", ".tmp", trustDirectory)
            try {
                FileOutputStream(temp).use { stream ->
                    stream.write(encoded)
                    stream.flush()
                    stream.fd.sync()
                }
                moveAtomically(temp, target)
            } finally {
                if (temp.exists()) {
                    temp.delete()
                }
            }
            SecurityOutcome.Success(Unit)
        } catch (_: IOException) {
            storageFailure("Failed to persist provisioned recipient encryption keys")
        } catch (_: SecurityException) {
            storageFailure("Access denied persisting provisioned recipient encryption keys")
        }
    }

    private fun loadStateLocked(): SecurityOutcome<StoredState?> {
        val file = storeFile()
        if (!file.exists()) {
            return SecurityOutcome.Success(null)
        }
        if (!file.isFile) {
            return storageFailure("Provisioned recipient key storage entry is invalid")
        }
        return try {
            val raw = file.readBytes()
            if (raw.size > MAX_STORE_BYTES) {
                return storageFailure("Provisioned recipient key file exceeds maximum size")
            }
            decodeAndVerifyState(raw)
        } catch (_: IOException) {
            storageFailure("Failed to read provisioned recipient key file")
        } catch (_: SecurityException) {
            storageFailure("Access denied reading provisioned recipient key file")
        }
    }

    private fun encodeStateWithDigest(state: StoredState): ByteArray {
        val bodyStream = ByteArrayOutputStream(128 + state.records.size * 64)
        DataOutputStream(bodyStream).use { d ->
            d.write(MAGIC_BYTES)
            d.writeByte(FORMAT_VERSION)
            val activeBytes = state.activeKeyId?.toByteArray(Charsets.UTF_8)
            if (activeBytes == null) {
                d.writeByte(0x00)
            } else {
                d.writeByte(0x01)
                d.writeShort(activeBytes.size)
                d.write(activeBytes)
            }
            d.writeInt(state.records.size)
            for (record in state.records) {
                val idBytes = record.keyId.toByteArray(Charsets.UTF_8)
                d.writeShort(idBytes.size)
                d.write(idBytes)
                d.writeShort(record.recipientPublicKeyBytes.size)
                d.write(record.recipientPublicKeyBytes)
                d.writeByte(encodeOrigin(record.origin))
                d.writeInt(record.keyEpoch)
                d.writeLong(record.issuedAtMillis)
                d.writeLong(record.expiresAtMillis)
            }
            d.flush()
        }
        val body = bodyStream.toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(body)
        return body + digest
    }

    private fun decodeAndVerifyState(raw: ByteArray): SecurityOutcome<StoredState> {
        if (raw.size <= MAGIC_BYTES.size + 1 + SHA256_BYTES) {
            return storageFailure("Corrupted provisioned recipient key store: truncated file")
        }
        val split = raw.size - SHA256_BYTES
        val body = raw.copyOfRange(0, split)
        val storedDigest = raw.copyOfRange(split, raw.size)
        val computedDigest = MessageDigest.getInstance("SHA-256").digest(body)
        if (!MessageDigest.isEqual(storedDigest, computedDigest)) {
            return storageFailure("Corrupted or tampered provisioned recipient key store: integrity check failed")
        }

        return try {
            DataInputStream(ByteArrayInputStream(body)).use { d ->
                val magic = ByteArray(MAGIC_BYTES.size).also { d.readFully(it) }
                if (!magic.contentEquals(MAGIC_BYTES)) {
                    return storageFailure("Corrupted provisioned recipient key store: bad magic")
                }
                val version = d.readByte().toInt() and 0xFF
                if (version != FORMAT_VERSION) {
                    return storageFailure("Unsupported provisioned recipient key store version=$version")
                }
                val activeKeyId = when (d.readUnsignedByte()) {
                    0x00 -> null
                    0x01 -> readStrictUtf8Id(d) ?: return storageFailure("Corrupted active keyId in recipient store")
                    else -> return storageFailure("Corrupted active key flag in recipient store")
                }
                val count = d.readInt()
                if (count < 0 || count > MAX_RECIPIENT_RECORDS) {
                    return storageFailure("Corrupted provisioned recipient key count")
                }
                val records = ArrayList<PersistedRecipientKeyRecord>(count)
                repeat(count) {
                    val keyId = readStrictUtf8Id(d) ?: return storageFailure("Corrupted recipient keyId")
                    val pubLen = d.readUnsignedShort()
                    if (pubLen != TinkHpkeSupport.X25519_PUBLIC_KEY_SIZE_BYTES) {
                        return storageFailure("Corrupted X25519 key length in recipient store")
                    }
                    val pubBytes = ByteArray(pubLen).also { d.readFully(it) }
                    if (!TinkHpkeSupport.isValidX25519PublicKeyBytes(pubBytes)) {
                        return storageFailure("Invalid all-zero X25519 key in recipient store")
                    }
                    val origin = decodeOrigin(d.readUnsignedByte())
                        ?: return storageFailure("Invalid origin code in recipient store")
                    val epoch = d.readInt()
                    val issued = d.readLong()
                    val expires = d.readLong()
                    if (epoch < 0 || issued < 0L || expires <= issued) {
                        return storageFailure("Corrupted validity timestamps in recipient store")
                    }
                    records.add(
                        PersistedRecipientKeyRecord(
                            keyId = keyId,
                            recipientPublicKeyBytes = pubBytes,
                            origin = origin,
                            keyEpoch = epoch,
                            issuedAtMillis = issued,
                            expiresAtMillis = expires,
                        ),
                    )
                }
                if (d.read() != -1) {
                    return storageFailure("Corrupted recipient store: trailing bytes")
                }
                SecurityOutcome.Success(
                    StoredState(
                        activeKeyId = activeKeyId,
                        records = records,
                    ),
                )
            }
        } catch (_: EOFException) {
            storageFailure("Corrupted recipient store: truncated stream")
        } catch (_: IOException) {
            storageFailure("Corrupted recipient store")
        } catch (_: IllegalArgumentException) {
            storageFailure("Corrupted record metadata in recipient store")
        }
    }

    private fun readStrictUtf8Id(d: DataInputStream): String? {
        val len = d.readUnsignedShort()
        if (len <= 0 || len > MAX_ID_BYTES) return null
        val bytes = ByteArray(len).also { d.readFully(it) }
        val decoded = try {
            Charsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            return null
        }
        return if (decoded.isBlank() || decoded.trim() != decoded || decoded.any { it.isISOControl() }) {
            null
        } else {
            decoded
        }
    }

    private fun encodeOrigin(origin: KeyProvisioningOrigin): Int = when (origin) {
        KeyProvisioningOrigin.PROVISIONED_PRODUCTION -> 1
        KeyProvisioningOrigin.DEBUG_TEST_ONLY -> 2
        KeyProvisioningOrigin.UNPROVISIONED -> 0
    }

    private fun decodeOrigin(code: Int): KeyProvisioningOrigin? = when (code) {
        1 -> KeyProvisioningOrigin.PROVISIONED_PRODUCTION
        2 -> KeyProvisioningOrigin.DEBUG_TEST_ONLY
        else -> null
    }

    private fun storeFile(): File = File(trustDirectory, STORE_FILENAME)

    private fun moveAtomically(source: File, target: File) {
        try {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
                StandardCopyOption.ATOMIC_MOVE,
            )
        } catch (_: AtomicMoveNotSupportedException) {
            Files.move(
                source.toPath(),
                target.toPath(),
                StandardCopyOption.REPLACE_EXISTING,
            )
        }
    }

    private fun storageFailure(message: String): SecurityOutcome.Failure = SecurityOutcome.Failure(
        KeyManagementFailure(
            code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            safeMessage = message,
            keyRole = KeyRole.ENCRYPTION,
        ),
    )

    companion object {
        const val STORE_FILENAME: String = "recipient_keys.bin"
        private val MAGIC_BYTES: ByteArray = byteArrayOf(0x52, 0x51, 0x52, 0x50) // "RQRP"
        private const val FORMAT_VERSION: Int = 1
        private const val SHA256_BYTES: Int = 32
        private const val MAX_ID_BYTES: Int = 256
        private const val MAX_RECIPIENT_RECORDS: Int = 64
        private const val MAX_STORE_BYTES: Int = 64 * 1024
        private const val MAX_CLOCK_SKEW_MILLIS: Long = 5 * 60_000L
    }
}

/**
 * Verifies an agency-signed gateway X25519 recipient public-key bundle against
 * [OfflineAuthorityTrustAnchorProvider] and [SignatureVerifier] before persisting it into
 * [FileProvisionedRecipientKeyStore].
 *
 * Fails closed when the authority trust anchor is unprovisioned (`UNAUTHORIZED_SENDER`),
 * signature verification fails, the bundle is expired, or a debug-only key is supplied in release.
 */
class AuthoritySignedGatewayKeyImporter(
    private val trustAnchorProvider: OfflineAuthorityTrustAnchorProvider,
    private val signatureVerifier: SignatureVerifier,
    private val recipientKeyStore: FileProvisionedRecipientKeyStore,
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
    private val maxNotBeforeSkewMillis: Long = 5 * 60_000L,
) {
    init {
        require(maxNotBeforeSkewMillis >= 0L) { "maxNotBeforeSkewMillis must be >= 0" }
    }

    suspend fun importSignedBundle(
        encodedSignedBundle: ByteArray,
        makeActive: Boolean = true,
    ): SecurityOutcome<PersistedRecipientKeyRecord> {
        val bundle = when (val decoded = GatewayRecipientKeyBundleCodec.decodeSignedBundleBytes(encodedSignedBundle)) {
            is SecurityOutcome.Failure -> return decoded
            is SecurityOutcome.Success -> decoded.value
        }
        return importVerifiedBundle(bundle, makeActive)
    }

    suspend fun importVerifiedBundle(
        bundle: SignedGatewayRecipientKeyBundle,
        makeActive: Boolean = true,
    ): SecurityOutcome<PersistedRecipientKeyRecord> {
        val body = bundle.bodyBytes()
        val claims = when (val decodedClaims = GatewayRecipientKeyBundleCodec.decodeBody(body)) {
            is SecurityOutcome.Failure -> return decodedClaims
            is SecurityOutcome.Success -> decodedClaims.value
        }

        val originCheck = SecurityProvisioningGuard.requireAllowedOrigin(
            origin = claims.origin,
            isDebugBuild = isDebugBuild,
            contextLabel = "Gateway recipient key bundle",
        )
        if (originCheck is SecurityOutcome.Failure) {
            return originCheck
        }

        val authorityPub = try {
            trustAnchorProvider.resolveAuthorityPublicKey(claims.authorityKeyId)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            null
        } ?: return SecurityOutcome.Failure(
            AuthorizationFailure(
                code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                safeMessage = "Authority public key for gateway key enrollment is not provisioned or trusted",
            ),
        )

        val sigResult = try {
            signatureVerifier.verify(
                publicKey = authorityPub,
                canonicalPayload = body,
                signature = bundle.signature,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.INVALID_SIGNATURE,
                    safeMessage = "Gateway key enrollment signature verification failed",
                ),
            )
        }

        if (sigResult.status != SignatureVerificationStatus.VALID) {
            return SecurityOutcome.Failure(
                sigResult.failure
                    ?: AuthenticationFailure(
                        code = SecurityFailureCode.INVALID_SIGNATURE,
                        safeMessage = "Gateway key enrollment signature is invalid",
                    ),
            )
        }

        val now = currentTimeMillis()
        if (now < 0L || now + maxNotBeforeSkewMillis < claims.issuedAtMillis) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Gateway key enrollment bundle is not yet valid",
                ),
            )
        }
        if (now >= claims.expiresAtMillis) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.CREDENTIAL_EXPIRED,
                    safeMessage = "Gateway key enrollment bundle has expired",
                ),
            )
        }

        val record = PersistedRecipientKeyRecord(
            keyId = claims.recipientKeyId,
            recipientPublicKeyBytes = claims.recipientPublicKeyBytes(),
            origin = claims.origin,
            keyEpoch = claims.keyEpoch,
            issuedAtMillis = claims.issuedAtMillis,
            expiresAtMillis = claims.expiresAtMillis,
        )
        return when (val upsertOutcome = recipientKeyStore.upsertRecord(record, makeActive = makeActive)) {
            is SecurityOutcome.Failure -> upsertOutcome
            is SecurityOutcome.Success -> SecurityOutcome.Success(record)
        }
    }
}
