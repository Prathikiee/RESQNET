package com.resqnet.app.security.config

import com.resqnet.app.BuildConfig
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.MessageSigner
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.SigningKeyManager
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.keystore.HpkeRecipientKeyManager
import com.resqnet.app.security.trust.OfflineAuthorityTrustAnchorProvider
import com.resqnet.app.security.trust.UnprovisionedAuthorityTrustAnchorProvider
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import org.json.JSONException
import org.json.JSONObject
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
import java.util.Base64

/**
 * Explicit runtime distinction between production fail-closed/provisioned trust state and
 * debug-only local demo key provisioning.
 */
enum class TrustConfigurationMode {
    PRODUCTION_FAIL_CLOSED,
    PRODUCTION_PROVISIONED,
    LOCAL_DEMO_GENERATED,
}

data class TrustStatusSnapshot(
    val mode: TrustConfigurationMode,
    val isDebugBuild: Boolean,
    val isEncryptionProvisioned: Boolean,
    val activeRecipientKeyId: String?,
    val activeOrigin: KeyProvisioningOrigin?,
    val localGatewayDecryptionReady: Boolean,
    val statusSummary: String,
)

/**
 * Storage contract for non-secret persisted Debug-only Demo Authority Ed25519 trust anchors.
 * Never persists private keys or production trust anchors.
 */
interface DemoAuthorityAnchorStore {
    fun load(): SecurityOutcome<ProvisionedAuthorityTrustAnchor?>
    fun save(anchor: ProvisionedAuthorityTrustAnchor): SecurityOutcome<Unit>
    fun clear(): SecurityOutcome<Unit>
}

class InMemoryDemoAuthorityAnchorStore(
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
) : DemoAuthorityAnchorStore {
    private val lock = Any()
    private var stored: ProvisionedAuthorityTrustAnchor? = null

    override fun load(): SecurityOutcome<ProvisionedAuthorityTrustAnchor?> {
        if (!isDebugBuild) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Demo authority anchor store is disabled in non-debug builds",
                ),
            )
        }
        return synchronized(lock) { SecurityOutcome.Success(stored) }
    }

    override fun save(anchor: ProvisionedAuthorityTrustAnchor): SecurityOutcome<Unit> {
        if (!isDebugBuild) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Demo authority anchor store is disabled in non-debug builds",
                ),
            )
        }
        if (anchor.origin != KeyProvisioningOrigin.DEBUG_TEST_ONLY) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Demo authority anchor store accepts DEBUG_TEST_ONLY anchors only",
                ),
            )
        }
        synchronized(lock) {
            stored = anchor
        }
        return SecurityOutcome.Success(Unit)
    }

    override fun clear(): SecurityOutcome<Unit> {
        synchronized(lock) {
            stored = null
        }
        return SecurityOutcome.Success(Unit)
    }
}

/**
 * Atomic, SHA-256-checksummed store persisting the non-secret Demo Authority Ed25519 public key
 * (`"RQDA"` + trailing SHA-256 digest) in `filesDir/resqnet_trust/demo_authority_anchor.bin`.
 *
 * Strictly gated on [isDebugBuild] and [KeyProvisioningOrigin.DEBUG_TEST_ONLY]. Never persists
 * private keys and fails closed on checksum or framing corruption.
 */
class FileDemoAuthorityAnchorStore(
    private val trustDirectory: File,
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
) : DemoAuthorityAnchorStore {
    private val lock = Any()

    override fun load(): SecurityOutcome<ProvisionedAuthorityTrustAnchor?> {
        if (!isDebugBuild) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Demo authority anchor store is disabled in non-debug builds",
                ),
            )
        }
        return synchronized(lock) {
            val file = anchorFile()
            if (!file.exists()) {
                return@synchronized SecurityOutcome.Success(null)
            }
            if (!file.isFile) {
                return@synchronized storageFailure("Demo authority anchor path is invalid")
            }
            try {
                val raw = file.readBytes()
                if (raw.size > MAX_STORE_BYTES) {
                    return@synchronized storageFailure("Demo authority anchor file exceeds size bound")
                }
                decodeAndVerify(raw)
            } catch (_: IOException) {
                storageFailure("Failed to read demo authority anchor file")
            } catch (_: SecurityException) {
                storageFailure("Access denied reading demo authority anchor file")
            }
        }
    }

    override fun save(anchor: ProvisionedAuthorityTrustAnchor): SecurityOutcome<Unit> {
        if (!isDebugBuild) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Demo authority anchor store is disabled in non-debug builds",
                ),
            )
        }
        if (anchor.origin != KeyProvisioningOrigin.DEBUG_TEST_ONLY) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Demo authority anchor store accepts DEBUG_TEST_ONLY anchors only",
                ),
            )
        }
        val pubCheck = Ed25519PublicKeyCodec.extractValidatedRawBytes(
            SigningPublicKey(anchor.authorityPublicKeyBytes),
        )
        if (pubCheck is SecurityOutcome.Failure) {
            return pubCheck
        }

        val encoded = encodeWithDigest(anchor)
        return synchronized(lock) {
            try {
                if (!trustDirectory.exists() && !trustDirectory.mkdirs() && !trustDirectory.isDirectory) {
                    return@synchronized storageFailure("Unable to initialize demo anchor trust directory")
                }
                val target = anchorFile()
                val temp = File.createTempFile("demo_anchor", ".tmp", trustDirectory)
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
                storageFailure("Failed to persist demo authority anchor")
            } catch (_: SecurityException) {
                storageFailure("Access denied persisting demo authority anchor")
            }
        }
    }

    override fun clear(): SecurityOutcome<Unit> = synchronized(lock) {
        val target = anchorFile()
        try {
            if (target.exists() && !target.delete()) {
                storageFailure("Failed to delete demo authority anchor file")
            } else {
                SecurityOutcome.Success(Unit)
            }
        } catch (_: SecurityException) {
            storageFailure("Access denied deleting demo authority anchor file")
        }
    }

    private fun encodeWithDigest(anchor: ProvisionedAuthorityTrustAnchor): ByteArray {
        val idBytes = anchor.authorityKeyId.toByteArray(Charsets.UTF_8)
        val pubBytes = anchor.authorityPublicKeyBytes
        val bodyStream = ByteArrayOutputStream(64 + idBytes.size)
        DataOutputStream(bodyStream).use { d ->
            d.write(MAGIC_BYTES)
            d.writeByte(FORMAT_VERSION)
            d.writeShort(idBytes.size)
            d.write(idBytes)
            d.writeShort(pubBytes.size)
            d.write(pubBytes)
            d.writeByte(ORIGIN_DEBUG_TEST_ONLY_CODE)
            d.flush()
        }
        val body = bodyStream.toByteArray()
        val digest = MessageDigest.getInstance("SHA-256").digest(body)
        return body + digest
    }

    private fun decodeAndVerify(raw: ByteArray): SecurityOutcome<ProvisionedAuthorityTrustAnchor> {
        if (raw.size <= MAGIC_BYTES.size + 1 + SHA256_BYTES) {
            return storageFailure("Corrupted demo authority anchor store: truncated file")
        }
        val split = raw.size - SHA256_BYTES
        val body = raw.copyOfRange(0, split)
        val storedDigest = raw.copyOfRange(split, raw.size)
        val computedDigest = MessageDigest.getInstance("SHA-256").digest(body)
        if (!MessageDigest.isEqual(storedDigest, computedDigest)) {
            return storageFailure("Corrupted or tampered demo authority anchor store: checksum mismatch")
        }

        return try {
            DataInputStream(ByteArrayInputStream(body)).use { d ->
                val magic = ByteArray(MAGIC_BYTES.size).also { d.readFully(it) }
                if (!magic.contentEquals(MAGIC_BYTES)) {
                    return storageFailure("Corrupted demo authority anchor store: bad magic")
                }
                val version = d.readByte().toInt() and 0xFF
                if (version != FORMAT_VERSION) {
                    return storageFailure("Unsupported demo authority anchor version=$version")
                }
                val idLen = d.readUnsignedShort()
                if (idLen <= 0 || idLen > MAX_ID_BYTES) {
                    return storageFailure("Malformed authorityKeyId length in demo anchor store")
                }
                val idBytes = ByteArray(idLen).also { d.readFully(it) }
                val authorityId = decodeStrictUtf8(idBytes)
                    ?: return storageFailure("Invalid authorityKeyId in demo anchor store")
                val pubLen = d.readUnsignedShort()
                if (pubLen != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
                    return storageFailure("Invalid Ed25519 key length in demo anchor store")
                }
                val pubBytes = ByteArray(pubLen).also { d.readFully(it) }
                if (Ed25519PublicKeyCodec.extractValidatedRawBytes(SigningPublicKey(pubBytes)) is SecurityOutcome.Failure) {
                    return storageFailure("Invalid Ed25519 public key in demo anchor store")
                }
                val originCode = d.readUnsignedByte()
                if (originCode != ORIGIN_DEBUG_TEST_ONLY_CODE) {
                    return storageFailure("Unexpected provisioning origin code in demo anchor store")
                }
                if (d.read() != -1) {
                    return storageFailure("Unexpected trailing bytes in demo anchor store")
                }
                SecurityOutcome.Success(
                    ProvisionedAuthorityTrustAnchor(
                        authorityKeyId = authorityId,
                        authorityPublicKeyBytes = pubBytes,
                        origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
                    ),
                )
            }
        } catch (_: EOFException) {
            storageFailure("Corrupted demo authority anchor store: truncated stream")
        } catch (_: IOException) {
            storageFailure("Corrupted demo authority anchor store")
        } catch (_: IllegalArgumentException) {
            storageFailure("Corrupted metadata in demo anchor store")
        }
    }

    private fun decodeStrictUtf8(bytes: ByteArray): String? {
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

    private fun anchorFile(): File = File(trustDirectory, STORE_FILENAME)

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
            keyRole = KeyRole.SIGNING,
        ),
    )

    companion object {
        const val STORE_FILENAME: String = "demo_authority_anchor.bin"
        private val MAGIC_BYTES: ByteArray = byteArrayOf(0x52, 0x51, 0x44, 0x41) // "RQDA"
        private const val FORMAT_VERSION: Int = 1
        private const val ORIGIN_DEBUG_TEST_ONLY_CODE: Int = 2
        private const val SHA256_BYTES: Int = 32
        private const val MAX_ID_BYTES: Int = 256
        private const val MAX_STORE_BYTES: Int = 16 * 1024
    }
}

/**
 * Non-secret transport package for sharing a Gateway device's Demo Authority public key and
 * `RESQNET-GWKEY-V1` signed Gateway X25519 public key bundle with peer devices in debug builds.
 */
class SharedDemoKeyPackage(
    val version: Int = SharedDemoKeyPackageCodec.VERSION_V1,
    val authorityKeyId: String,
    authorityPublicKeyBytes: ByteArray,
    val origin: KeyProvisioningOrigin,
    signedGatewayKeyBundleBytes: ByteArray,
) {
    private val encodedAuthorityPub: ByteArray = authorityPublicKeyBytes.copyOf()
    private val encodedSignedBundle: ByteArray = signedGatewayKeyBundleBytes.copyOf()

    fun authorityPublicKeyBytes(): ByteArray = encodedAuthorityPub.copyOf()

    fun signedGatewayKeyBundleBytes(): ByteArray = encodedSignedBundle.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is SharedDemoKeyPackage &&
                version == other.version &&
                authorityKeyId == other.authorityKeyId &&
                origin == other.origin &&
                encodedAuthorityPub.contentEquals(other.encodedAuthorityPub) &&
                encodedSignedBundle.contentEquals(other.encodedSignedBundle)
            )

    override fun hashCode(): Int {
        var result = version
        result = 31 * result + authorityKeyId.hashCode()
        result = 31 * result + origin.hashCode()
        result = 31 * result + encodedAuthorityPub.contentHashCode()
        result = 31 * result + encodedSignedBundle.contentHashCode()
        return result
    }
}

/**
 * Fail-closed serializer/validator for `RESQNET-DEMO-PROVISION-V1` shared demo key bundles.
 * Never carries or accepts private keys or production trust origins.
 */
object SharedDemoKeyPackageCodec {
    const val FORMAT_ID_V1: String = "RESQNET-DEMO-PROVISION-V1"
    const val VERSION_V1: Int = 1
    private const val MAX_PACKAGE_CHARS: Int = 16 * 1024

    fun encode(pkg: SharedDemoKeyPackage): SecurityOutcome<String> {
        if (pkg.version != VERSION_V1) {
            return malformed("Unsupported shared demo package version=${pkg.version}")
        }
        if (pkg.origin != KeyProvisioningOrigin.DEBUG_TEST_ONLY) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Shared demo package must carry DEBUG_TEST_ONLY origin",
                ),
            )
        }
        val authorityId = pkg.authorityKeyId
        if (authorityId.isBlank() || authorityId.trim() != authorityId || authorityId.any { it.isISOControl() }) {
            return malformed("Invalid authorityKeyId in shared demo package")
        }
        val authPub = pkg.authorityPublicKeyBytes()
        if (Ed25519PublicKeyCodec.extractValidatedRawBytes(SigningPublicKey(authPub)) is SecurityOutcome.Failure) {
            return malformed("Invalid Ed25519 authority public key in shared demo package")
        }
        val bundleBytes = pkg.signedGatewayKeyBundleBytes()
        val decodedBundle = when (val res = GatewayRecipientKeyBundleCodec.decodeSignedBundleBytes(bundleBytes)) {
            is SecurityOutcome.Failure -> return res
            is SecurityOutcome.Success -> res.value
        }
        val claims = when (val res = GatewayRecipientKeyBundleCodec.decodeBody(decodedBundle.bodyBytes())) {
            is SecurityOutcome.Failure -> return res
            is SecurityOutcome.Success -> res.value
        }
        if (claims.origin != KeyProvisioningOrigin.DEBUG_TEST_ONLY || claims.authorityKeyId.value != authorityId) {
            return malformed("Signed gateway key bundle claims do not match shared demo package metadata")
        }

        val json = JSONObject().apply {
            put("format", FORMAT_ID_V1)
            put("version", VERSION_V1)
            put("origin", KeyProvisioningOrigin.DEBUG_TEST_ONLY.name)
            put("authority_key_id", authorityId)
            put("authority_public_key_b64", Base64.getEncoder().encodeToString(authPub))
            put("signed_gateway_key_bundle_b64", Base64.getEncoder().encodeToString(bundleBytes))
        }
        return SecurityOutcome.Success(json.toString())
    }

    fun decode(rawEncoded: String): SecurityOutcome<SharedDemoKeyPackage> {
        val trimmed = rawEncoded.trim()
        if (trimmed.isEmpty() || trimmed.length > MAX_PACKAGE_CHARS) {
            return malformed("Shared demo key bundle text is empty or exceeds size limit")
        }
        val json = try {
            JSONObject(trimmed)
        } catch (_: JSONException) {
            return malformed("Shared demo key bundle is not valid JSON")
        }

        val format = json.optString("format", "")
        if (format != FORMAT_ID_V1) {
            return malformed("Unsupported shared demo key bundle format")
        }
        val version = json.optInt("version", -1)
        if (version != VERSION_V1) {
            return malformed("Unsupported shared demo key bundle version=$version")
        }
        val originStr = json.optString("origin", "")
        if (originStr != KeyProvisioningOrigin.DEBUG_TEST_ONLY.name) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Shared demo key bundle origin must be DEBUG_TEST_ONLY",
                ),
            )
        }
        val authorityId = json.optString("authority_key_id", "")
        if (authorityId.isBlank() || authorityId.trim() != authorityId || authorityId.any { it.isISOControl() }) {
            return malformed("Invalid authority_key_id in shared demo key bundle")
        }
        val authPubB64 = json.optString("authority_public_key_b64", "").trim()
        val bundleB64 = json.optString("signed_gateway_key_bundle_b64", "").trim()
        if (authPubB64.isEmpty() || bundleB64.isEmpty()) {
            return malformed("Missing public key or signed bundle field in shared demo package")
        }

        val authPubBytes = try {
            Base64.getDecoder().decode(authPubB64)
        } catch (_: IllegalArgumentException) {
            return malformed("Invalid Base64 authority_public_key_b64")
        }
        if (Ed25519PublicKeyCodec.extractValidatedRawBytes(SigningPublicKey(authPubBytes)) is SecurityOutcome.Failure) {
            return malformed("Invalid 32-byte Ed25519 authority public key")
        }

        val bundleBytes = try {
            Base64.getDecoder().decode(bundleB64)
        } catch (_: IllegalArgumentException) {
            return malformed("Invalid Base64 signed_gateway_key_bundle_b64")
        }
        val decodedBundle = when (val res = GatewayRecipientKeyBundleCodec.decodeSignedBundleBytes(bundleBytes)) {
            is SecurityOutcome.Failure -> return res
            is SecurityOutcome.Success -> res.value
        }
        val claims = when (val res = GatewayRecipientKeyBundleCodec.decodeBody(decodedBundle.bodyBytes())) {
            is SecurityOutcome.Failure -> return res
            is SecurityOutcome.Success -> res.value
        }
        if (claims.origin != KeyProvisioningOrigin.DEBUG_TEST_ONLY) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Inner signed gateway key bundle origin must be DEBUG_TEST_ONLY",
                ),
            )
        }
        if (claims.authorityKeyId.value != authorityId) {
            return malformed("Shared demo package authority_key_id mismatches signed bundle claims")
        }

        return SecurityOutcome.Success(
            SharedDemoKeyPackage(
                version = VERSION_V1,
                authorityKeyId = authorityId,
                authorityPublicKeyBytes = authPubBytes,
                origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
                signedGatewayKeyBundleBytes = bundleBytes,
            ),
        )
    }

    private fun malformed(message: String): SecurityOutcome.Failure = SecurityOutcome.Failure(
        AuthenticationFailure(
            code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            safeMessage = message,
        ),
    )
}

/**
 * Composite [OfflineAuthorityTrustAnchorProvider] that always prioritizes the production trust
 * anchor resolver and only falls back to a debug-only local demo authority anchor when
 * explicitly enabled in a debug build (`isDebugBuild == true`).
 */
class SwitchableAuthorityTrustAnchorProvider(
    private val productionProvider: OfflineAuthorityTrustAnchorProvider = UnprovisionedAuthorityTrustAnchorProvider(),
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
) : OfflineAuthorityTrustAnchorProvider {

    @Volatile
    private var demoAnchor: ProvisionedAuthorityTrustAnchor? = null

    fun currentDemoAnchorSnapshot(): ProvisionedAuthorityTrustAnchor? =
        if (isDebugBuild) demoAnchor else null

    fun setDemoAuthorityAnchor(anchor: ProvisionedAuthorityTrustAnchor?): SecurityOutcome<Unit> {
        if (anchor == null) {
            demoAnchor = null
            return SecurityOutcome.Success(Unit)
        }
        if (!isDebugBuild) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Debug demo authority trust anchors are forbidden in release builds",
                ),
            )
        }
        val guard = SecurityProvisioningGuard.requireAllowedOrigin(
            origin = anchor.origin,
            isDebugBuild = isDebugBuild,
            contextLabel = "Local demo authority trust anchor",
        )
        if (guard is SecurityOutcome.Failure) {
            return guard
        }
        val pubValidation = Ed25519PublicKeyCodec.extractValidatedRawBytes(
            SigningPublicKey(anchor.authorityPublicKeyBytes),
        )
        if (pubValidation is SecurityOutcome.Failure) {
            return pubValidation
        }
        demoAnchor = anchor
        return SecurityOutcome.Success(Unit)
    }

    fun hasDemoAuthorityAnchor(): Boolean = isDebugBuild && demoAnchor != null

    override suspend fun resolveAuthorityPublicKey(authorityKeyId: KeyId): SigningPublicKey? {
        productionProvider.resolveAuthorityPublicKey(authorityKeyId)?.let { return it }
        if (!isDebugBuild) return null
        val activeDemo = demoAnchor ?: return null
        if (activeDemo.authorityKeyId != authorityKeyId.value) return null
        val candidate = SigningPublicKey(activeDemo.authorityPublicKeyBytes)
        return when (Ed25519PublicKeyCodec.extractValidatedRawBytes(candidate)) {
            is SecurityOutcome.Success -> candidate
            is SecurityOutcome.Failure -> null
        }
    }
}

data class LocalDemoProvisioningResult(
    val trustStatus: TrustStatusSnapshot,
    val recipientKeyId: KeyId,
    val decryptionKeyHandle: DecryptionKeyHandle,
    val gatewayId: String,
    val gatewayAttestationSigningHandle: SigningKeyHandle,
    val encodedSharedPackage: String,
    val signedGatewayKeyBundleBytes: ByteArray,
) {
    override fun equals(other: Any?): Boolean =
        this === other || (
            other is LocalDemoProvisioningResult &&
                trustStatus == other.trustStatus &&
                recipientKeyId == other.recipientKeyId &&
                decryptionKeyHandle == other.decryptionKeyHandle &&
                gatewayId == other.gatewayId &&
                gatewayAttestationSigningHandle == other.gatewayAttestationSigningHandle &&
                encodedSharedPackage == other.encodedSharedPackage &&
                signedGatewayKeyBundleBytes.contentEquals(other.signedGatewayKeyBundleBytes)
            )

    override fun hashCode(): Int {
        var result = trustStatus.hashCode()
        result = 31 * result + recipientKeyId.hashCode()
        result = 31 * result + decryptionKeyHandle.hashCode()
        result = 31 * result + gatewayId.hashCode()
        result = 31 * result + gatewayAttestationSigningHandle.hashCode()
        result = 31 * result + encodedSharedPackage.hashCode()
        result = 31 * result + signedGatewayKeyBundleBytes.contentHashCode()
        return result
    }
}

data class SharedDemoImportResult(
    val trustStatus: TrustStatusSnapshot,
    val importedRecord: PersistedRecipientKeyRecord,
    val authorityKeyId: String,
)

/**
 * Explicitly opt-in (`BuildConfig.DEBUG`-gated) Demo trust provisioner supporting:
 * 1. Gateway-side generation & export of a `RESQNET-GWKEY-V1` + `RESQNET-DEMO-PROVISION-V1`
 *    public bundle backed by Android Keystore / `KeyProtectionProvider`.
 * 2. Sender/Relay-side atomic import & Ed25519 signature verification via
 *    [AuthoritySignedGatewayKeyImporter] with full rollback on failure.
 * 3. Checksummed persistence & restart restoration of the public Demo Authority trust anchor via
 *    [DemoAuthorityAnchorStore].
 *
 * Never bypasses signature verification, never exports private keys or Keystore material,
 * never hardcodes static keypairs or production credentials, and never touches
 * [KeyProvisioningOrigin.PROVISIONED_PRODUCTION] keys.
 */
class LocalDemoTrustProvisioner(
    private val signingKeyManager: SigningKeyManager,
    private val messageSigner: MessageSigner,
    private val hpkeKeyManager: HpkeRecipientKeyManager,
    private val recipientKeyStore: FileProvisionedRecipientKeyStore,
    private val trustAnchorProvider: SwitchableAuthorityTrustAnchorProvider,
    private val gatewayKeyImporter: AuthoritySignedGatewayKeyImporter,
    anchorStore: DemoAuthorityAnchorStore? = null,
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
) {
    private val effectiveAnchorStore: DemoAuthorityAnchorStore =
        anchorStore ?: InMemoryDemoAuthorityAnchorStore(isDebugBuild)
    private val mutex = Mutex()

    suspend fun provisionDemoTrust(): SecurityOutcome<LocalDemoProvisioningResult> = mutex.withLock {
        exportOrProvisionLocked()
    }

    suspend fun exportSharedDemoKeyBundle(): SecurityOutcome<LocalDemoProvisioningResult> = mutex.withLock {
        exportOrProvisionLocked()
    }

    private suspend fun exportOrProvisionLocked(): SecurityOutcome<LocalDemoProvisioningResult> {
        if (!isDebugBuild) {
            return unsupportedReleaseBuildFailure()
        }

        val previousMemoryAnchor = trustAnchorProvider.currentDemoAnchorSnapshot()
        val existingStateOutcome = recipientKeyStore.readState()
        if (existingStateOutcome is SecurityOutcome.Failure) {
            return existingStateOutcome
        }
        val existingState = (existingStateOutcome as SecurityOutcome.Success).value
        if (hasProductionKeys(existingState)) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Production gateway encryption key already provisioned; demo mode refused",
                ),
            )
        }

        val authorityDescriptor = when (
            val outcome = signingKeyManager.getOrCreateSigningKey(DEMO_AUTHORITY_SIGNING_HANDLE)
        ) {
            is SecurityOutcome.Failure -> return outcome
            is SecurityOutcome.Success -> outcome.value
        }

        when (val outcome = signingKeyManager.getOrCreateSigningKey(DEMO_GATEWAY_ATTESTATION_HANDLE)) {
            is SecurityOutcome.Failure -> return outcome
            is SecurityOutcome.Success -> outcome.value
        }

        val hpkeDescriptor = when (
            val outcome = hpkeKeyManager.getOrCreateRecipientKey(DEMO_GATEWAY_HPKE_HANDLE)
        ) {
            is SecurityOutcome.Failure -> return outcome
            is SecurityOutcome.Success -> outcome.value
        }
        val recipientPublicKey = hpkeDescriptor.publicKey
            ?: return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Local demo gateway HPKE public key unavailable",
                ),
            )
        val recipientPubBytes = recipientPublicKey.toByteArray()

        val candidateAnchor = ProvisionedAuthorityTrustAnchor(
            authorityKeyId = DEMO_AUTHORITY_KEY_ID.value,
            authorityPublicKeyBytes = authorityDescriptor.publicKey.toByteArray(),
            origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
        )
        val anchorOutcome = trustAnchorProvider.setDemoAuthorityAnchor(candidateAnchor)
        if (anchorOutcome is SecurityOutcome.Failure) {
            return anchorOutcome
        }

        val existingRecord = existingState?.records?.firstOrNull {
            it.keyId == DEMO_GATEWAY_RECIPIENT_KEY_ID.value
        }
        val nextEpoch = if (existingRecord == null) {
            1
        } else if (existingRecord.recipientPublicKeyBytes.contentEquals(recipientPubBytes)) {
            maxOf(1, existingRecord.keyEpoch)
        } else {
            existingRecord.keyEpoch + 1
        }

        val now = currentTimeMillis()
        val claims = GatewayRecipientKeyClaims(
            authorityKeyId = DEMO_AUTHORITY_KEY_ID,
            recipientKeyId = DEMO_GATEWAY_RECIPIENT_KEY_ID.value,
            recipientPublicKeyBytes = recipientPubBytes,
            origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
            keyEpoch = nextEpoch,
            issuedAtMillis = maxOf(0L, now - 1_000L),
            expiresAtMillis = now + DEMO_KEY_VALIDITY_MILLIS,
        )
        val bodyBytes = when (val enc = GatewayRecipientKeyBundleCodec.encodeBody(claims)) {
            is SecurityOutcome.Failure -> {
                trustAnchorProvider.setDemoAuthorityAnchor(previousMemoryAnchor)
                return enc
            }
            is SecurityOutcome.Success -> enc.value
        }
        val signature = when (val signed = messageSigner.sign(DEMO_AUTHORITY_SIGNING_HANDLE, bodyBytes)) {
            is SecurityOutcome.Failure -> {
                trustAnchorProvider.setDemoAuthorityAnchor(previousMemoryAnchor)
                return signed
            }
            is SecurityOutcome.Success -> signed.value
        }
        val signedBundleBytes = when (
            val full = GatewayRecipientKeyBundleCodec.encodeSignedBundle(
                SignedGatewayRecipientKeyBundle(bodyBytes = bodyBytes, signature = signature),
            )
        ) {
            is SecurityOutcome.Failure -> {
                trustAnchorProvider.setDemoAuthorityAnchor(previousMemoryAnchor)
                return full
            }
            is SecurityOutcome.Success -> full.value
        }

        val encodedPackage = when (
            val pkgOutcome = SharedDemoKeyPackageCodec.encode(
                SharedDemoKeyPackage(
                    authorityKeyId = DEMO_AUTHORITY_KEY_ID.value,
                    authorityPublicKeyBytes = candidateAnchor.authorityPublicKeyBytes,
                    origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
                    signedGatewayKeyBundleBytes = signedBundleBytes,
                ),
            )
        ) {
            is SecurityOutcome.Failure -> {
                trustAnchorProvider.setDemoAuthorityAnchor(previousMemoryAnchor)
                return pkgOutcome
            }
            is SecurityOutcome.Success -> pkgOutcome.value
        }

        val importOutcome = gatewayKeyImporter.importSignedBundle(
            encodedSignedBundle = signedBundleBytes,
            makeActive = true,
        )
        if (importOutcome is SecurityOutcome.Failure) {
            trustAnchorProvider.setDemoAuthorityAnchor(previousMemoryAnchor)
            return importOutcome
        }

        val persistAnchorOutcome = effectiveAnchorStore.save(candidateAnchor)
        if (persistAnchorOutcome is SecurityOutcome.Failure) {
            rollbackStoreAfterImportFailure(
                previousMemoryAnchor = previousMemoryAnchor,
                previousKeyState = existingState,
                targetKeyId = DEMO_GATEWAY_RECIPIENT_KEY_ID.value,
            )
            return persistAnchorOutcome
        }

        return SecurityOutcome.Success(
            LocalDemoProvisioningResult(
                trustStatus = evaluateTrustStatusLocked(),
                recipientKeyId = DEMO_GATEWAY_RECIPIENT_KEY_ID,
                decryptionKeyHandle = DEMO_GATEWAY_HPKE_HANDLE,
                gatewayId = DEMO_GATEWAY_ID,
                gatewayAttestationSigningHandle = DEMO_GATEWAY_ATTESTATION_HANDLE,
                encodedSharedPackage = encodedPackage,
                signedGatewayKeyBundleBytes = signedBundleBytes,
            ),
        )
    }

    /**
     * Atomically verifies & imports a `RESQNET-DEMO-PROVISION-V1` public package exported from
     * another physical debug device strictly through [AuthoritySignedGatewayKeyImporter].
     * Restores all previous trust-anchor and recipient-key state on any failure.
     */
    suspend fun importSharedDemoKeyBundle(
        encodedPackage: String,
    ): SecurityOutcome<SharedDemoImportResult> = mutex.withLock {
        if (!isDebugBuild) {
            return@withLock unsupportedReleaseBuildFailure()
        }

        val existingStateOutcome = recipientKeyStore.readState()
        if (existingStateOutcome is SecurityOutcome.Failure) {
            return@withLock existingStateOutcome
        }
        val existingState = (existingStateOutcome as SecurityOutcome.Success).value
        if (hasProductionKeys(existingState)) {
            return@withLock SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Production gateway encryption key already provisioned; demo import refused",
                ),
            )
        }

        val pkg = when (val decoded = SharedDemoKeyPackageCodec.decode(encodedPackage)) {
            is SecurityOutcome.Failure -> return@withLock decoded
            is SecurityOutcome.Success -> decoded.value
        }

        val previousMemoryAnchor = trustAnchorProvider.currentDemoAnchorSnapshot()
        val candidateAnchor = ProvisionedAuthorityTrustAnchor(
            authorityKeyId = pkg.authorityKeyId,
            authorityPublicKeyBytes = pkg.authorityPublicKeyBytes(),
            origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
        )

        val setAnchorOutcome = trustAnchorProvider.setDemoAuthorityAnchor(candidateAnchor)
        if (setAnchorOutcome is SecurityOutcome.Failure) {
            trustAnchorProvider.setDemoAuthorityAnchor(previousMemoryAnchor)
            return@withLock setAnchorOutcome
        }

        val signedBytes = pkg.signedGatewayKeyBundleBytes()
        val importOutcome = gatewayKeyImporter.importSignedBundle(
            encodedSignedBundle = signedBytes,
            makeActive = true,
        )
        if (importOutcome is SecurityOutcome.Failure) {
            trustAnchorProvider.setDemoAuthorityAnchor(previousMemoryAnchor)
            return@withLock importOutcome
        }
        val importedRecord = (importOutcome as SecurityOutcome.Success).value

        val saveAnchorOutcome = effectiveAnchorStore.save(candidateAnchor)
        if (saveAnchorOutcome is SecurityOutcome.Failure) {
            rollbackStoreAfterImportFailure(
                previousMemoryAnchor = previousMemoryAnchor,
                previousKeyState = existingState,
                targetKeyId = importedRecord.keyId,
            )
            return@withLock saveAnchorOutcome
        }

        SecurityOutcome.Success(
            SharedDemoImportResult(
                trustStatus = evaluateTrustStatusLocked(),
                importedRecord = importedRecord,
                authorityKeyId = pkg.authorityKeyId,
            ),
        )
    }

    /**
     * Synchronously restores persisted demo trust anchor during Application `onCreate()` in debug
     * builds without clearing or overwriting clean installs (`null` store) or production keys.
     */
    fun restoreDemoAnchorSynchronouslyOnStartup(): SecurityOutcome<Boolean> {
        if (!isDebugBuild) {
            trustAnchorProvider.setDemoAuthorityAnchor(null)
            return SecurityOutcome.Success(false)
        }
        val stateOutcome = recipientKeyStore.readState()
        if (stateOutcome is SecurityOutcome.Success && hasProductionKeys(stateOutcome.value)) {
            trustAnchorProvider.setDemoAuthorityAnchor(null)
            return SecurityOutcome.Success(false)
        }
        return when (val loaded = effectiveAnchorStore.load()) {
            is SecurityOutcome.Failure -> {
                trustAnchorProvider.setDemoAuthorityAnchor(null)
                loaded
            }
            is SecurityOutcome.Success -> {
                val anchor = loaded.value ?: return SecurityOutcome.Success(false)
                when (val setRes = trustAnchorProvider.setDemoAuthorityAnchor(anchor)) {
                    is SecurityOutcome.Failure -> {
                        trustAnchorProvider.setDemoAuthorityAnchor(null)
                        setRes
                    }
                    is SecurityOutcome.Success -> SecurityOutcome.Success(true)
                }
            }
        }
    }

    suspend fun restorePersistedDemoTrust(): SecurityOutcome<TrustStatusSnapshot> = mutex.withLock {
        if (!isDebugBuild) {
            trustAnchorProvider.setDemoAuthorityAnchor(null)
            return@withLock SecurityOutcome.Success(evaluateTrustStatusLocked())
        }
        when (val syncOutcome = restoreDemoAnchorSynchronouslyOnStartup()) {
            is SecurityOutcome.Failure -> syncOutcome
            is SecurityOutcome.Success -> SecurityOutcome.Success(evaluateTrustStatusLocked())
        }
    }

    suspend fun clearDemoTrust(): SecurityOutcome<Unit> = mutex.withLock {
        trustAnchorProvider.setDemoAuthorityAnchor(null)
        val clearAnchorOutcome = effectiveAnchorStore.clear()
        val removeKeyOutcome = recipientKeyStore.removeKey(DEMO_GATEWAY_RECIPIENT_KEY_ID)
        val deleteAuthority = signingKeyManager.deleteSigningKey(DEMO_AUTHORITY_SIGNING_HANDLE)
        val deleteAttest = signingKeyManager.deleteSigningKey(DEMO_GATEWAY_ATTESTATION_HANDLE)
        val deleteHpke = hpkeKeyManager.deleteRecipientKey(DEMO_GATEWAY_HPKE_HANDLE)
        when {
            clearAnchorOutcome is SecurityOutcome.Failure -> clearAnchorOutcome
            removeKeyOutcome is SecurityOutcome.Failure -> removeKeyOutcome
            deleteAuthority is SecurityOutcome.Failure -> deleteAuthority
            deleteAttest is SecurityOutcome.Failure -> deleteAttest
            deleteHpke is SecurityOutcome.Failure -> deleteHpke
            else -> SecurityOutcome.Success(Unit)
        }
    }

    suspend fun currentTrustStatus(): TrustStatusSnapshot = mutex.withLock {
        evaluateTrustStatusLocked()
    }

    private suspend fun evaluateTrustStatusLocked(): TrustStatusSnapshot {
        val stateOutcome = recipientKeyStore.readState()
        if (stateOutcome is SecurityOutcome.Failure) {
            return TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = false,
                activeRecipientKeyId = null,
                activeOrigin = null,
                localGatewayDecryptionReady = false,
                statusSummary = "Production fail-closed · Gateway key store unreadable",
            )
        }
        val state = (stateOutcome as SecurityOutcome.Success).value
        if (state == null || state.records.isEmpty()) {
            return TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = false,
                activeRecipientKeyId = null,
                activeOrigin = null,
                localGatewayDecryptionReady = false,
                statusSummary = "Production fail-closed · Gateway encryption key not provisioned",
            )
        }

        val now = currentTimeMillis()
        val activeRecord = state.activeKeyId?.let { activeId ->
            state.records.firstOrNull { it.keyId == activeId }
        } ?: state.records.first()

        val validOrigin = SecurityProvisioningGuard.requireAllowedOrigin(
            origin = activeRecord.origin,
            isDebugBuild = isDebugBuild,
            contextLabel = "Gateway key status",
        ) is SecurityOutcome.Success
        val isUnexpired = now >= 0L && activeRecord.expiresAtMillis > now && activeRecord.issuedAtMillis <= now + 5 * 60_000L

        if (!validOrigin || !isUnexpired) {
            return TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = false,
                activeRecipientKeyId = activeRecord.keyId,
                activeOrigin = activeRecord.origin,
                localGatewayDecryptionReady = false,
                statusSummary = "Production fail-closed · Provisioned gateway key expired or disallowed",
            )
        }

        return when (activeRecord.origin) {
            KeyProvisioningOrigin.PROVISIONED_PRODUCTION -> TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_PROVISIONED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = true,
                activeRecipientKeyId = activeRecord.keyId,
                activeOrigin = activeRecord.origin,
                localGatewayDecryptionReady = false,
                statusSummary = "Production provisioned · Key ${activeRecord.keyId}",
            )

            KeyProvisioningOrigin.DEBUG_TEST_ONLY -> {
                val hasMatchingPrivateKey = verifyLocalHpkePrivateKeyMatchesActivePublic(activeRecord)
                val roleLabel = if (hasMatchingPrivateKey) {
                    "LOCAL DEMO (Debug Only) · Gateway Key Owner (Can Decrypt) · Key ${activeRecord.keyId}"
                } else {
                    "LOCAL DEMO (Debug Only) · Shared Key Imported (Sender Only) · Key ${activeRecord.keyId}"
                }
                TrustStatusSnapshot(
                    mode = TrustConfigurationMode.LOCAL_DEMO_GENERATED,
                    isDebugBuild = isDebugBuild,
                    isEncryptionProvisioned = true,
                    activeRecipientKeyId = activeRecord.keyId,
                    activeOrigin = activeRecord.origin,
                    localGatewayDecryptionReady = hasMatchingPrivateKey,
                    statusSummary = roleLabel,
                )
            }

            KeyProvisioningOrigin.UNPROVISIONED -> TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = false,
                activeRecipientKeyId = null,
                activeOrigin = KeyProvisioningOrigin.UNPROVISIONED,
                localGatewayDecryptionReady = false,
                statusSummary = "Production fail-closed · Gateway encryption key not provisioned",
            )
        }
    }

    private suspend fun verifyLocalHpkePrivateKeyMatchesActivePublic(
        activeRecord: PersistedRecipientKeyRecord,
    ): Boolean {
        if (!isDebugBuild) return false
        val handle = DecryptionKeyHandle(
            alias = DEMO_GATEWAY_HPKE_HANDLE.alias,
            keyId = KeyId(activeRecord.keyId),
        )
        val descOutcome = try {
            hpkeKeyManager.getRecipientKeyDescriptor(handle)
        } catch (_: Exception) {
            return false
        }
        val descriptor = (descOutcome as? SecurityOutcome.Success)?.value ?: return false
        val localPubBytes = descriptor.publicKey?.toByteArray() ?: return false
        return MessageDigest.isEqual(localPubBytes, activeRecord.recipientPublicKeyBytes)
    }

    private fun rollbackStoreAfterImportFailure(
        previousMemoryAnchor: ProvisionedAuthorityTrustAnchor?,
        previousKeyState: FileProvisionedRecipientKeyStore.StoredState?,
        targetKeyId: String,
    ) {
        trustAnchorProvider.setDemoAuthorityAnchor(previousMemoryAnchor)
        val previousRecord = previousKeyState?.records?.firstOrNull { it.keyId == targetKeyId }
        if (previousRecord == null) {
            recipientKeyStore.removeKey(KeyId(targetKeyId))
        } else {
            val wasActive = previousKeyState.activeKeyId == targetKeyId
            recipientKeyStore.upsertRecord(previousRecord, makeActive = wasActive)
        }
    }

    private fun hasProductionKeys(state: FileProvisionedRecipientKeyStore.StoredState?): Boolean =
        state?.records?.any { it.origin == KeyProvisioningOrigin.PROVISIONED_PRODUCTION } == true

    private fun unsupportedReleaseBuildFailure(): SecurityOutcome.Failure = SecurityOutcome.Failure(
        CryptographicOperationFailure(
            code = SecurityFailureCode.UNSUPPORTED_OPERATION,
            safeMessage = "Local demo key provisioning is disabled in non-debug builds",
        ),
    )

    companion object {
        val DEMO_AUTHORITY_KEY_ID: KeyId = KeyId("demo-local-authority-v1")
        val DEMO_AUTHORITY_SIGNING_HANDLE: SigningKeyHandle =
            SigningKeyHandle(KeyAlias("resqnet.demo.authority.ed25519"))

        val DEMO_GATEWAY_RECIPIENT_KEY_ID: KeyId = KeyId("demo-local-gw-key-v1")
        val DEMO_GATEWAY_HPKE_HANDLE: DecryptionKeyHandle =
            DecryptionKeyHandle(
                alias = KeyAlias("resqnet.demo.gateway.hpke"),
                keyId = DEMO_GATEWAY_RECIPIENT_KEY_ID,
            )

        const val DEMO_GATEWAY_ID: String = "demo-local-gateway"
        val DEMO_GATEWAY_ATTESTATION_HANDLE: SigningKeyHandle =
            SigningKeyHandle(KeyAlias("resqnet.demo.gateway.attest.ed25519"))

        private const val DEMO_KEY_VALIDITY_MILLIS: Long = 30L * 24L * 3600_000L
    }
}
