package com.resqnet.app.security.keystore

import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SigningPublicKey
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Persisted non-plaintext representation of a wrapped software Ed25519 signing key pair.
 * Never holds raw private seed bytes; [protectedPrivateSeed] is AES-256-GCM wrapped under
 * Android Keystore via [com.resqnet.app.security.key.KeyProtectionProvider].
 */
data class WrappedSigningKeyRecord(
    val publicKey: SigningPublicKey,
    val protectedPrivateSeed: ProtectedKeyBlob,
)

/**
 * Abstraction for app-private storage of [WrappedSigningKeyRecord] entries.
 */
interface SigningKeyRecordStore {
    fun contains(alias: KeyAlias): SecurityOutcome<Boolean>

    fun get(alias: KeyAlias): SecurityOutcome<WrappedSigningKeyRecord?>

    fun put(alias: KeyAlias, record: WrappedSigningKeyRecord): SecurityOutcome<Unit>

    fun delete(alias: KeyAlias): SecurityOutcome<Unit>
}

/**
 * In-memory implementation for host JVM unit tests.
 */
class InMemorySigningKeyRecordStore : SigningKeyRecordStore {
    private val records = ConcurrentHashMap<String, WrappedSigningKeyRecord>()

    override fun contains(alias: KeyAlias): SecurityOutcome<Boolean> =
        SecurityOutcome.Success(records.containsKey(alias.value))

    override fun get(alias: KeyAlias): SecurityOutcome<WrappedSigningKeyRecord?> =
        SecurityOutcome.Success(records[alias.value])

    override fun put(alias: KeyAlias, record: WrappedSigningKeyRecord): SecurityOutcome<Unit> {
        records[alias.value] = record
        return SecurityOutcome.Success(Unit)
    }

    override fun delete(alias: KeyAlias): SecurityOutcome<Unit> {
        records.remove(alias.value)
        return SecurityOutcome.Success(Unit)
    }
}

/**
 * Atomic file-backed [SigningKeyRecordStore] intended for `filesDir/resqnet_security/signing_keys`,
 * which is explicitly excluded from cloud backup and device transfer rules.
 */
class FileSigningKeyRecordStore(
    directory: File,
) : SigningKeyRecordStore {

    private val delegate = BinaryWrappedKeyRecordStore(
        directory = directory,
        magicBytes = MAGIC_BYTES,
        fileExtension = ".key",
        recordLabel = "signing",
        keyRole = KeyRole.SIGNING,
        publicKeyValidator = { bytes -> bytes.size == Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES },
        extractFields = { record: WrappedSigningKeyRecord ->
            record.publicKey.toByteArray() to record.protectedPrivateSeed
        },
        assembleRecord = { pubBytes, blob ->
            WrappedSigningKeyRecord(
                publicKey = SigningPublicKey(pubBytes),
                protectedPrivateSeed = blob,
            )
        },
    )

    override fun contains(alias: KeyAlias): SecurityOutcome<Boolean> = delegate.contains(alias)

    override fun get(alias: KeyAlias): SecurityOutcome<WrappedSigningKeyRecord?> = delegate.get(alias)

    override fun put(alias: KeyAlias, record: WrappedSigningKeyRecord): SecurityOutcome<Unit> =
        delegate.put(alias, record)

    override fun delete(alias: KeyAlias): SecurityOutcome<Unit> = delegate.delete(alias)

    companion object {
        const val DEFAULT_SUBDIRECTORY: String = "resqnet_security/signing_keys"
        private val MAGIC_BYTES: ByteArray = byteArrayOf(0x52, 0x51, 0x53, 0x4B) // "RQSK"

        internal fun aliasDigestHex(alias: KeyAlias): String =
            BinaryWrappedKeyRecordStore.aliasDigestHex(alias)
    }
}
