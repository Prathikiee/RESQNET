package com.resqnet.app.security.keystore

import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.EncryptionPublicKey
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import java.io.File
import java.util.concurrent.ConcurrentHashMap

/**
 * Non-plaintext persisted record for a recipient's X25519 HPKE key pair.
 * Private keyset material is stored exclusively inside [protectedPrivateKeyset] encrypted via
 * [com.resqnet.app.security.key.KeyProtectionProvider].
 */
data class WrappedHpkeKeyRecord(
    val publicKey: EncryptionPublicKey,
    val protectedPrivateKeyset: ProtectedKeyBlob,
)

interface HpkeKeyRecordStore {
    fun contains(alias: KeyAlias): SecurityOutcome<Boolean>

    fun get(alias: KeyAlias): SecurityOutcome<WrappedHpkeKeyRecord?>

    fun put(alias: KeyAlias, record: WrappedHpkeKeyRecord): SecurityOutcome<Unit>

    fun delete(alias: KeyAlias): SecurityOutcome<Unit>
}

class InMemoryHpkeKeyRecordStore : HpkeKeyRecordStore {
    private val records = ConcurrentHashMap<String, WrappedHpkeKeyRecord>()

    override fun contains(alias: KeyAlias): SecurityOutcome<Boolean> =
        SecurityOutcome.Success(records.containsKey(alias.value))

    override fun get(alias: KeyAlias): SecurityOutcome<WrappedHpkeKeyRecord?> =
        SecurityOutcome.Success(records[alias.value])

    override fun put(alias: KeyAlias, record: WrappedHpkeKeyRecord): SecurityOutcome<Unit> {
        records[alias.value] = record
        return SecurityOutcome.Success(Unit)
    }

    override fun delete(alias: KeyAlias): SecurityOutcome<Unit> {
        records.remove(alias.value)
        return SecurityOutcome.Success(Unit)
    }
}

/**
 * Atomic app-private file store under `filesDir/resqnet_security/hpke_keys`, excluded from
 * cloud backup and device transfer via backup rules.
 */
class FileHpkeKeyRecordStore(
    directory: File,
) : HpkeKeyRecordStore {

    private val delegate = BinaryWrappedKeyRecordStore(
        directory = directory,
        magicBytes = MAGIC_BYTES,
        fileExtension = ".hpke",
        recordLabel = "HPKE",
        keyRole = KeyRole.ENCRYPTION,
        publicKeyValidator = TinkHpkeSupport::isValidX25519PublicKeyBytes,
        extractFields = { record: WrappedHpkeKeyRecord ->
            record.publicKey.toByteArray() to record.protectedPrivateKeyset
        },
        assembleRecord = { pubBytes, blob ->
            WrappedHpkeKeyRecord(
                publicKey = EncryptionPublicKey(pubBytes),
                protectedPrivateKeyset = blob,
            )
        },
    )

    override fun contains(alias: KeyAlias): SecurityOutcome<Boolean> = delegate.contains(alias)

    override fun get(alias: KeyAlias): SecurityOutcome<WrappedHpkeKeyRecord?> = delegate.get(alias)

    override fun put(alias: KeyAlias, record: WrappedHpkeKeyRecord): SecurityOutcome<Unit> =
        delegate.put(alias, record)

    override fun delete(alias: KeyAlias): SecurityOutcome<Unit> = delegate.delete(alias)

    companion object {
        const val DEFAULT_SUBDIRECTORY: String = "resqnet_security/hpke_keys"
        private val MAGIC_BYTES: ByteArray = byteArrayOf(0x52, 0x51, 0x48, 0x4B) // "RQHK"

        internal fun aliasDigestHex(alias: KeyAlias): String =
            BinaryWrappedKeyRecordStore.aliasDigestHex(alias)
    }
}
