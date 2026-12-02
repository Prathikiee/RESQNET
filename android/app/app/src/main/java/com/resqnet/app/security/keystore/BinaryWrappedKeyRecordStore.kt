package com.resqnet.app.security.keystore

import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.File
import java.io.FileOutputStream
import java.io.IOException
import java.nio.charset.StandardCharsets
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
import java.security.MessageDigest

/**
 * Parameterized internal atomic file store shared by wrapped signing (`RQSK` / `.key`) and
 * wrapped HPKE (`RQHK` / `.hpke`) key records without changing on-disk binary compatibility.
 */
internal class BinaryWrappedKeyRecordStore<R>(
    private val directory: File,
    magicBytes: ByteArray,
    private val fileExtension: String,
    private val recordLabel: String,
    private val keyRole: KeyRole,
    private val publicKeyValidator: (ByteArray) -> Boolean,
    private val extractFields: (R) -> Pair<ByteArray, ProtectedKeyBlob>,
    private val assembleRecord: (ByteArray, ProtectedKeyBlob) -> R,
) {
    private val expectedMagic: ByteArray = magicBytes.copyOf()
    private val fileLock = Any()

    fun contains(alias: KeyAlias): SecurityOutcome<Boolean> = synchronized(fileLock) {
        return try {
            val file = recordFileFor(alias)
            SecurityOutcome.Success(file.exists() && file.isFile)
        } catch (_: SecurityException) {
            storageFailure(alias, "Unable to inspect wrapped $recordLabel key storage")
        }
    }

    fun get(alias: KeyAlias): SecurityOutcome<R?> = synchronized(fileLock) {
        val file = recordFileFor(alias)
        return try {
            if (!file.exists()) {
                return SecurityOutcome.Success(null)
            }
            if (!file.isFile) {
                return storageFailure(alias, "Wrapped $recordLabel key storage entry is invalid")
            }
            decodeRecord(alias, file.readBytes())
        } catch (_: IOException) {
            storageFailure(alias, "Failed to read wrapped $recordLabel key record")
        } catch (_: SecurityException) {
            storageFailure(alias, "Access denied reading wrapped $recordLabel key record")
        }
    }

    fun put(alias: KeyAlias, record: R): SecurityOutcome<Unit> = synchronized(fileLock) {
        return try {
            if (!directory.exists() && !directory.mkdirs() && !directory.isDirectory) {
                return storageFailure(alias, "Unable to initialize wrapped $recordLabel key storage directory")
            }
            val encoded = encodeRecord(record)
            val target = recordFileFor(alias)
            val tempFile = File.createTempFile(aliasDigestHex(alias), ".tmp", directory)
            try {
                FileOutputStream(tempFile).use { stream ->
                    stream.write(encoded)
                    stream.flush()
                    stream.fd.sync()
                }
                moveAtomically(tempFile, target)
            } finally {
                if (tempFile.exists()) {
                    tempFile.delete()
                }
            }
            SecurityOutcome.Success(Unit)
        } catch (_: IOException) {
            storageFailure(alias, "Failed to persist wrapped $recordLabel key record")
        } catch (_: SecurityException) {
            storageFailure(alias, "Access denied persisting wrapped $recordLabel key record")
        } catch (_: IllegalArgumentException) {
            storageFailure(alias, "Invalid wrapped $recordLabel key record")
        }
    }

    fun delete(alias: KeyAlias): SecurityOutcome<Unit> = synchronized(fileLock) {
        return try {
            val target = recordFileFor(alias)
            if (target.exists() && !target.delete()) {
                return storageFailure(alias, "Failed to delete wrapped $recordLabel key record")
            }
            SecurityOutcome.Success(Unit)
        } catch (_: SecurityException) {
            storageFailure(alias, "Access denied deleting wrapped $recordLabel key record")
        }
    }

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

    private fun recordFileFor(alias: KeyAlias): File = File(directory, "${aliasDigestHex(alias)}$fileExtension")

    private fun encodeRecord(record: R): ByteArray {
        val (publicKeyBytes, protectedBlob) = extractFields(record)
        require(publicKeyBytes.size == EXPECTED_PUBLIC_KEY_BYTES && publicKeyValidator(publicKeyBytes)) {
            "Wrapped $recordLabel key record requires a valid 32-byte public key"
        }
        val ciphertext = protectedBlob.toCiphertextByteArray()
        val metadata = protectedBlob.toMetadataByteArray()
        require(ciphertext.size <= MAX_FIELD_BYTES && metadata.size <= MAX_FIELD_BYTES) {
            "Wrapped $recordLabel key record exceeds maximum permitted blob size"
        }
        val buffer = ByteArrayOutputStream()
        DataOutputStream(buffer).use { out ->
            out.write(expectedMagic)
            out.writeByte(FORMAT_VERSION.toInt())
            out.writeInt(publicKeyBytes.size)
            out.write(publicKeyBytes)
            out.writeInt(ciphertext.size)
            out.write(ciphertext)
            out.writeInt(metadata.size)
            out.write(metadata)
            out.flush()
        }
        return buffer.toByteArray()
    }

    private fun decodeRecord(alias: KeyAlias, encoded: ByteArray): SecurityOutcome<R> {
        if (encoded.size > MAX_RECORD_BYTES) {
            return storageFailure(alias, "Corrupted wrapped $recordLabel key record: exceeds maximum size")
        }
        return try {
            DataInputStream(ByteArrayInputStream(encoded)).use { input ->
                val magic = ByteArray(expectedMagic.size)
                input.readFully(magic)
                if (!magic.contentEquals(expectedMagic)) {
                    return storageFailure(alias, "Corrupted wrapped $recordLabel key record: unrecognized header")
                }
                val version = input.readByte()
                if (version != FORMAT_VERSION) {
                    return storageFailure(alias, "Unsupported wrapped $recordLabel key record version")
                }
                val pubLen = input.readInt()
                if (pubLen != EXPECTED_PUBLIC_KEY_BYTES) {
                    return storageFailure(alias, "Corrupted wrapped $recordLabel key record: invalid public key length")
                }
                val pubBytes = ByteArray(pubLen)
                input.readFully(pubBytes)
                if (!publicKeyValidator(pubBytes)) {
                    return storageFailure(alias, "Corrupted wrapped $recordLabel key record: invalid public key")
                }

                val ciphertextLen = input.readInt()
                if (ciphertextLen <= 0 || ciphertextLen > MAX_FIELD_BYTES) {
                    return storageFailure(alias, "Corrupted wrapped $recordLabel key record: invalid ciphertext length")
                }
                val ciphertextBytes = ByteArray(ciphertextLen)
                input.readFully(ciphertextBytes)

                val metadataLen = input.readInt()
                if (metadataLen <= 0 || metadataLen > MAX_FIELD_BYTES) {
                    return storageFailure(alias, "Corrupted wrapped $recordLabel key record: invalid metadata length")
                }
                val metadataBytes = ByteArray(metadataLen)
                input.readFully(metadataBytes)

                if (input.read() != -1) {
                    return storageFailure(alias, "Corrupted wrapped $recordLabel key record: trailing bytes")
                }

                SecurityOutcome.Success(
                    assembleRecord(
                        pubBytes,
                        ProtectedKeyBlob(ciphertext = ciphertextBytes, metadata = metadataBytes),
                    ),
                )
            }
        } catch (_: EOFException) {
            storageFailure(alias, "Corrupted wrapped $recordLabel key record: truncated data")
        } catch (_: IOException) {
            storageFailure(alias, "Corrupted wrapped $recordLabel key record")
        } catch (_: IllegalArgumentException) {
            storageFailure(alias, "Corrupted wrapped $recordLabel key record fields")
        }
    }

    private fun storageFailure(alias: KeyAlias, message: String): SecurityOutcome.Failure =
        SecurityOutcome.Failure(
            KeyManagementFailure(
                code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                safeMessage = message,
                keyAlias = alias,
                keyRole = keyRole,
            ),
        )

    companion object {
        private const val FORMAT_VERSION: Byte = 1
        private const val EXPECTED_PUBLIC_KEY_BYTES: Int = 32
        private const val MAX_FIELD_BYTES: Int = 65_536
        private const val MAX_RECORD_BYTES: Int = 131_072

        fun aliasDigestHex(alias: KeyAlias): String {
            val digest = MessageDigest.getInstance("SHA-256")
                .digest(alias.value.toByteArray(StandardCharsets.UTF_8))
            return digest.joinToString(separator = "") { "%02x".format(it) }
        }
    }
}
