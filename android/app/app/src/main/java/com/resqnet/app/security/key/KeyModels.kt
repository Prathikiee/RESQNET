package com.resqnet.app.security.key

/**
 * Enforces separation between asymmetric signing keys and payload encryption keys.
 */
enum class KeyRole {
    SIGNING,
    ENCRYPTION,
}

/**
 * Captures the storage and hardware-backing tier for a device-local cryptographic key across Android API 26+.
 */
enum class KeyProtectionLevel {
    HARDWARE_STRONGBOX,
    HARDWARE_TEE,
    KEYSTORE_WRAPPED_SOFTWARE,
    EPHEMERAL_IN_MEMORY,
}

/**
 * Non-blank local key identifier used to reference keys inside protected device storage.
 * Callers must never encode PII or secret key bytes into an alias.
 */
data class KeyAlias(val value: String) {
    init {
        require(value.isNotBlank()) { "KeyAlias must not be blank" }
    }
}

/**
 * Non-blank identifier for a recipient/gateway encryption key reference.
 * Callers must never encode PII or secret key bytes into a key identifier.
 */
data class KeyId(val value: String) {
    init {
        require(value.isNotBlank()) { "KeyId must not be blank" }
    }
}

/**
 * Strongly typed handle for device signing keys so signing operations cannot
 * accidentally accept encryption or wrapping key handles.
 */
class SigningKeyHandle(
    val alias: KeyAlias,
    val role: KeyRole = KeyRole.SIGNING,
) {
    init {
        require(role == KeyRole.SIGNING) {
            "SigningKeyHandle must have KeyRole.SIGNING, got $role"
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is SigningKeyHandle && alias == other.alias && role == other.role)

    override fun hashCode(): Int = 31 * alias.hashCode() + role.hashCode()

    override fun toString(): String = "SigningKeyHandle(alias=$alias, role=$role)"
}

/**
 * Strongly typed handle for local decryption keys so decryption operations cannot
 * accidentally accept signing key handles.
 */
class DecryptionKeyHandle(
    val alias: KeyAlias,
    val keyId: KeyId? = null,
    val role: KeyRole = KeyRole.ENCRYPTION,
) {
    init {
        require(role == KeyRole.ENCRYPTION) {
            "DecryptionKeyHandle must have KeyRole.ENCRYPTION, got $role"
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is DecryptionKeyHandle &&
                alias == other.alias &&
                keyId == other.keyId &&
                role == other.role
            )

    override fun hashCode(): Int {
        var result = alias.hashCode()
        result = 31 * result + (keyId?.hashCode() ?: 0)
        result = 31 * result + role.hashCode()
        return result
    }

    override fun toString(): String = "DecryptionKeyHandle(alias=$alias, keyId=$keyId, role=$role)"
}

/**
 * Strongly typed handle for device-local wrapping keys used to protect wrapped software keys at rest.
 */
class WrappingKeyHandle(
    val alias: KeyAlias,
    val role: KeyRole = KeyRole.ENCRYPTION,
) {
    init {
        require(role == KeyRole.ENCRYPTION) {
            "WrappingKeyHandle must have KeyRole.ENCRYPTION, got $role"
        }
    }

    override fun equals(other: Any?): Boolean =
        this === other || (other is WrappingKeyHandle && alias == other.alias && role == other.role)

    override fun hashCode(): Int = 31 * alias.hashCode() + role.hashCode()

    override fun toString(): String = "WrappingKeyHandle(alias=$alias, role=$role)"
}

/**
 * Immutable public key material dedicated strictly to signature verification.
 */
class SigningPublicKey(bytes: ByteArray) {
    private val encoded: ByteArray = bytes.copyOf()

    val sizeBytes: Int
        get() = encoded.size

    init {
        require(encoded.isNotEmpty()) { "SigningPublicKey bytes must not be empty" }
    }

    fun toByteArray(): ByteArray = encoded.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (other is SigningPublicKey && encoded.contentEquals(other.encoded))

    override fun hashCode(): Int = encoded.contentHashCode()

    override fun toString(): String = "SigningPublicKey(sizeBytes=${encoded.size})"
}

/**
 * Immutable public key material dedicated strictly to payload encryption.
 * Kept distinct from [SigningPublicKey] to prevent cross-role key misuse.
 */
class EncryptionPublicKey(bytes: ByteArray) {
    private val encoded: ByteArray = bytes.copyOf()

    val sizeBytes: Int
        get() = encoded.size

    init {
        require(encoded.isNotEmpty()) { "EncryptionPublicKey bytes must not be empty" }
    }

    fun toByteArray(): ByteArray = encoded.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (other is EncryptionPublicKey && encoded.contentEquals(other.encoded))

    override fun hashCode(): Int = encoded.contentHashCode()

    override fun toString(): String = "EncryptionPublicKey(sizeBytes=${encoded.size})"
}

/**
 * Non-secret descriptor for a device-managed signing key pair.
 */
data class SigningKeyDescriptor(
    val handle: SigningKeyHandle,
    val publicKey: SigningPublicKey,
    val protectionLevel: KeyProtectionLevel,
    val isHardwareBacked: Boolean,
    val role: KeyRole = KeyRole.SIGNING,
) {
    val alias: KeyAlias
        get() = handle.alias

    init {
        require(role == KeyRole.SIGNING) {
            "SigningKeyDescriptor must have KeyRole.SIGNING, got $role"
        }
    }
}

/**
 * Non-secret descriptor for a remote recipient/gateway public encryption key.
 * Kept separate from device-local private-key protection metadata.
 */
data class RecipientEncryptionKeyDescriptor(
    val keyId: KeyId,
    val publicKey: EncryptionPublicKey,
    val role: KeyRole = KeyRole.ENCRYPTION,
) {
    init {
        require(role == KeyRole.ENCRYPTION) {
            "RecipientEncryptionKeyDescriptor must have KeyRole.ENCRYPTION, got $role"
        }
    }
}

/**
 * Non-secret descriptor for a device-local encryption or decryption key protected on the device.
 */
data class LocalEncryptionKeyDescriptor(
    val handle: DecryptionKeyHandle,
    val protectionLevel: KeyProtectionLevel,
    val isHardwareBacked: Boolean,
    val publicKey: EncryptionPublicKey? = null,
    val role: KeyRole = KeyRole.ENCRYPTION,
) {
    init {
        require(role == KeyRole.ENCRYPTION) {
            "LocalEncryptionKeyDescriptor must have KeyRole.ENCRYPTION, got $role"
        }
    }
}

/**
 * Encrypted/wrapped key material persisted at rest (for example, an API 26-32 software
 * signing key wrapped by a hardware-backed Android Keystore master key).
 */
class ProtectedKeyBlob(
    ciphertext: ByteArray,
    metadata: ByteArray = ByteArray(0),
) {
    private val encodedCiphertext: ByteArray = ciphertext.copyOf()
    private val encodedMetadata: ByteArray = metadata.copyOf()

    val ciphertextSizeBytes: Int
        get() = encodedCiphertext.size

    init {
        require(encodedCiphertext.isNotEmpty()) { "ProtectedKeyBlob ciphertext must not be empty" }
    }

    fun toCiphertextByteArray(): ByteArray = encodedCiphertext.copyOf()

    fun toMetadataByteArray(): ByteArray = encodedMetadata.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is ProtectedKeyBlob &&
                encodedCiphertext.contentEquals(other.encodedCiphertext) &&
                encodedMetadata.contentEquals(other.encodedMetadata)
            )

    override fun hashCode(): Int =
        31 * encodedCiphertext.contentHashCode() + encodedMetadata.contentHashCode()

    override fun toString(): String =
        "ProtectedKeyBlob(ciphertextBytes=${encodedCiphertext.size}, metadataBytes=${encodedMetadata.size})"
}

/**
 * Wipeable, non-data-class holder for unwrapped secret key material in memory.
 *
 * Implements [AutoCloseable] for deterministic scoped cleanup (`use { ... }`) and performs
 * best-effort zeroization of its owned backing array when [wipe] or [close] is called.
 *
 * JVM limitation: zeroizing this holder's internal [ByteArray] clears only the buffer owned by
 * this instance; it cannot guarantee erasure of prior caller arrays, JIT/GC heap copies, or
 * native buffers created outside this holder.
 */
class SecretKeyMaterial private constructor(
    private val buffer: ByteArray,
) : AutoCloseable {
    private val lock = Any()

    @Volatile
    private var closed: Boolean = false

    val isClosed: Boolean
        get() = closed

    val sizeBytes: Int
        get() = synchronized(lock) {
            checkNotClosed()
            buffer.size
        }

    init {
        require(buffer.isNotEmpty()) { "SecretKeyMaterial must not be empty" }
    }

    /**
     * Grants scoped access to the owned buffer while holding no extra copy.
     * Callers must not retain the provided [ByteArray] reference outside [block].
     */
    inline fun <R> useBytes(block: (ByteArray) -> R): R {
        val owned = borrowBufferForScopedUse()
        return block(owned)
    }

    /**
     * Returns a defensive copy when an external API requires an independent [ByteArray].
     * Prefer [useBytes] where possible to avoid unnecessary heap copies of secret material.
     */
    fun copyBytes(): ByteArray = synchronized(lock) {
        checkNotClosed()
        buffer.copyOf()
    }

    @PublishedApi
    internal fun borrowBufferForScopedUse(): ByteArray = synchronized(lock) {
        checkNotClosed()
        buffer
    }

    /**
     * Performs best-effort zeroization of the owned buffer and marks this holder closed.
     */
    fun wipe() {
        synchronized(lock) {
            if (!closed) {
                closed = true
                buffer.fill(0)
            }
        }
    }

    override fun close() {
        wipe()
    }

    private fun checkNotClosed() {
        check(!closed) { "SecretKeyMaterial has already been closed and wiped" }
    }

    override fun toString(): String =
        if (closed) {
            "SecretKeyMaterial(closed=true)"
        } else {
            "SecretKeyMaterial(closed=false, sizeBytes=${buffer.size})"
        }

    companion object {
        /**
         * Creates a [SecretKeyMaterial] owning a defensive copy of [bytes].
         */
        fun fromCopy(bytes: ByteArray): SecretKeyMaterial = SecretKeyMaterial(bytes.copyOf())

        /**
         * Transfers ownership of [bytes] without allocating an extra heap copy.
         * Callers must not retain or mutate [bytes] after calling this factory.
         */
        fun takeOwnership(bytes: ByteArray): SecretKeyMaterial = SecretKeyMaterial(bytes)
    }
}
