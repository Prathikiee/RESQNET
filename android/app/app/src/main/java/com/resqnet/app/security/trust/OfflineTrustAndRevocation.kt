package com.resqnet.app.security.trust

import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.SignatureVerifier
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.SigningPublicKey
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

/**
 * Trust-anchor resolver supplying offline emergency authority Ed25519 public keys (`DEC-01`).
 */
fun interface OfflineAuthorityTrustAnchorProvider {
    suspend fun resolveAuthorityPublicKey(authorityKeyId: KeyId): SigningPublicKey?
}

/**
 * Fail-closed default used until `DEC-01` provisions real agency authority public keys.
 */
class UnprovisionedAuthorityTrustAnchorProvider : OfflineAuthorityTrustAnchorProvider {
    override suspend fun resolveAuthorityPublicKey(authorityKeyId: KeyId): SigningPublicKey? = null
}

/**
 * Canonical `RESQNET-CRED-V1` offline responder credential claims bound to a responder Ed25519 key.
 */
data class OfflineResponderCredentialClaims(
    val authorityKeyId: KeyId,
    val subjectPublicKey: SigningPublicKey,
    val serialNumber: Long,
    val keyEpoch: Int,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
    val permittedOperations: Set<SecurityOperation>,
)

/**
 * Codec and authority verifier for offline responder credentials (`RESQNET-CRED-V1`).
 * Never grants responder privileges without a valid authority signature, matching sender key,
 * active validity window, and permitted operation claim.
 */
object AuthorityResponderCredentialCodec {
    const val CREDENTIAL_VERSION_V1: Int = 1
    private val DOMAIN_TAG: ByteArray = "RESQNET-CRED-V1".toByteArray(Charsets.US_ASCII)
    private const val MAX_CREDENTIAL_BYTES: Int = 8192
    private const val MAX_AUTHORITY_ID_BYTES: Int = 256
    private const val OP_SEND_SOS_BIT: Int = 0x01
    private const val OP_RESPONDER_ONLY_BIT: Int = 0x02

    fun encodeCredentialBody(claims: OfflineResponderCredentialClaims): SecurityOutcome<ByteArray> {
        val idBytes = claims.authorityKeyId.value.toByteArray(Charsets.UTF_8)
        if (idBytes.isEmpty() || idBytes.size > MAX_AUTHORITY_ID_BYTES || claims.authorityKeyId.value.isBlank()) {
            return invalidInput("Invalid authorityKeyId in responder credential")
        }
        val subjectBytes = claims.subjectPublicKey.toByteArray()
        if (subjectBytes.size != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
            return invalidInput("Responder credential subjectPublicKey must be 32 bytes")
        }
        if (claims.keyEpoch < 0 || claims.issuedAtMillis < 0L || claims.expiresAtMillis <= claims.issuedAtMillis) {
            return invalidInput("Responder credential epoch or validity timestamps are invalid")
        }
        var mask = 0
        if (SecurityOperation.SEND_SOS in claims.permittedOperations) mask = mask or OP_SEND_SOS_BIT
        if (SecurityOperation.RESPONDER_ONLY_OPERATION in claims.permittedOperations) mask = mask or OP_RESPONDER_ONLY_BIT

        val buffer = ByteArrayOutputStream(128)
        DataOutputStream(buffer).use { out ->
            out.write(DOMAIN_TAG)
            out.writeShort(CREDENTIAL_VERSION_V1)
            out.writeShort(idBytes.size)
            out.write(idBytes)
            out.writeShort(subjectBytes.size)
            out.write(subjectBytes)
            out.writeLong(claims.serialNumber)
            out.writeInt(claims.keyEpoch)
            out.writeLong(claims.issuedAtMillis)
            out.writeLong(claims.expiresAtMillis)
            out.writeByte(mask)
            out.flush()
        }
        return SecurityOutcome.Success(buffer.toByteArray())
    }

    fun encodeSignedCredential(
        claims: OfflineResponderCredentialClaims,
        authoritySignature: SignatureBytes,
    ): SecurityOutcome<ByteArray> {
        val sigBytes = authoritySignature.toByteArray()
        if (sigBytes.size != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
            return invalidInput("Authority signature must be 64 bytes")
        }
        val body = when (val encodedBody = encodeCredentialBody(claims)) {
            is SecurityOutcome.Failure -> return encodedBody
            is SecurityOutcome.Success -> encodedBody.value
        }
        val result = ByteArray(body.size + sigBytes.size)
        body.copyInto(result, destinationOffset = 0)
        sigBytes.copyInto(result, destinationOffset = body.size)
        return SecurityOutcome.Success(result)
    }

    fun decodeSignedCredential(
        rawEvidence: ByteArray,
    ): SecurityOutcome<Pair<OfflineResponderCredentialClaims, ByteArray>> {
        if (rawEvidence.size < DOMAIN_TAG.size + 2 || rawEvidence.size > MAX_CREDENTIAL_BYTES) {
            return invalidInput("Offline responder credential length is invalid")
        }
        val bodySize = rawEvidence.size - Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES
        if (bodySize <= DOMAIN_TAG.size) {
            return invalidInput("Offline responder credential is truncated")
        }
        val bodyBytes = rawEvidence.copyOfRange(0, bodySize)
        val sigBytes = rawEvidence.copyOfRange(bodySize, rawEvidence.size)

        return try {
            DataInputStream(ByteArrayInputStream(bodyBytes)).use { input ->
                val tag = ByteArray(DOMAIN_TAG.size).also { input.readFully(it) }
                if (!tag.contentEquals(DOMAIN_TAG)) {
                    return invalidInput("Unrecognized responder credential domain tag")
                }
                val version = input.readUnsignedShort()
                if (version != CREDENTIAL_VERSION_V1) {
                    return invalidInput("Unsupported responder credential version=$version")
                }
                val idLen = input.readUnsignedShort()
                if (idLen <= 0 || idLen > MAX_AUTHORITY_ID_BYTES) {
                    return invalidInput("Invalid authority_key_id length")
                }
                val idBytes = ByteArray(idLen).also { input.readFully(it) }
                val authorityIdStr = decodeStrictUtf8(idBytes)
                    ?: return invalidInput("Invalid UTF-8 authority_key_id")
                if (authorityIdStr.isBlank() || authorityIdStr.trim() != authorityIdStr) {
                    return invalidInput("Malformed authority_key_id")
                }

                val keyLen = input.readUnsignedShort()
                if (keyLen != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
                    return invalidInput("Expected 32-byte subject public key in credential")
                }
                val subjectPubBytes = ByteArray(keyLen).also { input.readFully(it) }

                val serialNumber = input.readLong()
                val keyEpoch = input.readInt()
                val issuedAt = input.readLong()
                val expiresAt = input.readLong()
                if (keyEpoch < 0 || issuedAt < 0L || expiresAt <= issuedAt) {
                    return invalidInput("Invalid responder credential epoch or validity window")
                }

                val opMask = input.readUnsignedByte()
                if ((opMask and (OP_SEND_SOS_BIT or OP_RESPONDER_ONLY_BIT).inv()) != 0) {
                    return invalidInput("Unsupported operation bitmask in responder credential")
                }
                if (input.read() != -1) {
                    return invalidInput("Unexpected trailing bytes in responder credential body")
                }

                val ops = buildSet {
                    if ((opMask and OP_SEND_SOS_BIT) != 0) add(SecurityOperation.SEND_SOS)
                    if ((opMask and OP_RESPONDER_ONLY_BIT) != 0) add(SecurityOperation.RESPONDER_ONLY_OPERATION)
                }

                SecurityOutcome.Success(
                    OfflineResponderCredentialClaims(
                        authorityKeyId = KeyId(authorityIdStr),
                        subjectPublicKey = SigningPublicKey(subjectPubBytes),
                        serialNumber = serialNumber,
                        keyEpoch = keyEpoch,
                        issuedAtMillis = issuedAt,
                        expiresAtMillis = expiresAt,
                        permittedOperations = ops,
                    ) to (bodyBytes + sigBytes),
                )
            }
        } catch (_: EOFException) {
            invalidInput("Truncated offline responder credential")
        } catch (_: IOException) {
            invalidInput("Malformed offline responder credential stream")
        }
    }

    private fun decodeStrictUtf8(bytes: ByteArray): String? = try {
        Charsets.UTF_8
            .newDecoder()
            .onMalformedInput(CodingErrorAction.REPORT)
            .onUnmappableCharacter(CodingErrorAction.REPORT)
            .decode(ByteBuffer.wrap(bytes))
            .toString()
    } catch (_: CharacterCodingException) {
        null
    }

    private fun invalidInput(message: String): SecurityOutcome.Failure = SecurityOutcome.Failure(
        AuthenticationFailure(
            code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            safeMessage = message,
        ),
    )
}

/**
 * Offline Ed25519 authority-credential validator enforcing signature verification against a
 * locally provisioned authority trust anchor (`OfflineAuthorityTrustAnchorProvider`), exact sender
 * public-key binding, validity window & expiry checks, and explicit operation authorization.
 */
class AuthoritySignedResponderCredentialValidator(
    private val trustAnchorProvider: OfflineAuthorityTrustAnchorProvider,
    private val signatureVerifier: SignatureVerifier,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
    private val maxNotBeforeSkewMillis: Long = 5 * 60_000L,
) : ResponderCredentialValidator {

    init {
        require(maxNotBeforeSkewMillis >= 0L) { "maxNotBeforeSkewMillis must be >= 0" }
    }

    override suspend fun validate(
        senderPublicKey: SigningPublicKey,
        rawCredentialEvidence: ByteArray?,
        requestedOperation: SecurityOperation,
    ): CredentialValidationResult {
        if (rawCredentialEvidence == null || rawCredentialEvidence.isEmpty()) {
            return CredentialValidationResult(
                status = CredentialValidationStatus.MISSING,
                verifiedCategory = SenderCategory.UNKNOWN,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Offline responder credential evidence is missing",
                ),
            )
        }

        val decodedOutcome = AuthorityResponderCredentialCodec.decodeSignedCredential(rawCredentialEvidence)
        if (decodedOutcome is SecurityOutcome.Failure) {
            return CredentialValidationResult(
                status = CredentialValidationStatus.INVALID,
                verifiedCategory = SenderCategory.UNKNOWN,
                failure = decodedOutcome.failure,
            )
        }
        val (claims, combined) = (decodedOutcome as SecurityOutcome.Success).value
        val bodyBytes = combined.copyOfRange(0, combined.size - Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES)
        val sigBytes = combined.copyOfRange(bodyBytes.size, combined.size)

        val authorityPub = try {
            trustAnchorProvider.resolveAuthorityPublicKey(claims.authorityKeyId)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            null
        } ?: return CredentialValidationResult(
            status = CredentialValidationStatus.INVALID,
            verifiedCategory = SenderCategory.UNKNOWN,
            failure = AuthorizationFailure(
                code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                safeMessage = "Offline responder authority public key is not provisioned or trusted",
            ),
        )

        val sigResult = try {
            signatureVerifier.verify(
                publicKey = authorityPub,
                canonicalPayload = bodyBytes,
                signature = SignatureBytes(sigBytes),
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return CredentialValidationResult(
                status = CredentialValidationStatus.INVALID,
                verifiedCategory = SenderCategory.UNKNOWN,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Authority signature verification failed on responder credential",
                ),
            )
        }
        if (!sigResult.isCryptographicallyValid) {
            return CredentialValidationResult(
                status = CredentialValidationStatus.INVALID,
                verifiedCategory = SenderCategory.UNKNOWN,
                failure = sigResult.failure
                    ?: AuthenticationFailure(
                        code = SecurityFailureCode.INVALID_SIGNATURE,
                        safeMessage = "Invalid authority signature on responder credential",
                    ),
            )
        }

        if (claims.subjectPublicKey != senderPublicKey) {
            return CredentialValidationResult(
                status = CredentialValidationStatus.INVALID,
                verifiedCategory = SenderCategory.UNKNOWN,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Responder credential public key does not match sender key",
                ),
            )
        }

        val now = currentTimeMillis()
        if (now < 0L || claims.issuedAtMillis - now > maxNotBeforeSkewMillis) {
            return CredentialValidationResult(
                status = CredentialValidationStatus.INVALID,
                verifiedCategory = SenderCategory.UNKNOWN,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Responder credential is not yet valid",
                ),
            )
        }
        if (claims.expiresAtMillis <= now) {
            return CredentialValidationResult(
                status = CredentialValidationStatus.EXPIRED,
                verifiedCategory = SenderCategory.UNKNOWN,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.CREDENTIAL_EXPIRED,
                    safeMessage = "Offline responder credential has expired",
                ),
            )
        }

        if (requestedOperation !in claims.permittedOperations ||
            SecurityOperation.RESPONDER_ONLY_OPERATION !in claims.permittedOperations
        ) {
            return CredentialValidationResult(
                status = CredentialValidationStatus.INVALID,
                verifiedCategory = SenderCategory.UNKNOWN,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.INSUFFICIENT_PRIVILEGE,
                    safeMessage = "Responder credential does not authorize requested operation",
                ),
            )
        }

        return CredentialValidationResult(
            status = CredentialValidationStatus.VALID,
            verifiedCategory = SenderCategory.AUTHORIZED_RESPONDER,
            responderPrivilegesGranted = true,
            provesRealWorldIdentity = false,
            failure = null,
        )
    }
}

/**
 * Timestamped offline revocation snapshot (`DEC-05`) carrying monotonic sequence numbers and
 * explicit freshness metadata so stale CRL/revocation state causes responder operations to fail closed.
 */
data class OfflineRevocationSnapshot(
    val sequenceNumber: Long,
    val issuedAtMillis: Long,
    val expiresAtMillis: Long,
    val revokedPublicKeys: List<SigningPublicKey>,
) {
    init {
        require(sequenceNumber >= 0L) { "sequenceNumber must be >= 0" }
        require(issuedAtMillis >= 0L) { "issuedAtMillis must be >= 0" }
        require(expiresAtMillis > issuedAtMillis) { "expiresAtMillis must be > issuedAtMillis" }
    }
}

/**
 * Persistent atomic binary store (`RQRL`) for `filesDir/resqnet_trust/revocations.bin`,
 * which is explicitly excluded from Android backup and device transfer rules.
 */
class FileOfflineRevocationStore(
    private val trustDirectory: File,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
    private val maxSnapshotStalenessMillis: Long? = DEFAULT_PROPOSED_MAX_REVOCATION_AGE_MILLIS,
) : OfflineRevocationChecker {

    private val lock = Any()

    init {
        maxSnapshotStalenessMillis?.let {
            require(it > 0L) { "maxSnapshotStalenessMillis must be > 0" }
        }
    }

    fun updateSnapshot(snapshot: OfflineRevocationSnapshot): SecurityOutcome<Unit> = synchronized(lock) {
        for (key in snapshot.revokedPublicKeys) {
            if (key.sizeBytes != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
                return SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                        safeMessage = "Revocation list contains invalid public key length",
                    ),
                )
            }
        }
        val currentOutcome = loadSnapshotLocked()
        if (currentOutcome is SecurityOutcome.Success && currentOutcome.value != null) {
            val current = currentOutcome.value
            if (snapshot.sequenceNumber < current.sequenceNumber) {
                return SecurityOutcome.Failure(
                    AuthorizationFailure(
                        code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                        safeMessage = "Rejected revocation rollback to older sequence number",
                    ),
                )
            }
        }
        return persistSnapshotLocked(snapshot)
    }

    fun readSnapshot(): SecurityOutcome<OfflineRevocationSnapshot?> = synchronized(lock) {
        loadSnapshotLocked()
    }

    override suspend fun checkPublicKeyRevocation(publicKey: SigningPublicKey): RevocationCheckOutcome {
        if (publicKey.sizeBytes != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
            return RevocationCheckOutcome(
                status = RevocationCheckStatus.STATUS_UNAVAILABLE,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Malformed public key in revocation lookup",
                ),
            )
        }
        val snapshotOutcome = synchronized(lock) { loadSnapshotLocked() }
        val snapshot = when (snapshotOutcome) {
            is SecurityOutcome.Failure -> return RevocationCheckOutcome(
                status = RevocationCheckStatus.STATUS_UNAVAILABLE,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = snapshotOutcome.failure.safeMessage,
                ),
            )

            is SecurityOutcome.Success -> snapshotOutcome.value ?: return RevocationCheckOutcome(
                status = RevocationCheckStatus.STATUS_UNAVAILABLE,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Offline revocation snapshot has not been provisioned",
                ),
            )
        }

        val targetDigest = KeyDigest.from(publicKey)
        if (snapshot.revokedPublicKeys.any { KeyDigest.from(it) == targetDigest }) {
            return RevocationCheckOutcome(
                status = RevocationCheckStatus.REVOKED,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.CREDENTIAL_REVOKED,
                    safeMessage = "Sender public key is revoked in offline revocation store",
                ),
            )
        }

        val now = currentTimeMillis()
        if (now < 0L || snapshot.expiresAtMillis <= now) {
            return RevocationCheckOutcome(
                status = RevocationCheckStatus.STATUS_UNAVAILABLE,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Offline revocation snapshot has expired",
                ),
            )
        }
        maxSnapshotStalenessMillis?.let { maxAge ->
            if (now - snapshot.issuedAtMillis > maxAge) {
                return RevocationCheckOutcome(
                    status = RevocationCheckStatus.STATUS_UNAVAILABLE,
                    failure = AuthorizationFailure(
                        code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                        safeMessage = "Offline revocation snapshot exceeded maximum staleness window",
                    ),
                )
            }
        }

        return RevocationCheckOutcome(status = RevocationCheckStatus.NOT_REVOKED)
    }

    private fun persistSnapshotLocked(snapshot: OfflineRevocationSnapshot): SecurityOutcome<Unit> {
        return try {
            if (!trustDirectory.exists() && !trustDirectory.mkdirs() && !trustDirectory.isDirectory) {
                return storageFailure("Unable to create offline trust storage directory")
            }
            val encoded = encodeSnapshot(snapshot)
            val target = snapshotFile()
            val temp = File.createTempFile("revocations", ".tmp", trustDirectory)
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
            storageFailure("Failed to persist offline revocation snapshot")
        } catch (_: SecurityException) {
            storageFailure("Access denied persisting offline revocation snapshot")
        }
    }

    private fun loadSnapshotLocked(): SecurityOutcome<OfflineRevocationSnapshot?> {
        val file = snapshotFile()
        if (!file.exists()) {
            return SecurityOutcome.Success(null)
        }
        if (!file.isFile) {
            return storageFailure("Offline revocation storage entry is invalid")
        }
        return try {
            val raw = file.readBytes()
            if (raw.size > MAX_STORE_BYTES) {
                return storageFailure("Offline revocation file exceeds size bound")
            }
            decodeSnapshot(raw)
        } catch (_: IOException) {
            storageFailure("Failed to read offline revocation snapshot")
        } catch (_: SecurityException) {
            storageFailure("Access denied reading offline revocation snapshot")
        }
    }

    private fun encodeSnapshot(snapshot: OfflineRevocationSnapshot): ByteArray {
        val buffer = ByteArrayOutputStream(64 + snapshot.revokedPublicKeys.size * 32)
        DataOutputStream(buffer).use { out ->
            out.write(MAGIC_BYTES)
            out.writeByte(FORMAT_VERSION)
            out.writeLong(snapshot.sequenceNumber)
            out.writeLong(snapshot.issuedAtMillis)
            out.writeLong(snapshot.expiresAtMillis)
            out.writeInt(snapshot.revokedPublicKeys.size)
            for (key in snapshot.revokedPublicKeys) {
                out.write(key.toByteArray())
            }
            out.flush()
        }
        return buffer.toByteArray()
    }

    private fun decodeSnapshot(raw: ByteArray): SecurityOutcome<OfflineRevocationSnapshot> {
        return try {
            DataInputStream(ByteArrayInputStream(raw)).use { input ->
                val magic = ByteArray(MAGIC_BYTES.size).also { input.readFully(it) }
                if (!magic.contentEquals(MAGIC_BYTES)) {
                    return storageFailure("Corrupted offline revocation file: bad magic")
                }
                val version = input.readByte().toInt() and 0xFF
                if (version != FORMAT_VERSION) {
                    return storageFailure("Unsupported offline revocation version=$version")
                }
                val seq = input.readLong()
                val issued = input.readLong()
                val expires = input.readLong()
                val count = input.readInt()
                if (seq < 0L || issued < 0L || expires <= issued || count < 0 || count > MAX_REVOKED_KEY_COUNT) {
                    return storageFailure("Corrupted offline revocation metadata or key count")
                }
                val keys = ArrayList<SigningPublicKey>(count)
                repeat(count) {
                    val keyBytes = ByteArray(Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES)
                    input.readFully(keyBytes)
                    keys.add(SigningPublicKey(keyBytes))
                }
                if (input.read() != -1) {
                    return storageFailure("Corrupted offline revocation file: trailing bytes")
                }
                SecurityOutcome.Success(
                    OfflineRevocationSnapshot(
                        sequenceNumber = seq,
                        issuedAtMillis = issued,
                        expiresAtMillis = expires,
                        revokedPublicKeys = keys,
                    ),
                )
            }
        } catch (_: EOFException) {
            storageFailure("Corrupted offline revocation file: truncated data")
        } catch (_: IOException) {
            storageFailure("Corrupted offline revocation file")
        }
    }

    private fun snapshotFile(): File = File(trustDirectory, SNAPSHOT_FILENAME)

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
        AuthorizationFailure(
            code = SecurityFailureCode.UNAUTHORIZED_SENDER,
            safeMessage = message,
        ),
    )

    companion object {
        const val DEFAULT_SUBDIRECTORY: String = "resqnet_trust"
        const val SNAPSHOT_FILENAME: String = "revocations.bin"
        const val DEFAULT_PROPOSED_MAX_REVOCATION_AGE_MILLIS: Long = 7L * 24L * 3600_000L // 7 days (PROPOSED DEC-05)
        private val MAGIC_BYTES: ByteArray = byteArrayOf(0x52, 0x51, 0x52, 0x4C) // "RQRL"
        private const val FORMAT_VERSION: Int = 1
        private const val MAX_REVOKED_KEY_COUNT: Int = 10_000
        private const val MAX_STORE_BYTES: Int = 1024 * 1024
    }
}

/**
 * Supports atomic key replacement/rotation in a binding store by revoking the superseded key
 * and binding the replacement key under updated classification & privilege state.
 */
fun InMemorySenderPublicKeyBindingResolver.replaceAndRevokePriorKey(
    previousKey: SigningPublicKey,
    replacementKey: SigningPublicKey,
    boundCategory: SenderCategory,
    responderPrivilegesPermitted: Boolean = false,
) {
    markRevoked(previousKey)
    putBinding(
        SenderKeyBinding(
            publicKey = replacementKey,
            boundCategory = boundCategory,
            responderPrivilegesPermitted = responderPrivilegesPermitted,
            status = KeyBindingStatus.BOUND,
        ),
    )
}
