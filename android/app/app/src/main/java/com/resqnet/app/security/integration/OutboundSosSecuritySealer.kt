package com.resqnet.app.security.integration

import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.AssociatedData
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalLocationFlag
import com.resqnet.app.security.crypto.CanonicalPriority
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.DekGenerator
import com.resqnet.app.security.crypto.DekPayloadCipher
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.HpkeDekCipher
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.crypto.MessageSigner
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.EncryptionKeyProvider
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.LocalEncryptionKeyDescriptor
import com.resqnet.app.security.key.RecipientEncryptionKeyDescriptor
import com.resqnet.app.security.key.SigningKeyDescriptor
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.SigningKeyManager
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import kotlinx.coroutines.CancellationException
import java.util.concurrent.ConcurrentHashMap

/**
 * Fail-closed default [EncryptionKeyProvider] used while DEC-02 gateway key provisioning
 * remains unapproved. Never fabricates dummy keys or falls back to an unapproved group key.
 */
class UnprovisionedEncryptionKeyProvider : EncryptionKeyProvider {
    override suspend fun getRecipientEncryptionKey(
        keyId: KeyId,
    ): SecurityOutcome<RecipientEncryptionKeyDescriptor> = SecurityOutcome.Failure(
        KeyManagementFailure(
            code = SecurityFailureCode.KEY_NOT_FOUND,
            safeMessage = "No trusted gateway encryption key is provisioned for DEC-02",
            keyRole = KeyRole.ENCRYPTION,
        ),
    )

    override suspend fun listRecipientEncryptionKeys(): SecurityOutcome<List<RecipientEncryptionKeyDescriptor>> =
        SecurityOutcome.Success(emptyList())

    override suspend fun getLocalDecryptionKey(
        handle: DecryptionKeyHandle,
    ): SecurityOutcome<LocalEncryptionKeyDescriptor> = SecurityOutcome.Failure(
        KeyManagementFailure(
            code = SecurityFailureCode.KEY_NOT_FOUND,
            safeMessage = "Local recipient decryption key is not provisioned",
            keyAlias = handle.alias,
            keyRole = KeyRole.ENCRYPTION,
        ),
    )
}

/**
 * Explicitly provisioned recipient key resolver holding externally supplied gateway X25519
 * public keys (ordered by insertion/registration; fails closed when empty or mismatched).
 */
class ProvisionedRecipientEncryptionKeyProvider(
    initialRecipients: List<RecipientEncryptionKeyDescriptor> = emptyList(),
) : EncryptionKeyProvider {
    private val lock = Any()
    private val recipients = LinkedHashMap<String, RecipientEncryptionKeyDescriptor>()

    init {
        initialRecipients.forEach { registerRecipientKey(it) }
    }

    fun registerRecipientKey(descriptor: RecipientEncryptionKeyDescriptor): SecurityOutcome<Unit> {
        val rawPub = descriptor.publicKey.toByteArray()
        if (!TinkHpkeSupport.isValidX25519PublicKeyBytes(rawPub)) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Recipient public key must be a valid non-zero 32-byte X25519 key",
                ),
            )
        }
        synchronized(lock) {
            recipients[descriptor.keyId.value] = descriptor
        }
        return SecurityOutcome.Success(Unit)
    }

    fun removeRecipientKey(keyId: KeyId) {
        synchronized(lock) {
            recipients.remove(keyId.value)
        }
    }

    override suspend fun getRecipientEncryptionKey(
        keyId: KeyId,
    ): SecurityOutcome<RecipientEncryptionKeyDescriptor> {
        val found = synchronized(lock) { recipients[keyId.value] }
            ?: return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Recipient public key not provisioned for requested KeyId",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        return SecurityOutcome.Success(found)
    }

    override suspend fun listRecipientEncryptionKeys(): SecurityOutcome<List<RecipientEncryptionKeyDescriptor>> =
        synchronized(lock) {
            SecurityOutcome.Success(recipients.values.toList())
        }

    override suspend fun getLocalDecryptionKey(
        handle: DecryptionKeyHandle,
    ): SecurityOutcome<LocalEncryptionKeyDescriptor> = SecurityOutcome.Failure(
        KeyManagementFailure(
            code = SecurityFailureCode.KEY_NOT_FOUND,
            safeMessage = "Local decryption key lookup is not managed by recipient public-key resolver",
            keyAlias = handle.alias,
            keyRole = KeyRole.ENCRYPTION,
        ),
    )
}

/**
 * Input bundle for [OutboundSosSecuritySealer.sealAndSign].
 * Callers must pass non-empty plaintext bytes and a strict future [ttlExpiryMillis].
 */
class OutboundSosSealRequest(
    val draft: SosDraft,
    plaintextPayload: ByteArray,
    val ttlExpiryMillis: Long,
    val priority: CanonicalPriority,
    val coarseCategory: Int = 0,
    val signingKeyHandle: SigningKeyHandle,
    val preferredRecipientKeyId: KeyId? = null,
    val claimedCategory: SenderCategory = SenderCategory.ANONYMOUS_CITIZEN,
    val requestedOperation: SecurityOperation = SecurityOperation.SEND_SOS,
    hpkeContextInfo: ByteArray? = null,
    rawCredentialEvidence: ByteArray? = null,
) {
    private val encodedPlaintext: ByteArray = plaintextPayload.copyOf()
    private val encodedHpkeContext: ByteArray? = hpkeContextInfo?.copyOf()
    private val encodedCredentialEvidence: ByteArray? = rawCredentialEvidence?.copyOf()

    val plaintextSizeBytes: Int
        get() = encodedPlaintext.size

    fun plaintextPayloadBytes(): ByteArray = encodedPlaintext.copyOf()

    fun hpkeContextInfoBytes(): ByteArray? = encodedHpkeContext?.copyOf()

    fun credentialEvidenceBytes(): ByteArray? = encodedCredentialEvidence?.copyOf()

    /**
     * Zeroizes internal plaintext/evidence buffers once sealing completes or is abandoned.
     */
    fun wipeSensitiveBuffers() {
        encodedPlaintext.fill(0)
        encodedCredentialEvidence?.fill(0)
    }

    override fun toString(): String =
        "OutboundSosSealRequest(priority=$priority, coarseCategory=$coarseCategory, " +
            "ttlExpiryMillis=$ttlExpiryMillis, plaintextSizeBytes=${encodedPlaintext.size}, " +
            "preferredRecipientKeyId=$preferredRecipientKeyId, claimedCategory=$claimedCategory)"
}

/**
 * Immutable, defensively copied output of [OutboundSosSecuritySealer.sealAndSign].
 * All ciphertext, AEAD tag, nonce, encapsulated DEK, canonical bytes, and Ed25519 signature
 * fields are cryptographically bound via `DEC-03-AAD-V1` and `DEC-03-SIG-V1`.
 */
class SealedSosSecurityEnvelope(
    val header: CanonicalHeaderMetadata,
    val senderKeyDescriptor: SigningKeyDescriptor,
    val recipientKeyDescriptor: RecipientEncryptionKeyDescriptor,
    val associatedData: AssociatedData,
    val sealedPayload: AesGcmSealedPayload,
    val encapsulatedDek: HpkeEncapsulatedDek,
    canonicalSignedBytes: ByteArray,
    val signature: SignatureBytes,
    val claimedCategory: SenderCategory,
    val requestedOperation: SecurityOperation,
    hpkeContextInfo: ByteArray? = null,
) {
    private val encodedCanonicalSignedBytes: ByteArray = canonicalSignedBytes.copyOf()
    private val encodedHpkeContext: ByteArray? = hpkeContextInfo?.copyOf()

    fun canonicalSignedBytes(): ByteArray = encodedCanonicalSignedBytes.copyOf()

    fun hpkeContextInfoBytes(): ByteArray? = encodedHpkeContext?.copyOf()

    fun toDec03InboundFields(
        rawCredentialEvidence: ByteArray? = null,
    ): Dec03InboundEnvelopeFields = Dec03InboundEnvelopeFields(
        protocolVersion = header.protocolVersion,
        messageId = header.messageId,
        senderPublicKeyBytes = header.senderPublicKeyBytes(),
        creationTimeMillis = header.creationTimeMillis,
        ttlExpiryMillis = header.ttlExpiryMillis,
        priorityRaw = header.priority,
        coarseCategory = header.coarseCategory,
        locationFlag = header.locationFlag,
        recipientKeyId = recipientKeyDescriptor.keyId.value,
        encapsulatedDekBytes = encapsulatedDek.toByteArray(),
        nonceIv = sealedPayload.nonceBytes(),
        authTag = sealedPayload.authenticationTagBytes(),
        signature = signature.toByteArray(),
        encryptedPayload = sealedPayload.ciphertextBytes(),
        transmittedCanonicalSignedBytes = encodedCanonicalSignedBytes.copyOf(),
        claimedCategory = claimedCategory,
        requestedOperation = requestedOperation,
        rawCredentialEvidence = rawCredentialEvidence,
    )

    fun toDec03GatewayDecryptionRequest(
        decryptionKey: DecryptionKeyHandle,
        rawCredentialEvidence: ByteArray? = null,
    ): Dec03GatewayDecryptionRequest = Dec03GatewayDecryptionRequest(
        header = header,
        signature = signature,
        claimedCategory = claimedCategory,
        requestedOperation = requestedOperation,
        decryptionKey = decryptionKey,
        encapsulatedDek = encapsulatedDek,
        sealedPayload = sealedPayload,
        hpkeContextInfo = encodedHpkeContext?.copyOf(),
        rawCredentialEvidence = rawCredentialEvidence,
        receivedCanonicalSignedBytes = encodedCanonicalSignedBytes.copyOf(),
        receivedAssociatedData = associatedData.toByteArray(),
    )

    override fun toString(): String =
        "SealedSosSecurityEnvelope(header=$header, recipientKeyId=${recipientKeyDescriptor.keyId}, " +
            "sealedPayload=$sealedPayload, encapsulatedDek=$encapsulatedDek, signature=$signature)"
}

/**
 * Security-owned outbound Encrypt-then-Sign orchestrator for citizen & responder SOS messages:
 * 1. Validates draft timestamps, bounds, and plaintext non-emptiness.
 * 2. Resolves/provisions device signing identity via [SigningKeyManager].
 * 3. Resolves trusted gateway recipient key via [EncryptionKeyProvider] (fails closed if missing).
 * 4. Builds `DEC-03-AAD-V1` over immutable header fields.
 * 5. Generates ephemeral 256-bit DEK via [DekGenerator].
 * 6. Encrypts payload with AES-256-GCM + `DEC-03-AAD-V1` via [DekPayloadCipher].
 * 7. Encapsulates DEK with RFC 9180 HPKE via [HpkeDekCipher].
 * 8. Builds `DEC-03-SIG-V1` binding header, encapsulated DEK, nonce, tag, and ciphertext.
 * 9. Signs `DEC-03-SIG-V1` with Ed25519 via [MessageSigner].
 * 10. Wipes transient DEK and plaintext copies in `finally`.
 */
class OutboundSosSecuritySealer(
    private val signingKeyManager: SigningKeyManager,
    private val messageSigner: MessageSigner,
    private val encryptionKeyProvider: EncryptionKeyProvider = UnprovisionedEncryptionKeyProvider(),
    private val dekGenerator: DekGenerator,
    private val payloadCipher: DekPayloadCipher,
    private val hpkeDekCipher: HpkeDekCipher,
) {

    suspend fun sealAndSign(request: OutboundSosSealRequest): SecurityOutcome<SealedSosSecurityEnvelope> {
        val plaintextCopy = request.plaintextPayloadBytes()
        try {
            if (plaintextCopy.isEmpty()) {
                return SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                        safeMessage = "Outbound SOS plaintext payload must not be empty",
                    ),
                )
            }
            if (request.draft.creationTimeMillis < 0L || request.ttlExpiryMillis <= request.draft.creationTimeMillis) {
                return SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                        safeMessage = "Outbound SOS timestamps or TTL range are invalid",
                    ),
                )
            }

            // 1. Resolve or provision sender Ed25519 signing identity
            val senderDescriptor = when (val keyOutcome = signingKeyManager.getOrCreateSigningKey(request.signingKeyHandle)) {
                is SecurityOutcome.Failure -> return keyOutcome
                is SecurityOutcome.Success -> keyOutcome.value
            }
            val senderRawPub = when (val rawPubOutcome = Ed25519PublicKeyCodec.extractValidatedRawBytes(senderDescriptor.publicKey)) {
                is SecurityOutcome.Failure -> return rawPubOutcome
                is SecurityOutcome.Success -> rawPubOutcome.value
            }

            // 2. Resolve recipient X25519 public key (fail closed when unprovisioned)
            val recipientDescriptor = when (val recOutcome = resolveRecipientKey(request.preferredRecipientKeyId)) {
                is SecurityOutcome.Failure -> return recOutcome
                is SecurityOutcome.Success -> recOutcome.value
            }
            if (!TinkHpkeSupport.isValidX25519PublicKeyBytes(recipientDescriptor.publicKey.toByteArray())) {
                return SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                        safeMessage = "Resolved recipient X25519 public key is invalid",
                    ),
                )
            }

            // 3. Construct immutable header metadata & DEC-03-AAD-V1
            val locationFlag = if (request.draft.location.status == LocationStatus.AVAILABLE) {
                CanonicalLocationFlag.AVAILABLE
            } else {
                CanonicalLocationFlag.UNAVAILABLE
            }
            val header = CanonicalHeaderMetadata(
                protocolVersion = Dec03CanonicalCodec.PROTOCOL_VERSION_V1,
                messageId = request.draft.messageId,
                senderPublicKey = senderRawPub,
                creationTimeMillis = request.draft.creationTimeMillis,
                ttlExpiryMillis = request.ttlExpiryMillis,
                priority = request.priority.wireCode,
                coarseCategory = request.coarseCategory,
                locationFlag = locationFlag.wireCode,
                recipientKeyId = recipientDescriptor.keyId.value,
            )

            val aad = when (val aadOutcome = Dec03CanonicalCodec.encodeAssociatedDataValue(header)) {
                is SecurityOutcome.Failure -> return aadOutcome
                is SecurityOutcome.Success -> aadOutcome.value
            }

            // 4. Generate ephemeral DEK, encrypt payload with AAD, and HPKE-encapsulate DEK
            val contextInfo = request.hpkeContextInfoBytes()
            val (sealedPayload, encapsulatedDek) = when (val dekOutcome = dekGenerator.generateDek()) {
                is SecurityOutcome.Failure -> return dekOutcome
                is SecurityOutcome.Success -> dekOutcome.value.use { dek ->
                    val sealed = when (val encOutcome = payloadCipher.encrypt(dek, plaintextCopy, aad.toByteArray())) {
                        is SecurityOutcome.Failure -> return@sealAndSign encOutcome
                        is SecurityOutcome.Success -> encOutcome.value
                    }
                    val encap = when (val hpkeOutcome = hpkeDekCipher.encapsulateDek(recipientDescriptor.publicKey, dek, contextInfo)) {
                        is SecurityOutcome.Failure -> return@sealAndSign hpkeOutcome
                        is SecurityOutcome.Success -> hpkeOutcome.value
                    }
                    sealed to encap
                }
            }

            // 5. Build DEC-03-SIG-V1 over immutable header + encapsulated DEK + nonce + tag + ciphertext
            val canonicalInput = CanonicalSignedEnvelopeInput.fromSealedPayload(
                header = header,
                sealedPayload = sealedPayload,
                encapsulatedDek = encapsulatedDek,
            )
            val canonicalSignedBytes = when (val canonOutcome = Dec03CanonicalCodec.encodeCanonicalSignedBytes(canonicalInput)) {
                is SecurityOutcome.Failure -> return canonOutcome
                is SecurityOutcome.Success -> canonOutcome.value
            }

            // 6. Sign canonical bytes using sender signing handle
            val signature = when (val signOutcome = messageSigner.sign(request.signingKeyHandle, canonicalSignedBytes)) {
                is SecurityOutcome.Failure -> return signOutcome
                is SecurityOutcome.Success -> signOutcome.value
            }
            if (signature.sizeBytes != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
                return SecurityOutcome.Failure(
                    CryptographicOperationFailure(
                        code = SecurityFailureCode.SIGNING_FAILED,
                        safeMessage = "MessageSigner produced invalid Ed25519 signature size",
                    ),
                )
            }

            return SecurityOutcome.Success(
                SealedSosSecurityEnvelope(
                    header = header,
                    senderKeyDescriptor = senderDescriptor,
                    recipientKeyDescriptor = recipientDescriptor,
                    associatedData = aad,
                    sealedPayload = sealedPayload,
                    encapsulatedDek = encapsulatedDek,
                    canonicalSignedBytes = canonicalSignedBytes,
                    signature = signature,
                    claimedCategory = request.claimedCategory,
                    requestedOperation = request.requestedOperation,
                    hpkeContextInfo = contextInfo,
                ),
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } finally {
            plaintextCopy.fill(0)
        }
    }

    private suspend fun resolveRecipientKey(
        preferredKeyId: KeyId?,
    ): SecurityOutcome<RecipientEncryptionKeyDescriptor> {
        if (preferredKeyId != null) {
            return encryptionKeyProvider.getRecipientEncryptionKey(preferredKeyId)
        }
        return when (val listOutcome = encryptionKeyProvider.listRecipientEncryptionKeys()) {
            is SecurityOutcome.Failure -> listOutcome
            is SecurityOutcome.Success -> {
                val first = listOutcome.value.firstOrNull()
                    ?: return SecurityOutcome.Failure(
                        KeyManagementFailure(
                            code = SecurityFailureCode.KEY_NOT_FOUND,
                            safeMessage = "No recipient encryption key is available",
                            keyRole = KeyRole.ENCRYPTION,
                        ),
                    )
                SecurityOutcome.Success(first)
            }
        }
    }
}
