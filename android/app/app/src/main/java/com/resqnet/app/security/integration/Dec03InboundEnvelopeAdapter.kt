package com.resqnet.app.security.integration

import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.HpkeCipherSuite
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.SymmetricPayloadAlgorithm
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.AuthorizationOutcome
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationOutcome
import com.resqnet.app.security.verification.SecurityVerificationRequest
import com.resqnet.app.security.verification.SignatureOutcome

/**
 * Target security handoff field contract bridging `ParsedWireEnvelope` (DEC-06) and DTN
 * persistence (`DtnEnvelope` / `DtnEnvelopeEntity`) to strict `DEC-03` canonical verification.
 *
 * `ParsedWireEnvelope` and `DtnEnvelopeEntity` do not yet expose `recipientKeyId` or
 * `encapsulatedDek` (blocked pending `DEC-02`/`DEC-03`/`DEC-06` team sign-off). Once approved,
 * mesh parsing and DTN storage should supply this complete bundle rather than unvalidated
 * opaque canonical bytes.
 */
class Dec03InboundEnvelopeFields(
    val protocolVersion: Int,
    val messageId: String,
    senderPublicKeyBytes: ByteArray,
    val creationTimeMillis: Long,
    val ttlExpiryMillis: Long,
    val priorityRaw: Int,
    val coarseCategory: Int,
    val locationFlag: Int,
    val recipientKeyId: String? = null,
    encapsulatedDekBytes: ByteArray? = null,
    nonceIv: ByteArray,
    authTag: ByteArray,
    signature: ByteArray,
    encryptedPayload: ByteArray,
    transmittedCanonicalSignedBytes: ByteArray? = null,
    val claimedCategory: SenderCategory = SenderCategory.ANONYMOUS_CITIZEN,
    val requestedOperation: SecurityOperation = SecurityOperation.SEND_SOS,
    rawCredentialEvidence: ByteArray? = null,
) {
    private val encodedSenderPublicKey: ByteArray = senderPublicKeyBytes.copyOf()
    private val encodedEncapsulatedDek: ByteArray? = encapsulatedDekBytes?.copyOf()
    private val encodedNonceIv: ByteArray = nonceIv.copyOf()
    private val encodedAuthTag: ByteArray = authTag.copyOf()
    private val encodedSignature: ByteArray = signature.copyOf()
    private val encodedEncryptedPayload: ByteArray = encryptedPayload.copyOf()
    private val encodedTransmittedSignedBytes: ByteArray? = transmittedCanonicalSignedBytes?.copyOf()
    private val encodedCredentialEvidence: ByteArray? = rawCredentialEvidence?.copyOf()

    fun senderPublicKeyBytes(): ByteArray = encodedSenderPublicKey.copyOf()

    fun encapsulatedDekBytes(): ByteArray? = encodedEncapsulatedDek?.copyOf()

    fun nonceIvBytes(): ByteArray = encodedNonceIv.copyOf()

    fun authTagBytes(): ByteArray = encodedAuthTag.copyOf()

    fun signatureBytes(): ByteArray = encodedSignature.copyOf()

    fun encryptedPayloadBytes(): ByteArray = encodedEncryptedPayload.copyOf()

    fun transmittedCanonicalSignedBytesOrNull(): ByteArray? = encodedTransmittedSignedBytes?.copyOf()

    fun credentialEvidenceBytes(): ByteArray? = encodedCredentialEvidence?.copyOf()

    override fun toString(): String =
        "Dec03InboundEnvelopeFields(protocolVersion=$protocolVersion, priority=$priorityRaw, " +
            "coarseCategory=$coarseCategory, locationFlag=$locationFlag, " +
            "hasRecipientKeyId=${recipientKeyId != null}, hasEncapsulatedDek=${encodedEncapsulatedDek != null}, " +
            "hasTransmittedSignedBytes=${encodedTransmittedSignedBytes != null})"
}

/**
 * Normalized DTN storage field contract specifying all cryptographic security fields required
 * for persistent store-carry-forward and gateway handoff once DTN schema migration is scheduled.
 */
class Dec03DtnPersistenceContract(
    val recipientKeyId: String?,
    encapsulatedDekBytes: ByteArray?,
    nonceIv: ByteArray,
    authTag: ByteArray,
    encryptedPayload: ByteArray,
    canonicalSignedBytes: ByteArray,
) {
    private val encodedEncapsulatedDek: ByteArray? = encapsulatedDekBytes?.copyOf()
    private val encodedNonceIv: ByteArray = nonceIv.copyOf()
    private val encodedAuthTag: ByteArray = authTag.copyOf()
    private val encodedEncryptedPayload: ByteArray = encryptedPayload.copyOf()
    private val encodedCanonicalSignedBytes: ByteArray = canonicalSignedBytes.copyOf()

    fun encapsulatedDekBytes(): ByteArray? = encodedEncapsulatedDek?.copyOf()

    fun nonceIvBytes(): ByteArray = encodedNonceIv.copyOf()

    fun authTagBytes(): ByteArray = encodedAuthTag.copyOf()

    fun encryptedPayloadBytes(): ByteArray = encodedEncryptedPayload.copyOf()

    fun canonicalSignedBytes(): ByteArray = encodedCanonicalSignedBytes.copyOf()

    override fun toString(): String =
        "Dec03DtnPersistenceContract(hasRecipientKeyId=${recipientKeyId != null}, " +
            "encapsulatedDekBytes=${encodedEncapsulatedDek?.size ?: 0}, " +
            "encryptedPayloadBytes=${encodedEncryptedPayload.size}, " +
            "canonicalSignedBytes=${encodedCanonicalSignedBytes.size})"
}

class Dec03ValidatedInboundEnvelope(
    val header: CanonicalHeaderMetadata,
    canonicalSignedBytes: ByteArray,
    associatedDataBytes: ByteArray,
    val encapsulatedDek: HpkeEncapsulatedDek?,
    val sealedPayload: AesGcmSealedPayload,
    val verificationRequest: SecurityVerificationRequest,
    val dtnPersistenceContract: Dec03DtnPersistenceContract,
) {
    private val encodedCanonicalSignedBytes: ByteArray = canonicalSignedBytes.copyOf()
    private val encodedAssociatedData: ByteArray = associatedDataBytes.copyOf()

    fun canonicalSignedBytes(): ByteArray = encodedCanonicalSignedBytes.copyOf()

    fun associatedDataBytes(): ByteArray = encodedAssociatedData.copyOf()

    override fun toString(): String =
        "Dec03ValidatedInboundEnvelope(header=$header, verificationRequest=$verificationRequest)"
}

/**
 * Strict, non-fallback validator constructing validated `DEC-03-SIG-V1` and `DEC-03-AAD-V1`
 * security inputs from parsed inbound fields. Never falls back to unchecked opaque bytes.
 */
object StrictDec03InboundEnvelopeValidator {

    fun validateAndBuild(fields: Dec03InboundEnvelopeFields): SecurityOutcome<Dec03ValidatedInboundEnvelope> {
        val signatureBytes = fields.signatureBytes()
        if (signatureBytes.size != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
            return malformed(
                "Expected ${Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES}-byte Ed25519 signature, got ${signatureBytes.size}",
            )
        }

        val evidenceBytes = fields.credentialEvidenceBytes()
        if (evidenceBytes != null && evidenceBytes.isEmpty()) {
            return malformed("Credential evidence must not be empty when supplied")
        }

        val senderPublicKeyBytes = fields.senderPublicKeyBytes()
        val header = CanonicalHeaderMetadata(
            protocolVersion = fields.protocolVersion,
            messageId = fields.messageId,
            senderPublicKey = senderPublicKeyBytes,
            creationTimeMillis = fields.creationTimeMillis,
            ttlExpiryMillis = fields.ttlExpiryMillis,
            priority = fields.priorityRaw,
            coarseCategory = fields.coarseCategory,
            locationFlag = fields.locationFlag,
            recipientKeyId = fields.recipientKeyId,
        )

        val rawDek = fields.encapsulatedDekBytes()
        val nonceIv = fields.nonceIvBytes()
        val authTag = fields.authTagBytes()
        val encryptedPayload = fields.encryptedPayloadBytes()

        val canonicalInput = CanonicalSignedEnvelopeInput(
            header = header,
            encapsulatedDek = rawDek,
            nonceIv = nonceIv,
            authTag = authTag,
            encryptedPayload = encryptedPayload,
        )

        val canonicalOutcome = Dec03CanonicalCodec.encodeCanonicalSignedBytes(canonicalInput)
        if (canonicalOutcome is SecurityOutcome.Failure) {
            evidenceBytes?.fill(0)
            return canonicalOutcome
        }
        val expectedCanonicalBytes = (canonicalOutcome as SecurityOutcome.Success).value

        val aadOutcome = Dec03CanonicalCodec.encodeAssociatedData(header)
        if (aadOutcome is SecurityOutcome.Failure) {
            evidenceBytes?.fill(0)
            return aadOutcome
        }
        val expectedAadBytes = (aadOutcome as SecurityOutcome.Success).value

        fields.transmittedCanonicalSignedBytesOrNull()?.let { transmitted ->
            val decoded = Dec03CanonicalCodec.decodeAndValidateCanonicalSignedBytes(transmitted)
            if (decoded is SecurityOutcome.Failure) {
                evidenceBytes?.fill(0)
                return decoded
            }
            val decodedInput = (decoded as SecurityOutcome.Success).value
            if (decodedInput != canonicalInput || !transmitted.contentEquals(expectedCanonicalBytes)) {
                evidenceBytes?.fill(0)
                return malformed("Parsed inbound envelope fields disagree with transmitted DEC-03-SIG-V1 bytes")
            }
        }

        val encapsulatedDek = rawDek?.let {
            HpkeEncapsulatedDek(
                encapsulatedBytes = it,
                suite = HpkeCipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_NO_PREFIX,
                formatVersion = HpkeEncapsulatedDek.CURRENT_FORMAT_VERSION,
            )
        }
        val sealedPayload = AesGcmSealedPayload(
            nonce = nonceIv,
            ciphertext = encryptedPayload,
            authenticationTag = authTag,
            algorithm = SymmetricPayloadAlgorithm.AES_256_GCM_NO_PREFIX,
            formatVersion = AesGcmSealedPayload.CURRENT_FORMAT_VERSION,
        )

        val verificationRequest = SecurityVerificationRequest(
            senderPublicKey = SigningPublicKey(senderPublicKeyBytes),
            canonicalPayload = expectedCanonicalBytes,
            signature = SignatureBytes(signatureBytes),
            claimedCategory = fields.claimedCategory,
            requestedOperation = fields.requestedOperation,
            replayCheckRequest = ReplayCheckRequest(
                messageId = fields.messageId,
                messageTimestampMillis = fields.creationTimeMillis,
                expirationTimeMillis = fields.ttlExpiryMillis,
            ),
            rawCredentialEvidence = evidenceBytes,
        )
        evidenceBytes?.fill(0)

        val persistenceContract = Dec03DtnPersistenceContract(
            recipientKeyId = fields.recipientKeyId,
            encapsulatedDekBytes = rawDek,
            nonceIv = nonceIv,
            authTag = authTag,
            encryptedPayload = encryptedPayload,
            canonicalSignedBytes = expectedCanonicalBytes,
        )

        return SecurityOutcome.Success(
            Dec03ValidatedInboundEnvelope(
                header = header,
                canonicalSignedBytes = expectedCanonicalBytes,
                associatedDataBytes = expectedAadBytes,
                encapsulatedDek = encapsulatedDek,
                sealedPayload = sealedPayload,
                verificationRequest = verificationRequest,
                dtnPersistenceContract = persistenceContract,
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
 * Authoritative inbound relay gate enforcing strict `DEC-03` canonical validation BEFORE invoking
 * [MeshIncomingSecurityPort] (and therefore before any signature check or replay-store reservation).
 */
sealed interface Dec03InboundVerificationOutcome {
    data class Verified(
        val validatedEnvelope: Dec03ValidatedInboundEnvelope,
        val relayDecision: RelayVerificationDecision,
    ) : Dec03InboundVerificationOutcome

    data class Rejected(
        val failure: SecurityFailure,
        val verificationOutcome: SecurityVerificationOutcome,
        val securityReport: SanitizedSecurityReport,
        val relayDecision: RelayVerificationDecision? = null,
    ) : Dec03InboundVerificationOutcome
}

class StrictDec03MeshIncomingSecurityAdapter(
    private val meshSecurityPort: MeshIncomingSecurityPort,
) {
    suspend fun validateAndVerifyForRelay(
        fields: Dec03InboundEnvelopeFields,
    ): Dec03InboundVerificationOutcome {
        val validatedOutcome = StrictDec03InboundEnvelopeValidator.validateAndBuild(fields)
        if (validatedOutcome is SecurityOutcome.Failure) {
            val outcome = SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.UNVERIFIED,
                authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
                replayOutcome = ReplayOutcome.NOT_CHECKED,
                senderCategory = SenderCategory.UNKNOWN,
                failure = validatedOutcome.failure,
            )
            return Dec03InboundVerificationOutcome.Rejected(
                failure = validatedOutcome.failure,
                verificationOutcome = outcome,
                securityReport = SecurityFailureSanitizer.toReport(outcome),
                relayDecision = null,
            )
        }

        val validated = (validatedOutcome as SecurityOutcome.Success).value
        val decision = meshSecurityPort.verifyIncomingForRelay(validated.verificationRequest)
        return if (decision.isEligibleForRelayForwarding) {
            Dec03InboundVerificationOutcome.Verified(
                validatedEnvelope = validated,
                relayDecision = decision,
            )
        } else {
            val failure = decision.verificationOutcome.failure
                ?: AuthenticationFailure(
                    code = SecurityFailureCode.INVALID_SIGNATURE,
                    safeMessage = "Inbound relay verification rejected envelope",
                )
            Dec03InboundVerificationOutcome.Rejected(
                failure = failure,
                verificationOutcome = decision.verificationOutcome,
                securityReport = decision.securityReport,
                relayDecision = decision,
            )
        }
    }
}
