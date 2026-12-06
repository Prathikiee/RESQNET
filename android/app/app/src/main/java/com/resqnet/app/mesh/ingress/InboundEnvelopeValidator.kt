package com.resqnet.app.mesh.ingress

import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.Dec03InboundEnvelopeFields
import com.resqnet.app.security.integration.StrictDec03InboundEnvelopeValidator
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.verification.SecurityVerificationRequest

enum class InboundValidationCode {
    UNSUPPORTED_PROTOCOL_VERSION,
    MALFORMED_MESSAGE_ID,
    INVALID_TIMESTAMPS,
    INVALID_ROUTING_METADATA,
    INVALID_PUBLIC_KEY,
    INVALID_SIGNATURE,
    INVALID_NONCE_IV,
    INVALID_AUTH_TAG,
    EMPTY_ENCRYPTED_PAYLOAD,
    EMPTY_CANONICAL_PAYLOAD,
    INVALID_CREDENTIAL_EVIDENCE,
    OVERSIZED_OR_EMPTY_ENVELOPE,
}

data class ValidatedInboundEnvelope(
    val dtnEnvelope: DtnEnvelope,
    val verificationRequest: SecurityVerificationRequest,
)

sealed interface InboundValidationResult {
    data class Valid(val validated: ValidatedInboundEnvelope) : InboundValidationResult

    data class Invalid(
        val code: InboundValidationCode,
        val safeReason: String,
    ) : InboundValidationResult
}

/**
 * Performs fail-closed structural and cryptographic-format validation on [ParsedWireEnvelope]
 * instances before constructing inputs for `SecureDtnIngress`.
 *
 * Does not trust any transport-layer state and never attempts payload decryption.
 */
class InboundEnvelopeValidator(
    private val supportedProtocolVersion: Int = DEFAULT_SUPPORTED_PROTOCOL_VERSION,
    private val maxEnvelopeBytes: Int = FrameReassemblyConfig.DEFAULT_MAX_ENVELOPE_BYTES,
) {
    init {
        require(supportedProtocolVersion > 0) { "supportedProtocolVersion must be > 0" }
        require(maxEnvelopeBytes > 0) { "maxEnvelopeBytes must be > 0" }
    }

    fun validateAndBuild(
        parsed: ParsedWireEnvelope,
        rawEnvelopeBytes: ByteArray,
    ): InboundValidationResult {
        if (rawEnvelopeBytes.isEmpty() || rawEnvelopeBytes.size > maxEnvelopeBytes) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.OVERSIZED_OR_EMPTY_ENVELOPE,
                safeReason = "Envelope byte size is empty or exceeds maxEnvelopeBytes",
            )
        }
        if (parsed.protocolVersion != supportedProtocolVersion) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.UNSUPPORTED_PROTOCOL_VERSION,
                safeReason = "Unsupported wire protocol version",
            )
        }

        val messageId = parsed.messageId
        if (messageId.isBlank() ||
            messageId.length > DefaultReplayDetector.MAX_MESSAGE_ID_LENGTH ||
            messageId.trim() != messageId ||
            messageId.any { it.isISOControl() }
        ) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.MALFORMED_MESSAGE_ID,
                safeReason = "Missing or malformed envelope message identifier",
            )
        }

        if (parsed.creationTimeMillis < 0L ||
            parsed.ttlExpiryMillis <= parsed.creationTimeMillis
        ) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.INVALID_TIMESTAMPS,
                safeReason = "Envelope timestamps or TTL range are invalid",
            )
        }

        if (parsed.priorityRaw !in 0..2 ||
            parsed.coarseCategory < 0 ||
            parsed.locationFlag !in 0..1
        ) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.INVALID_ROUTING_METADATA,
                safeReason = "Envelope priority, category, or location flag is invalid",
            )
        }

        val publicKeyBytes = parsed.senderPublicKeyBytes()
        if (publicKeyBytes.size != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.INVALID_PUBLIC_KEY,
                safeReason = "Expected 32-byte raw Ed25519 sender public key",
            )
        }
        val senderPublicKey = SigningPublicKey(publicKeyBytes)
        val rawPublicKeyOutcome = Ed25519PublicKeyCodec.extractValidatedRawBytes(senderPublicKey)
        if (rawPublicKeyOutcome is SecurityOutcome.Failure) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.INVALID_PUBLIC_KEY,
                safeReason = "Malformed sender public key",
            )
        }

        val signatureBytes = parsed.signatureBytes()
        if (signatureBytes.size != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.INVALID_SIGNATURE,
                safeReason = "Expected 64-byte Ed25519 signature",
            )
        }

        val nonceIv = parsed.nonceIvBytes()
        if (nonceIv.size != TinkAesGcmPayloadCipher.NONCE_SIZE_BYTES) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.INVALID_NONCE_IV,
                safeReason = "Expected 12-byte AES-GCM nonce",
            )
        }

        val authTag = parsed.authTagBytes()
        if (authTag.size != TinkAesGcmPayloadCipher.TAG_SIZE_BYTES) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.INVALID_AUTH_TAG,
                safeReason = "Expected 16-byte AES-GCM authentication tag",
            )
        }

        val encryptedPayload = parsed.encryptedPayloadBytes()
        if (encryptedPayload.isEmpty()) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.EMPTY_ENCRYPTED_PAYLOAD,
                safeReason = "Encrypted payload must not be empty",
            )
        }

        val canonicalSignedBytes = parsed.canonicalSignedBytes()
        if (canonicalSignedBytes.isEmpty()) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.EMPTY_CANONICAL_PAYLOAD,
                safeReason = "Canonical signed bytes must not be empty",
            )
        }

        val credentialEvidence = parsed.credentialEvidenceBytes()
        if (credentialEvidence != null && credentialEvidence.isEmpty()) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.INVALID_CREDENTIAL_EVIDENCE,
                safeReason = "Credential evidence must not be empty when present",
            )
        }

        val encapsulatedDek = parsed.encapsulatedDekBytes()
        val dec03Outcome = StrictDec03InboundEnvelopeValidator.validateAndBuild(
            Dec03InboundEnvelopeFields(
                protocolVersion = parsed.protocolVersion,
                messageId = messageId,
                senderPublicKeyBytes = publicKeyBytes,
                creationTimeMillis = parsed.creationTimeMillis,
                ttlExpiryMillis = parsed.ttlExpiryMillis,
                priorityRaw = parsed.priorityRaw,
                coarseCategory = parsed.coarseCategory,
                locationFlag = parsed.locationFlag,
                recipientKeyId = parsed.recipientKeyId,
                encapsulatedDekBytes = encapsulatedDek,
                nonceIv = nonceIv,
                authTag = authTag,
                signature = signatureBytes,
                encryptedPayload = encryptedPayload,
                transmittedCanonicalSignedBytes = canonicalSignedBytes,
                claimedCategory = parsed.claimedCategory,
                requestedOperation = parsed.requestedOperation,
                rawCredentialEvidence = credentialEvidence,
            ),
        )
        credentialEvidence?.fill(0)
        if (dec03Outcome is SecurityOutcome.Failure) {
            return InboundValidationResult.Invalid(
                code = InboundValidationCode.EMPTY_CANONICAL_PAYLOAD,
                safeReason = dec03Outcome.failure.safeMessage,
            )
        }
        val dec03Validated = (dec03Outcome as SecurityOutcome.Success).value

        val priority = when (parsed.priorityRaw) {
            2 -> DtnPriority.CRITICAL
            1 -> DtnPriority.URGENT
            else -> DtnPriority.ROUTINE
        }

        val senderIdentity = publicKeyBytes.joinToString(separator = "") { byte ->
            "%02x".format(byte.toInt() and 0xFF)
        }

        val dtnEnvelope = DtnEnvelope(
            messageId = messageId,
            protocolVersion = parsed.protocolVersion,
            senderIdentity = senderIdentity,
            creationTime = parsed.creationTimeMillis,
            ttlExpiry = parsed.ttlExpiryMillis,
            priority = priority,
            coarseCategory = parsed.coarseCategory,
            locationFlag = parsed.locationFlag,
            nonceIv = nonceIv,
            authTag = authTag,
            signature = signatureBytes,
            encryptedPayload = encryptedPayload,
            rawEnvelopeBytes = rawEnvelopeBytes.copyOf(),
            deliveryState = DtnDeliveryState.QUEUED_OFFLINE,
            recipientKeyId = parsed.recipientKeyId,
            encapsulatedDek = encapsulatedDek,
        )

        return InboundValidationResult.Valid(
            ValidatedInboundEnvelope(
                dtnEnvelope = dtnEnvelope,
                verificationRequest = dec03Validated.verificationRequest,
            ),
        )
    }

    companion object {
        const val DEFAULT_SUPPORTED_PROTOCOL_VERSION: Int = 1
    }
}
