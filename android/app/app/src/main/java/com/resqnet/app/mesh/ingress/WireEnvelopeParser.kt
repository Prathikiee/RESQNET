package com.resqnet.app.mesh.ingress

import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory

enum class WireParseFailureCode {
    MALFORMED_WIRE_FORMAT,
    MISSING_REQUIRED_FIELD,
    UNSUPPORTED_VERSION,
}

/**
 * Decoded wire envelope fields plus extracted canonical signed bytes for downstream validation
 * and verification.
 *
 * Concrete wire encoding (`DEC-06`) and canonical byte layout (`DEC-03`) remain OPEN pending team
 * sign-off; [WireEnvelopeParser] implementations must never infer authentication from transport state.
 */
class ParsedWireEnvelope(
    val protocolVersion: Int,
    val messageId: String,
    senderPublicKeyBytes: ByteArray,
    val creationTimeMillis: Long,
    val ttlExpiryMillis: Long,
    val priorityRaw: Int,
    val coarseCategory: Int,
    val locationFlag: Int,
    nonceIv: ByteArray,
    authTag: ByteArray,
    signature: ByteArray,
    encryptedPayload: ByteArray,
    canonicalSignedBytes: ByteArray,
    val claimedCategory: SenderCategory = SenderCategory.ANONYMOUS_CITIZEN,
    val requestedOperation: SecurityOperation = SecurityOperation.SEND_SOS,
    rawCredentialEvidence: ByteArray? = null,
    val recipientKeyId: String? = null,
    encapsulatedDek: ByteArray? = null,
) {
    private val encodedSenderPublicKey = senderPublicKeyBytes.copyOf()
    private val encodedNonceIv = nonceIv.copyOf()
    private val encodedAuthTag = authTag.copyOf()
    private val encodedSignature = signature.copyOf()
    private val encodedEncryptedPayload = encryptedPayload.copyOf()
    private val encodedCanonicalSignedBytes = canonicalSignedBytes.copyOf()
    private val encodedCredentialEvidence = rawCredentialEvidence?.copyOf()
    private val encodedEncapsulatedDek = encapsulatedDek?.copyOf()

    fun senderPublicKeyBytes(): ByteArray = encodedSenderPublicKey.copyOf()

    fun nonceIvBytes(): ByteArray = encodedNonceIv.copyOf()

    fun authTagBytes(): ByteArray = encodedAuthTag.copyOf()

    fun signatureBytes(): ByteArray = encodedSignature.copyOf()

    fun encryptedPayloadBytes(): ByteArray = encodedEncryptedPayload.copyOf()

    fun canonicalSignedBytes(): ByteArray = encodedCanonicalSignedBytes.copyOf()

    fun credentialEvidenceBytes(): ByteArray? = encodedCredentialEvidence?.copyOf()

    fun encapsulatedDekBytes(): ByteArray? = encodedEncapsulatedDek?.copyOf()

    override fun toString(): String =
        "ParsedWireEnvelope(protocolVersion=$protocolVersion, priority=$priorityRaw, " +
            "hasRecipientKeyId=${recipientKeyId != null}, hasEncapsulatedDek=${encodedEncapsulatedDek != null})"
}

sealed interface WireEnvelopeParseResult {
    data class Parsed(val envelope: ParsedWireEnvelope) : WireEnvelopeParseResult

    data class Malformed(
        val code: WireParseFailureCode,
        val safeReason: String,
    ) : WireEnvelopeParseResult
}

/**
 * Protocol boundary converting serialized wire bytes into [ParsedWireEnvelope].
 *
 * Separated cleanly from transport framing and from `SecureDtnIngress` so concrete `DEC-06`
 * serialization and `DEC-03` canonical-signed-byte extraction can plug in once approved without
 * duplicating security checks or modifying DTN/BLE discovery modules.
 */
fun interface WireEnvelopeParser {
    fun parse(rawEnvelopeBytes: ByteArray): WireEnvelopeParseResult
}
