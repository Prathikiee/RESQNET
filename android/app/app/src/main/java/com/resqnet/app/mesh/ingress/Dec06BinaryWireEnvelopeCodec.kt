package com.resqnet.app.mesh.ingress

import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.SealedSosSecurityEnvelope
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * Concrete provisional `DEC-06` binary wire envelope codec (`RQW1`) implementing [WireEnvelopeParser].
 *
 * Deterministically frames all `DEC-03` fields plus optional `recipient_key_id`, optional
 * `encapsulated_dek`, sender claim category, requested operation, and optional responder credential
 * evidence in Big-Endian binary form, reconstructing exact `DEC-03-SIG-V1` canonical signed bytes
 * on decode rather than trusting unchecked caller bytes.
 *
 * Status: `IMPLEMENTED — MEDHA PROVISIONAL` (`DEC-06` remains open for full-team ratification).
 */
class Dec06BinaryWireEnvelopeCodec(
    private val maxEnvelopeBytes: Int = FrameReassemblyConfig.DEFAULT_MAX_ENVELOPE_BYTES,
) : WireEnvelopeParser {

    init {
        require(maxEnvelopeBytes > 0) { "maxEnvelopeBytes must be > 0" }
    }

    fun encodeFromSealed(
        sealedEnvelope: SealedSosSecurityEnvelope,
        rawCredentialEvidence: ByteArray? = null,
    ): SecurityOutcome<ByteArray> {
        val header = sealedEnvelope.header
        val parsed = ParsedWireEnvelope(
            protocolVersion = header.protocolVersion,
            messageId = header.messageId,
            senderPublicKeyBytes = header.senderPublicKeyBytes(),
            creationTimeMillis = header.creationTimeMillis,
            ttlExpiryMillis = header.ttlExpiryMillis,
            priorityRaw = header.priority,
            coarseCategory = header.coarseCategory,
            locationFlag = header.locationFlag,
            nonceIv = sealedEnvelope.sealedPayload.nonceBytes(),
            authTag = sealedEnvelope.sealedPayload.authenticationTagBytes(),
            signature = sealedEnvelope.signature.toByteArray(),
            encryptedPayload = sealedEnvelope.sealedPayload.ciphertextBytes(),
            canonicalSignedBytes = sealedEnvelope.canonicalSignedBytes(),
            claimedCategory = sealedEnvelope.claimedCategory,
            requestedOperation = sealedEnvelope.requestedOperation,
            rawCredentialEvidence = rawCredentialEvidence,
            recipientKeyId = header.recipientKeyId,
            encapsulatedDek = sealedEnvelope.encapsulatedDek.toByteArray(),
        )
        return encode(parsed)
    }

    fun encode(envelope: ParsedWireEnvelope): SecurityOutcome<ByteArray> {
        val evidence = envelope.credentialEvidenceBytes()
        if (evidence != null && (evidence.isEmpty() || evidence.size > MAX_CREDENTIAL_EVIDENCE_BYTES)) {
            evidence.fill(0)
            return SecurityOutcome.Failure(
                com.resqnet.app.security.failure.AuthenticationFailure(
                    code = com.resqnet.app.security.failure.SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Credential evidence size is out of bounds when present",
                ),
            )
        }

        val sigBytes = envelope.signatureBytes()
        if (sigBytes.size != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
            evidence?.fill(0)
            return SecurityOutcome.Failure(
                com.resqnet.app.security.failure.AuthenticationFailure(
                    code = com.resqnet.app.security.failure.SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Expected 64-byte Ed25519 signature",
                ),
            )
        }

        val header = CanonicalHeaderMetadata(
            protocolVersion = envelope.protocolVersion,
            messageId = envelope.messageId,
            senderPublicKey = envelope.senderPublicKeyBytes(),
            creationTimeMillis = envelope.creationTimeMillis,
            ttlExpiryMillis = envelope.ttlExpiryMillis,
            priority = envelope.priorityRaw,
            coarseCategory = envelope.coarseCategory,
            locationFlag = envelope.locationFlag,
            recipientKeyId = envelope.recipientKeyId,
        )
        val dekBytes = envelope.encapsulatedDekBytes()
        val nonce = envelope.nonceIvBytes()
        val tag = envelope.authTagBytes()
        val ciphertext = envelope.encryptedPayloadBytes()

        val canonicalCheck = Dec03CanonicalCodec.encodeCanonicalSignedBytes(
            CanonicalSignedEnvelopeInput(
                header = header,
                encapsulatedDek = dekBytes,
                nonceIv = nonce,
                authTag = tag,
                encryptedPayload = ciphertext,
            ),
        )
        if (canonicalCheck is SecurityOutcome.Failure) {
            evidence?.fill(0)
            return canonicalCheck
        }

        val messageIdUtf8 = header.messageId.toByteArray(Charsets.UTF_8)
        val recipientUtf8 = header.recipientKeyId?.toByteArray(Charsets.UTF_8)
        val out = ByteArrayOutputStream(256 + ciphertext.size + (dekBytes?.size ?: 0))
        out.write(WIRE_MAGIC)
        writeUint16(out, header.protocolVersion)
        writeUint16Bytes(out, messageIdUtf8)
        writeUint16Bytes(out, header.senderPublicKeyBytes())
        writeInt64(out, header.creationTimeMillis)
        writeInt64(out, header.ttlExpiryMillis)
        out.write(header.priority and 0xFF)
        writeInt32(out, header.coarseCategory)
        out.write(header.locationFlag and 0xFF)
        if (recipientUtf8 == null) {
            out.write(PRESENCE_ABSENT)
        } else {
            out.write(PRESENCE_PRESENT)
            writeUint16Bytes(out, recipientUtf8)
        }
        if (dekBytes == null) {
            out.write(PRESENCE_ABSENT)
        } else {
            out.write(PRESENCE_PRESENT)
            writeUint32Bytes(out, dekBytes)
        }
        writeUint16Bytes(out, nonce)
        writeUint16Bytes(out, tag)
        writeUint16Bytes(out, sigBytes)
        writeUint32Bytes(out, ciphertext)
        out.write(encodeSenderCategory(envelope.claimedCategory))
        out.write(encodeSecurityOperation(envelope.requestedOperation))
        if (evidence == null) {
            out.write(PRESENCE_ABSENT)
        } else {
            out.write(PRESENCE_PRESENT)
            writeUint32Bytes(out, evidence)
            evidence.fill(0)
        }

        val rawWire = out.toByteArray()
        if (rawWire.size > maxEnvelopeBytes) {
            return SecurityOutcome.Failure(
                com.resqnet.app.security.failure.AuthenticationFailure(
                    code = com.resqnet.app.security.failure.SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Encoded wire envelope exceeds configured maxEnvelopeBytes=$maxEnvelopeBytes",
                ),
            )
        }
        return SecurityOutcome.Success(rawWire)
    }

    override fun parse(rawEnvelopeBytes: ByteArray): WireEnvelopeParseResult {
        if (rawEnvelopeBytes.isEmpty() || rawEnvelopeBytes.size > maxEnvelopeBytes) {
            return malformed("Wire envelope length is empty or exceeds maxEnvelopeBytes")
        }
        val buffer = ByteBuffer.wrap(rawEnvelopeBytes).order(ByteOrder.BIG_ENDIAN)
        if (buffer.remaining() < WIRE_MAGIC.size + 2) {
            return malformed("Truncated wire envelope header")
        }
        val magic = ByteArray(WIRE_MAGIC.size).also { buffer.get(it) }
        if (!magic.contentEquals(WIRE_MAGIC)) {
            return malformed("Invalid wire envelope magic bytes")
        }

        val version = buffer.short.toInt() and 0xFFFF
        if (version != Dec03CanonicalCodec.PROTOCOL_VERSION_V1) {
            return WireEnvelopeParseResult.Malformed(
                code = WireParseFailureCode.UNSUPPORTED_VERSION,
                safeReason = "Unsupported wire protocol_version=$version",
            )
        }

        val messageIdBytes = readUint16Bounded(buffer, 1, Dec03CanonicalCodec.MAX_MESSAGE_ID_UTF8_BYTES)
            ?: return malformed("Malformed message_id length in wire envelope")
        val messageId = decodeStrictUtf8(messageIdBytes)
            ?: return malformed("Invalid UTF-8 message_id in wire envelope")

        val pubKey = readUint16Bounded(
            buffer,
            Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES,
            Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES,
        ) ?: return malformed("Invalid sender public key length in wire envelope")

        if (buffer.remaining() < 8 + 8 + 1 + 4 + 1 + 1) {
            return malformed("Truncated wire envelope header fields")
        }
        val creationTime = buffer.long
        val ttlExpiry = buffer.long
        val priorityRaw = buffer.get().toInt() and 0xFF
        val coarseCategory = buffer.int
        val locationFlag = buffer.get().toInt() and 0xFF

        val recipientKeyId: String? = when (buffer.get().toInt() and 0xFF) {
            PRESENCE_ABSENT -> null
            PRESENCE_PRESENT -> {
                val idBytes = readUint16Bounded(buffer, 1, Dec03CanonicalCodec.MAX_RECIPIENT_KEY_ID_UTF8_BYTES)
                    ?: return malformed("Malformed recipient_key_id length in wire envelope")
                decodeStrictUtf8(idBytes) ?: return malformed("Invalid UTF-8 recipient_key_id")
            }

            else -> return malformed("Non-canonical recipient_key_id presence flag in wire envelope")
        }

        if (buffer.remaining() < 1) {
            return malformed("Truncated encapsulated_dek presence flag")
        }
        val encapsulatedDek: ByteArray? = when (buffer.get().toInt() and 0xFF) {
            PRESENCE_ABSENT -> null
            PRESENCE_PRESENT -> readUint32Bounded(
                buffer,
                Dec03CanonicalCodec.MIN_ENCAPSULATED_DEK_BYTES,
                Dec03CanonicalCodec.MAX_ENCAPSULATED_DEK_BYTES,
            ) ?: return malformed("Malformed encapsulated_dek in wire envelope")

            else -> return malformed("Non-canonical encapsulated_dek presence flag in wire envelope")
        }

        val nonceIv = readUint16Bounded(
            buffer,
            TinkAesGcmPayloadCipher.NONCE_SIZE_BYTES,
            TinkAesGcmPayloadCipher.NONCE_SIZE_BYTES,
        ) ?: return malformed("Malformed nonce_iv in wire envelope")

        val authTag = readUint16Bounded(
            buffer,
            TinkAesGcmPayloadCipher.TAG_SIZE_BYTES,
            TinkAesGcmPayloadCipher.TAG_SIZE_BYTES,
        ) ?: return malformed("Malformed auth_tag in wire envelope")

        val signature = readUint16Bounded(
            buffer,
            Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES,
            Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES,
        ) ?: return malformed("Malformed signature in wire envelope")

        val encryptedPayload = readUint32Bounded(
            buffer,
            1,
            minOf(Dec03CanonicalCodec.MAX_ENCRYPTED_PAYLOAD_BYTES, maxEnvelopeBytes),
        ) ?: return malformed("Malformed encrypted_payload in wire envelope")

        if (buffer.remaining() < 3) {
            return malformed("Truncated wire routing claim trailer")
        }
        val claimedCategory = decodeSenderCategory(buffer.get().toInt() and 0xFF)
            ?: return malformed("Unsupported sender claimedCategory code in wire envelope")
        val requestedOp = decodeSecurityOperation(buffer.get().toInt() and 0xFF)
            ?: return malformed("Unsupported requestedOperation code in wire envelope")

        val rawCredentialEvidence: ByteArray? = when (buffer.get().toInt() and 0xFF) {
            PRESENCE_ABSENT -> null
            PRESENCE_PRESENT -> readUint32Bounded(buffer, 1, MAX_CREDENTIAL_EVIDENCE_BYTES)
                ?: return malformed("Malformed credential evidence in wire envelope")

            else -> return malformed("Non-canonical credential_evidence presence flag")
        }

        if (buffer.hasRemaining()) {
            return malformed("Unexpected trailing bytes (${buffer.remaining()}) in wire envelope")
        }

        val header = CanonicalHeaderMetadata(
            protocolVersion = version,
            messageId = messageId,
            senderPublicKey = pubKey,
            creationTimeMillis = creationTime,
            ttlExpiryMillis = ttlExpiry,
            priority = priorityRaw,
            coarseCategory = coarseCategory,
            locationFlag = locationFlag,
            recipientKeyId = recipientKeyId,
        )
        val canonicalOutcome = Dec03CanonicalCodec.encodeCanonicalSignedBytes(
            CanonicalSignedEnvelopeInput(
                header = header,
                encapsulatedDek = encapsulatedDek,
                nonceIv = nonceIv,
                authTag = authTag,
                encryptedPayload = encryptedPayload,
            ),
        )
        if (canonicalOutcome is SecurityOutcome.Failure) {
            rawCredentialEvidence?.fill(0)
            return WireEnvelopeParseResult.Malformed(
                code = WireParseFailureCode.MALFORMED_WIRE_FORMAT,
                safeReason = canonicalOutcome.failure.safeMessage,
            )
        }
        val canonicalSignedBytes = (canonicalOutcome as SecurityOutcome.Success).value

        val parsedEnvelope = ParsedWireEnvelope(
            protocolVersion = version,
            messageId = messageId,
            senderPublicKeyBytes = pubKey,
            creationTimeMillis = creationTime,
            ttlExpiryMillis = ttlExpiry,
            priorityRaw = priorityRaw,
            coarseCategory = coarseCategory,
            locationFlag = locationFlag,
            nonceIv = nonceIv,
            authTag = authTag,
            signature = signature,
            encryptedPayload = encryptedPayload,
            canonicalSignedBytes = canonicalSignedBytes,
            claimedCategory = claimedCategory,
            requestedOperation = requestedOp,
            rawCredentialEvidence = rawCredentialEvidence,
            recipientKeyId = recipientKeyId,
            encapsulatedDek = encapsulatedDek,
        )
        rawCredentialEvidence?.fill(0)
        return WireEnvelopeParseResult.Parsed(parsedEnvelope)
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

    private fun encodeSenderCategory(category: SenderCategory): Int = when (category) {
        SenderCategory.ANONYMOUS_CITIZEN -> 0
        SenderCategory.REGISTERED_CITIZEN -> 1
        SenderCategory.AUTHORIZED_RESPONDER -> 2
        SenderCategory.UNKNOWN -> 3
    }

    private fun decodeSenderCategory(code: Int): SenderCategory? = when (code) {
        0 -> SenderCategory.ANONYMOUS_CITIZEN
        1 -> SenderCategory.REGISTERED_CITIZEN
        2 -> SenderCategory.AUTHORIZED_RESPONDER
        3 -> SenderCategory.UNKNOWN
        else -> null
    }

    private fun encodeSecurityOperation(op: SecurityOperation): Int = when (op) {
        SecurityOperation.SEND_SOS -> 0
        SecurityOperation.RESPONDER_ONLY_OPERATION -> 1
    }

    private fun decodeSecurityOperation(code: Int): SecurityOperation? = when (code) {
        0 -> SecurityOperation.SEND_SOS
        1 -> SecurityOperation.RESPONDER_ONLY_OPERATION
        else -> null
    }

    private fun readUint16Bounded(buffer: ByteBuffer, min: Int, max: Int): ByteArray? {
        if (buffer.remaining() < 2) return null
        val len = buffer.short.toInt() and 0xFFFF
        if (len < min || len > max || buffer.remaining() < len) return null
        return ByteArray(len).also { buffer.get(it) }
    }

    private fun readUint32Bounded(buffer: ByteBuffer, min: Int, max: Int): ByteArray? {
        if (buffer.remaining() < 4) return null
        val unsignedLen = buffer.int.toLong() and 0xFFFFFFFFL
        if (unsignedLen < min.toLong() || unsignedLen > max.toLong()) return null
        val len = unsignedLen.toInt()
        if (buffer.remaining() < len) return null
        return ByteArray(len).also { buffer.get(it) }
    }

    private fun writeUint16Bytes(out: ByteArrayOutputStream, bytes: ByteArray) {
        writeUint16(out, bytes.size)
        out.write(bytes)
    }

    private fun writeUint32Bytes(out: ByteArrayOutputStream, bytes: ByteArray) {
        writeInt32(out, bytes.size)
        out.write(bytes)
    }

    private fun writeUint16(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun writeInt32(out: ByteArrayOutputStream, value: Int) {
        out.write((value ushr 24) and 0xFF)
        out.write((value ushr 16) and 0xFF)
        out.write((value ushr 8) and 0xFF)
        out.write(value and 0xFF)
    }

    private fun writeInt64(out: ByteArrayOutputStream, value: Long) {
        out.write(((value ushr 56) and 0xFF).toInt())
        out.write(((value ushr 48) and 0xFF).toInt())
        out.write(((value ushr 40) and 0xFF).toInt())
        out.write(((value ushr 32) and 0xFF).toInt())
        out.write(((value ushr 24) and 0xFF).toInt())
        out.write(((value ushr 16) and 0xFF).toInt())
        out.write(((value ushr 8) and 0xFF).toInt())
        out.write((value and 0xFF).toInt())
    }

    private fun malformed(reason: String): WireEnvelopeParseResult.Malformed =
        WireEnvelopeParseResult.Malformed(
            code = WireParseFailureCode.MALFORMED_WIRE_FORMAT,
            safeReason = reason,
        )

    companion object {
        private val WIRE_MAGIC: ByteArray = byteArrayOf(0x52, 0x51, 0x57, 0x31) // "RQW1"
        private const val PRESENCE_ABSENT: Int = 0x00
        private const val PRESENCE_PRESENT: Int = 0x01
        private const val MAX_CREDENTIAL_EVIDENCE_BYTES: Int = 8192
    }
}
