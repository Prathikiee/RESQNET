package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.replay.DefaultReplayDetector
import java.io.ByteArrayOutputStream
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.nio.CharBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction

/**
 * Canonical priority values defined by `DEC-03` wire metadata semantics.
 */
enum class CanonicalPriority(val wireCode: Int) {
    ROUTINE(0),
    URGENT(1),
    CRITICAL(2),
    ;

    companion object {
        fun fromWireCode(code: Int): CanonicalPriority? = entries.firstOrNull { it.wireCode == code }
    }
}

/**
 * Canonical location availability flag defined by `DEC-03`.
 */
enum class CanonicalLocationFlag(val wireCode: Int) {
    AVAILABLE(0),
    UNAVAILABLE(1),
    ;

    companion object {
        fun fromWireCode(code: Int): CanonicalLocationFlag? = entries.firstOrNull { it.wireCode == code }
    }
}

/**
 * Immutable, defensively copied representation of the non-secret, immutable header fields
 * authenticated by both `DEC-03-AAD-V1` (AES-256-GCM AAD) and `DEC-03-SIG-V1` (Ed25519 input).
 *
 * Strictly excludes mutable relay/transport metadata (hop count, peer ID, RSSI, queue retries,
 * local verification outcomes).
 *
 * Validation is intentionally performed by [Dec03CanonicalCodec] so untrusted inputs fail closed
 * with sanitized [SecurityOutcome.Failure] values rather than throwing constructor exceptions.
 */
class CanonicalHeaderMetadata(
    val protocolVersion: Int = Dec03CanonicalCodec.PROTOCOL_VERSION_V1,
    val messageId: String,
    senderPublicKey: ByteArray,
    val creationTimeMillis: Long,
    val ttlExpiryMillis: Long,
    val priority: Int,
    val coarseCategory: Int = 0,
    val locationFlag: Int,
    val recipientKeyId: String? = null,
) {
    private val encodedSenderPublicKey: ByteArray = senderPublicKey.copyOf()

    val senderPublicKeySizeBytes: Int
        get() = encodedSenderPublicKey.size

    fun senderPublicKeyBytes(): ByteArray = encodedSenderPublicKey.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is CanonicalHeaderMetadata &&
                protocolVersion == other.protocolVersion &&
                messageId == other.messageId &&
                encodedSenderPublicKey.contentEquals(other.encodedSenderPublicKey) &&
                creationTimeMillis == other.creationTimeMillis &&
                ttlExpiryMillis == other.ttlExpiryMillis &&
                priority == other.priority &&
                coarseCategory == other.coarseCategory &&
                locationFlag == other.locationFlag &&
                recipientKeyId == other.recipientKeyId
            )

    override fun hashCode(): Int {
        var result = protocolVersion
        result = 31 * result + messageId.hashCode()
        result = 31 * result + encodedSenderPublicKey.contentHashCode()
        result = 31 * result + creationTimeMillis.hashCode()
        result = 31 * result + ttlExpiryMillis.hashCode()
        result = 31 * result + priority
        result = 31 * result + coarseCategory
        result = 31 * result + locationFlag
        result = 31 * result + (recipientKeyId?.hashCode() ?: 0)
        return result
    }

    override fun toString(): String =
        "CanonicalHeaderMetadata(version=$protocolVersion, messageIdLength=${messageId.length}, " +
            "senderKeyBytes=${encodedSenderPublicKey.size}, creationTimeMillis=$creationTimeMillis, " +
            "ttlExpiryMillis=$ttlExpiryMillis, priority=$priority, coarseCategory=$coarseCategory, " +
            "locationFlag=$locationFlag, hasRecipientKeyId=${recipientKeyId != null})"

    companion object {
        fun fromSecurityTypes(
            protocolVersion: Int = Dec03CanonicalCodec.PROTOCOL_VERSION_V1,
            messageId: String,
            senderPublicKey: SigningPublicKey,
            creationTimeMillis: Long,
            ttlExpiryMillis: Long,
            priority: CanonicalPriority,
            coarseCategory: Int = 0,
            locationFlag: CanonicalLocationFlag,
            recipientKeyId: KeyId? = null,
        ): CanonicalHeaderMetadata = CanonicalHeaderMetadata(
            protocolVersion = protocolVersion,
            messageId = messageId,
            senderPublicKey = senderPublicKey.toByteArray(),
            creationTimeMillis = creationTimeMillis,
            ttlExpiryMillis = ttlExpiryMillis,
            priority = priority.wireCode,
            coarseCategory = coarseCategory,
            locationFlag = locationFlag.wireCode,
            recipientKeyId = recipientKeyId?.value,
        )
    }
}

/**
 * Immutable, defensively copied input bundle for producing or validating `DEC-03-SIG-V1`
 * canonical Ed25519 signing bytes.
 */
class CanonicalSignedEnvelopeInput(
    val header: CanonicalHeaderMetadata,
    encapsulatedDek: ByteArray? = null,
    nonceIv: ByteArray,
    authTag: ByteArray,
    encryptedPayload: ByteArray,
) {
    private val encodedEncapsulatedDek: ByteArray? = encapsulatedDek?.copyOf()
    private val encodedNonceIv: ByteArray = nonceIv.copyOf()
    private val encodedAuthTag: ByteArray = authTag.copyOf()
    private val encodedEncryptedPayload: ByteArray = encryptedPayload.copyOf()

    val hasEncapsulatedDek: Boolean
        get() = encodedEncapsulatedDek != null

    val encapsulatedDekSizeBytes: Int?
        get() = encodedEncapsulatedDek?.size

    val nonceIvSizeBytes: Int
        get() = encodedNonceIv.size

    val authTagSizeBytes: Int
        get() = encodedAuthTag.size

    val encryptedPayloadSizeBytes: Int
        get() = encodedEncryptedPayload.size

    fun encapsulatedDekBytes(): ByteArray? = encodedEncapsulatedDek?.copyOf()

    fun nonceIvBytes(): ByteArray = encodedNonceIv.copyOf()

    fun authTagBytes(): ByteArray = encodedAuthTag.copyOf()

    fun encryptedPayloadBytes(): ByteArray = encodedEncryptedPayload.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is CanonicalSignedEnvelopeInput &&
                header == other.header &&
                nullableBytesEqual(encodedEncapsulatedDek, other.encodedEncapsulatedDek) &&
                encodedNonceIv.contentEquals(other.encodedNonceIv) &&
                encodedAuthTag.contentEquals(other.encodedAuthTag) &&
                encodedEncryptedPayload.contentEquals(other.encodedEncryptedPayload)
            )

    override fun hashCode(): Int {
        var result = header.hashCode()
        result = 31 * result + (encodedEncapsulatedDek?.contentHashCode() ?: 0)
        result = 31 * result + encodedNonceIv.contentHashCode()
        result = 31 * result + encodedAuthTag.contentHashCode()
        result = 31 * result + encodedEncryptedPayload.contentHashCode()
        return result
    }

    override fun toString(): String =
        "CanonicalSignedEnvelopeInput(header=$header, hasEncapsulatedDek=${encodedEncapsulatedDek != null}, " +
            "encapsulatedDekBytes=${encodedEncapsulatedDek?.size ?: 0}, " +
            "nonceIvBytes=${encodedNonceIv.size}, authTagBytes=${encodedAuthTag.size}, " +
            "encryptedPayloadBytes=${encodedEncryptedPayload.size})"

    private fun nullableBytesEqual(a: ByteArray?, b: ByteArray?): Boolean = when {
        a == null && b == null -> true
        a != null && b != null -> a.contentEquals(b)
        else -> false
    }

    companion object {
        fun fromSealedPayload(
            header: CanonicalHeaderMetadata,
            sealedPayload: AesGcmSealedPayload,
            encapsulatedDek: HpkeEncapsulatedDek? = null,
        ): CanonicalSignedEnvelopeInput = CanonicalSignedEnvelopeInput(
            header = header,
            encapsulatedDek = encapsulatedDek?.toByteArray(),
            nonceIv = sealedPayload.nonceBytes(),
            authTag = sealedPayload.authenticationTagBytes(),
            encryptedPayload = sealedPayload.ciphertextBytes(),
        )
    }
}

/**
 * Wire-encoding-independent (`DEC-06`-agnostic) deterministic binary serializer and strict validator
 * implementing the proposed `DEC-03` specification:
 * - `DEC-03-AAD-V1` for AES-256-GCM Additional Authenticated Data (`RESQNET-AAD-V1`)
 * - `DEC-03-SIG-V1` for Ed25519 canonical signed bytes (`RESQNET-SIG-V1`)
 *
 * All integers are encoded in unsigned/signed Big-Endian (network byte order), variable-length fields
 * carry explicit width-checked length prefixes, optional fields carry explicit single-byte presence
 * markers (`0x00` or `0x01`), strings use strict UTF-8 encoding/decoding, and trailing bytes or
 * cross-domain substitutions fail closed with [SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT].
 */
object Dec03CanonicalCodec {
    const val PROTOCOL_VERSION_V1: Int = 1
    const val MAX_MESSAGE_ID_CHARS: Int = DefaultReplayDetector.MAX_MESSAGE_ID_LENGTH
    const val MAX_MESSAGE_ID_UTF8_BYTES: Int = 1024
    const val MAX_RECIPIENT_KEY_ID_CHARS: Int = 256
    const val MAX_RECIPIENT_KEY_ID_UTF8_BYTES: Int = 1024
    const val MIN_ENCAPSULATED_DEK_BYTES: Int = TinkHpkeSupport.MIN_ENCAPSULATED_SIZE_BYTES
    const val MAX_ENCAPSULATED_DEK_BYTES: Int = 4096
    const val MAX_ENCRYPTED_PAYLOAD_BYTES: Int = 16 * 1024 * 1024

    private const val PRESENCE_ABSENT: Int = 0x00
    private const val PRESENCE_PRESENT: Int = 0x01

    private val AAD_DOMAIN_TAG: ByteArray = "RESQNET-AAD-V1".toByteArray(Charsets.US_ASCII)
    private val SIG_DOMAIN_TAG: ByteArray = "RESQNET-SIG-V1".toByteArray(Charsets.US_ASCII)

    /**
     * Produces deterministic `DEC-03-AAD-V1` bytes for AES-256-GCM authentication.
     */
    fun encodeAssociatedData(header: CanonicalHeaderMetadata): SecurityOutcome<ByteArray> {
        val validatedHeader = validateHeader(header)
        if (validatedHeader is SecurityOutcome.Failure) {
            return validatedHeader
        }
        val valid = (validatedHeader as SecurityOutcome.Success).value
        val output = ByteArrayOutputStream(96)
        output.write(AAD_DOMAIN_TAG)
        writeHeaderFields(output, valid)
        return SecurityOutcome.Success(output.toByteArray())
    }

    /**
     * Produces [AssociatedData] wrapping deterministic `DEC-03-AAD-V1` bytes.
     */
    fun encodeAssociatedDataValue(header: CanonicalHeaderMetadata): SecurityOutcome<AssociatedData> {
        return when (val encoded = encodeAssociatedData(header)) {
            is SecurityOutcome.Failure -> encoded
            is SecurityOutcome.Success -> SecurityOutcome.Success(AssociatedData(encoded.value))
        }
    }

    /**
     * Parses and strictly validates a `DEC-03-AAD-V1` canonical byte stream.
     * Rejects cross-domain bytes, unsupported versions, truncated frames, trailing bytes,
     * non-canonical length/presence encodings, and invalid UTF-8 sequences.
     */
    fun decodeAndValidateAssociatedData(encodedAad: ByteArray): SecurityOutcome<CanonicalHeaderMetadata> {
        val buffer = ByteBuffer.wrap(encodedAad).order(ByteOrder.BIG_ENDIAN)
        val domainResult = readAndVerifyDomainTag(buffer, AAD_DOMAIN_TAG, "DEC-03-AAD-V1")
        if (domainResult is SecurityOutcome.Failure) {
            return domainResult
        }
        val headerResult = readAndValidateHeaderFields(buffer)
        if (headerResult is SecurityOutcome.Failure) {
            return headerResult
        }
        if (buffer.hasRemaining()) {
            return malformed("Unexpected trailing bytes (${buffer.remaining()}) in DEC-03-AAD-V1 stream")
        }
        return headerResult
    }

    /**
     * Produces deterministic `DEC-03-SIG-V1` bytes for Ed25519 signature generation and verification.
     */
    fun encodeCanonicalSignedBytes(input: CanonicalSignedEnvelopeInput): SecurityOutcome<ByteArray> {
        val validatedHeader = validateHeader(input.header)
        if (validatedHeader is SecurityOutcome.Failure) {
            return validatedHeader
        }
        val validHeader = (validatedHeader as SecurityOutcome.Success).value

        val encapsulatedDek = input.encapsulatedDekBytes()
        if (encapsulatedDek != null &&
            (encapsulatedDek.size < MIN_ENCAPSULATED_DEK_BYTES || encapsulatedDek.size > MAX_ENCAPSULATED_DEK_BYTES)
        ) {
            return malformed(
                "encapsulated_dek must be between $MIN_ENCAPSULATED_DEK_BYTES and $MAX_ENCAPSULATED_DEK_BYTES bytes when present, got ${encapsulatedDek.size}",
            )
        }

        val nonceIv = input.nonceIvBytes()
        if (nonceIv.size != TinkAesGcmPayloadCipher.NONCE_SIZE_BYTES) {
            return malformed(
                "nonce_iv must be ${TinkAesGcmPayloadCipher.NONCE_SIZE_BYTES} bytes, got ${nonceIv.size}",
            )
        }

        val authTag = input.authTagBytes()
        if (authTag.size != TinkAesGcmPayloadCipher.TAG_SIZE_BYTES) {
            return malformed(
                "auth_tag must be ${TinkAesGcmPayloadCipher.TAG_SIZE_BYTES} bytes, got ${authTag.size}",
            )
        }

        val encryptedPayload = input.encryptedPayloadBytes()
        if (encryptedPayload.isEmpty() || encryptedPayload.size > MAX_ENCRYPTED_PAYLOAD_BYTES) {
            return malformed(
                "encrypted_payload must be between 1 and $MAX_ENCRYPTED_PAYLOAD_BYTES bytes, got ${encryptedPayload.size}",
            )
        }

        val output = ByteArrayOutputStream(160 + encryptedPayload.size + (encapsulatedDek?.size ?: 0))
        output.write(SIG_DOMAIN_TAG)
        writeHeaderFields(output, validHeader)
        writeOptionalBoundedBytes(output, encapsulatedDek)
        writeUint16Bytes(output, nonceIv)
        writeUint16Bytes(output, authTag)
        writeUint32Bytes(output, encryptedPayload)
        return SecurityOutcome.Success(output.toByteArray())
    }

    /**
     * Parses and strictly validates a `DEC-03-SIG-V1` canonical byte stream.
     */
    fun decodeAndValidateCanonicalSignedBytes(
        canonicalSignedBytes: ByteArray,
    ): SecurityOutcome<CanonicalSignedEnvelopeInput> {
        val buffer = ByteBuffer.wrap(canonicalSignedBytes).order(ByteOrder.BIG_ENDIAN)
        val domainResult = readAndVerifyDomainTag(buffer, SIG_DOMAIN_TAG, "DEC-03-SIG-V1")
        if (domainResult is SecurityOutcome.Failure) {
            return domainResult
        }
        val headerResult = readAndValidateHeaderFields(buffer)
        if (headerResult is SecurityOutcome.Failure) {
            return headerResult
        }
        val header = (headerResult as SecurityOutcome.Success).value

        val encapsulatedDekResult = readOptionalUint32Bytes(
            buffer = buffer,
            fieldName = "encapsulated_dek",
            minSize = MIN_ENCAPSULATED_DEK_BYTES,
            maxSize = MAX_ENCAPSULATED_DEK_BYTES,
        )
        if (encapsulatedDekResult is SecurityOutcome.Failure) {
            return encapsulatedDekResult
        }

        val nonceResult = readUint16ExactBytes(
            buffer = buffer,
            fieldName = "nonce_iv",
            expectedSize = TinkAesGcmPayloadCipher.NONCE_SIZE_BYTES,
        )
        if (nonceResult is SecurityOutcome.Failure) {
            return nonceResult
        }

        val tagResult = readUint16ExactBytes(
            buffer = buffer,
            fieldName = "auth_tag",
            expectedSize = TinkAesGcmPayloadCipher.TAG_SIZE_BYTES,
        )
        if (tagResult is SecurityOutcome.Failure) {
            return tagResult
        }

        val payloadResult = readUint32Bytes(
            buffer = buffer,
            fieldName = "encrypted_payload",
            minSize = 1,
            maxSize = MAX_ENCRYPTED_PAYLOAD_BYTES,
        )
        if (payloadResult is SecurityOutcome.Failure) {
            return payloadResult
        }

        if (buffer.hasRemaining()) {
            return malformed("Unexpected trailing bytes (${buffer.remaining()}) in DEC-03-SIG-V1 stream")
        }

        return SecurityOutcome.Success(
            CanonicalSignedEnvelopeInput(
                header = header,
                encapsulatedDek = (encapsulatedDekResult as SecurityOutcome.Success).value,
                nonceIv = (nonceResult as SecurityOutcome.Success).value,
                authTag = (tagResult as SecurityOutcome.Success).value,
                encryptedPayload = (payloadResult as SecurityOutcome.Success).value,
            ),
        )
    }

    private data class ValidatedHeaderBytes(
        val protocolVersion: Int,
        val messageIdUtf8: ByteArray,
        val senderPublicKey: ByteArray,
        val creationTimeMillis: Long,
        val ttlExpiryMillis: Long,
        val priority: Int,
        val coarseCategory: Int,
        val locationFlag: Int,
        val recipientKeyIdUtf8: ByteArray?,
    )

    private fun validateHeader(header: CanonicalHeaderMetadata): SecurityOutcome<ValidatedHeaderBytes> {
        if (header.protocolVersion != PROTOCOL_VERSION_V1) {
            return malformed(
                "Unsupported canonical protocol_version=${header.protocolVersion}; expected $PROTOCOL_VERSION_V1",
            )
        }
        val messageIdUtf8 = validateAndEncodeIdentifier(
            value = header.messageId,
            fieldName = "message_id",
            maxChars = MAX_MESSAGE_ID_CHARS,
            maxUtf8Bytes = MAX_MESSAGE_ID_UTF8_BYTES,
        )
        if (messageIdUtf8 is SecurityOutcome.Failure) {
            return messageIdUtf8
        }

        val senderPublicKey = header.senderPublicKeyBytes()
        if (senderPublicKey.size != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
            return malformed(
                "sender_public_key must be ${Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES} bytes, got ${senderPublicKey.size}",
            )
        }

        if (header.creationTimeMillis < 0L) {
            return malformed("creation_time_millis must be non-negative")
        }
        if (header.ttlExpiryMillis <= header.creationTimeMillis) {
            return malformed("ttl_expiry_millis must be strictly greater than creation_time_millis")
        }
        if (CanonicalPriority.fromWireCode(header.priority) == null) {
            return malformed("priority must be in 0..2, got ${header.priority}")
        }
        if (header.coarseCategory < 0) {
            return malformed("coarse_category must be non-negative, got ${header.coarseCategory}")
        }
        if (CanonicalLocationFlag.fromWireCode(header.locationFlag) == null) {
            return malformed("location_flag must be in 0..1, got ${header.locationFlag}")
        }

        val recipientKeyIdUtf8 = header.recipientKeyId?.let { keyId ->
            when (
                val encodedKeyId = validateAndEncodeIdentifier(
                    value = keyId,
                    fieldName = "recipient_key_id",
                    maxChars = MAX_RECIPIENT_KEY_ID_CHARS,
                    maxUtf8Bytes = MAX_RECIPIENT_KEY_ID_UTF8_BYTES,
                )
            ) {
                is SecurityOutcome.Failure -> return encodedKeyId
                is SecurityOutcome.Success -> encodedKeyId.value
            }
        }

        return SecurityOutcome.Success(
            ValidatedHeaderBytes(
                protocolVersion = header.protocolVersion,
                messageIdUtf8 = (messageIdUtf8 as SecurityOutcome.Success).value,
                senderPublicKey = senderPublicKey,
                creationTimeMillis = header.creationTimeMillis,
                ttlExpiryMillis = header.ttlExpiryMillis,
                priority = header.priority,
                coarseCategory = header.coarseCategory,
                locationFlag = header.locationFlag,
                recipientKeyIdUtf8 = recipientKeyIdUtf8,
            ),
        )
    }

    private fun validateAndEncodeIdentifier(
        value: String,
        fieldName: String,
        maxChars: Int,
        maxUtf8Bytes: Int,
    ): SecurityOutcome<ByteArray> {
        if (value.isEmpty() || value.isBlank()) {
            return malformed("$fieldName must not be blank")
        }
        if (value.trim() != value || value.first().isWhitespace() || value.last().isWhitespace()) {
            return malformed("$fieldName must not have leading or trailing whitespace")
        }
        if (value.length > maxChars) {
            return malformed("$fieldName exceeds max length of $maxChars chars")
        }
        if (value.any { it.isISOControl() || it == '\uFEFF' }) {
            return malformed("$fieldName contains disallowed ISO control characters or BOM")
        }
        val utf8Bytes = try {
            val encoder = Charsets.UTF_8
                .newEncoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
            val byteBuffer = encoder.encode(CharBuffer.wrap(value))
            ByteArray(byteBuffer.remaining()).also { byteBuffer.get(it) }
        } catch (_: CharacterCodingException) {
            return malformed("$fieldName contains non-UTF-8 characters")
        }
        if (utf8Bytes.isEmpty() || utf8Bytes.size > maxUtf8Bytes) {
            return malformed("$fieldName UTF-8 byte length must be in 1..$maxUtf8Bytes")
        }
        return SecurityOutcome.Success(utf8Bytes)
    }

    private fun decodeStrictUtf8Identifier(
        utf8Bytes: ByteArray,
        fieldName: String,
        maxChars: Int,
    ): SecurityOutcome<String> {
        val decoded = try {
            Charsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(utf8Bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            return malformed("$fieldName is not valid UTF-8")
        }
        if (decoded.isEmpty() || decoded.isBlank()) {
            return malformed("$fieldName must not decode to blank")
        }
        if (decoded.trim() != decoded || decoded.first().isWhitespace() || decoded.last().isWhitespace()) {
            return malformed("$fieldName contains leading or trailing whitespace")
        }
        if (decoded.length > maxChars) {
            return malformed("$fieldName exceeds max length of $maxChars chars")
        }
        if (decoded.any { it.isISOControl() || it == '\uFEFF' }) {
            return malformed("$fieldName contains disallowed ISO control characters or BOM")
        }
        return SecurityOutcome.Success(decoded)
    }

    private fun writeHeaderFields(output: ByteArrayOutputStream, valid: ValidatedHeaderBytes) {
        writeUint16(output, valid.protocolVersion)
        writeUint16Bytes(output, valid.messageIdUtf8)
        writeUint16Bytes(output, valid.senderPublicKey)
        writeInt64(output, valid.creationTimeMillis)
        writeInt64(output, valid.ttlExpiryMillis)
        output.write(valid.priority and 0xFF)
        writeInt32(output, valid.coarseCategory)
        output.write(valid.locationFlag and 0xFF)
        if (valid.recipientKeyIdUtf8 == null) {
            output.write(PRESENCE_ABSENT)
        } else {
            output.write(PRESENCE_PRESENT)
            writeUint16Bytes(output, valid.recipientKeyIdUtf8)
        }
    }

    private fun readAndValidateHeaderFields(buffer: ByteBuffer): SecurityOutcome<CanonicalHeaderMetadata> {
        if (buffer.remaining() < 2) {
            return malformed("Truncated protocol_version")
        }
        val protocolVersion = buffer.short.toInt() and 0xFFFF
        if (protocolVersion != PROTOCOL_VERSION_V1) {
            return malformed(
                "Unsupported canonical protocol_version=$protocolVersion; expected $PROTOCOL_VERSION_V1",
            )
        }

        val messageIdBytesResult = readUint16BoundedBytes(
            buffer = buffer,
            fieldName = "message_id",
            minSize = 1,
            maxSize = MAX_MESSAGE_ID_UTF8_BYTES,
        )
        if (messageIdBytesResult is SecurityOutcome.Failure) {
            return messageIdBytesResult
        }
        val messageIdResult = decodeStrictUtf8Identifier(
            utf8Bytes = (messageIdBytesResult as SecurityOutcome.Success).value,
            fieldName = "message_id",
            maxChars = MAX_MESSAGE_ID_CHARS,
        )
        if (messageIdResult is SecurityOutcome.Failure) {
            return messageIdResult
        }

        val senderPubKeyResult = readUint16ExactBytes(
            buffer = buffer,
            fieldName = "sender_public_key",
            expectedSize = Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES,
        )
        if (senderPubKeyResult is SecurityOutcome.Failure) {
            return senderPubKeyResult
        }

        if (buffer.remaining() < 8 + 8 + 1 + 4 + 1 + 1) {
            return malformed("Truncated fixed header fields in canonical stream")
        }
        val creationTimeMillis = buffer.long
        val ttlExpiryMillis = buffer.long
        if (creationTimeMillis < 0L) {
            return malformed("creation_time_millis must be non-negative")
        }
        if (ttlExpiryMillis <= creationTimeMillis) {
            return malformed("ttl_expiry_millis must be strictly greater than creation_time_millis")
        }

        val priority = buffer.get().toInt() and 0xFF
        if (CanonicalPriority.fromWireCode(priority) == null) {
            return malformed("Invalid priority=$priority")
        }

        val coarseCategory = buffer.int
        if (coarseCategory < 0) {
            return malformed("Invalid coarse_category=$coarseCategory")
        }

        val locationFlag = buffer.get().toInt() and 0xFF
        if (CanonicalLocationFlag.fromWireCode(locationFlag) == null) {
            return malformed("Invalid location_flag=$locationFlag")
        }

        val recipientPresence = buffer.get().toInt() and 0xFF
        val recipientKeyId: String? = when (recipientPresence) {
            PRESENCE_ABSENT -> null
            PRESENCE_PRESENT -> {
                val keyIdBytesResult = readUint16BoundedBytes(
                    buffer = buffer,
                    fieldName = "recipient_key_id",
                    minSize = 1,
                    maxSize = MAX_RECIPIENT_KEY_ID_UTF8_BYTES,
                )
                if (keyIdBytesResult is SecurityOutcome.Failure) {
                    return keyIdBytesResult
                }
                val keyIdResult = decodeStrictUtf8Identifier(
                    utf8Bytes = (keyIdBytesResult as SecurityOutcome.Success).value,
                    fieldName = "recipient_key_id",
                    maxChars = MAX_RECIPIENT_KEY_ID_CHARS,
                )
                if (keyIdResult is SecurityOutcome.Failure) {
                    return keyIdResult
                }
                (keyIdResult as SecurityOutcome.Success).value
            }

            else -> return malformed("Non-canonical recipient_key_id presence byte=$recipientPresence")
        }

        return SecurityOutcome.Success(
            CanonicalHeaderMetadata(
                protocolVersion = protocolVersion,
                messageId = (messageIdResult as SecurityOutcome.Success).value,
                senderPublicKey = (senderPubKeyResult as SecurityOutcome.Success).value,
                creationTimeMillis = creationTimeMillis,
                ttlExpiryMillis = ttlExpiryMillis,
                priority = priority,
                coarseCategory = coarseCategory,
                locationFlag = locationFlag,
                recipientKeyId = recipientKeyId,
            ),
        )
    }

    private fun readAndVerifyDomainTag(
        buffer: ByteBuffer,
        expectedTag: ByteArray,
        streamLabel: String,
    ): SecurityOutcome<Unit> {
        if (buffer.remaining() < expectedTag.size) {
            return malformed("Truncated $streamLabel domain tag")
        }
        val actualTag = ByteArray(expectedTag.size)
        buffer.get(actualTag)
        if (!actualTag.contentEquals(expectedTag)) {
            return malformed("Invalid domain tag for $streamLabel")
        }
        return SecurityOutcome.Success(Unit)
    }

    private fun writeOptionalBoundedBytes(output: ByteArrayOutputStream, value: ByteArray?) {
        if (value == null) {
            output.write(PRESENCE_ABSENT)
        } else {
            output.write(PRESENCE_PRESENT)
            writeUint32Bytes(output, value)
        }
    }

    private fun writeUint16Bytes(output: ByteArrayOutputStream, bytes: ByteArray) {
        writeUint16(output, bytes.size)
        output.write(bytes)
    }

    private fun writeUint32Bytes(output: ByteArrayOutputStream, bytes: ByteArray) {
        writeInt32(output, bytes.size)
        output.write(bytes)
    }

    private fun writeUint16(output: ByteArrayOutputStream, value: Int) {
        output.write((value ushr 8) and 0xFF)
        output.write(value and 0xFF)
    }

    private fun writeInt32(output: ByteArrayOutputStream, value: Int) {
        output.write((value ushr 24) and 0xFF)
        output.write((value ushr 16) and 0xFF)
        output.write((value ushr 8) and 0xFF)
        output.write(value and 0xFF)
    }

    private fun writeInt64(output: ByteArrayOutputStream, value: Long) {
        output.write(((value ushr 56) and 0xFF).toInt())
        output.write(((value ushr 48) and 0xFF).toInt())
        output.write(((value ushr 40) and 0xFF).toInt())
        output.write(((value ushr 32) and 0xFF).toInt())
        output.write(((value ushr 24) and 0xFF).toInt())
        output.write(((value ushr 16) and 0xFF).toInt())
        output.write(((value ushr 8) and 0xFF).toInt())
        output.write((value and 0xFF).toInt())
    }

    private fun readUint16BoundedBytes(
        buffer: ByteBuffer,
        fieldName: String,
        minSize: Int,
        maxSize: Int,
    ): SecurityOutcome<ByteArray> {
        if (buffer.remaining() < 2) {
            return malformed("Truncated $fieldName length prefix")
        }
        val length = buffer.short.toInt() and 0xFFFF
        if (length < minSize || length > maxSize) {
            return malformed("Non-canonical $fieldName length=$length (expected $minSize..$maxSize)")
        }
        if (buffer.remaining() < length) {
            return malformed("Truncated $fieldName payload: expected $length bytes, got ${buffer.remaining()}")
        }
        return SecurityOutcome.Success(ByteArray(length).also { buffer.get(it) })
    }

    private fun readUint16ExactBytes(
        buffer: ByteBuffer,
        fieldName: String,
        expectedSize: Int,
    ): SecurityOutcome<ByteArray> =
        readUint16BoundedBytes(
            buffer = buffer,
            fieldName = fieldName,
            minSize = expectedSize,
            maxSize = expectedSize,
        )

    private fun readUint32Bytes(
        buffer: ByteBuffer,
        fieldName: String,
        minSize: Int,
        maxSize: Int,
    ): SecurityOutcome<ByteArray> {
        if (buffer.remaining() < 4) {
            return malformed("Truncated $fieldName uint32 length prefix")
        }
        val unsignedLength = buffer.int.toLong() and 0xFFFFFFFFL
        if (unsignedLength < minSize.toLong() || unsignedLength > maxSize.toLong()) {
            return malformed(
                "Non-canonical $fieldName length=$unsignedLength (expected $minSize..$maxSize)",
            )
        }
        val length = unsignedLength.toInt()
        if (buffer.remaining() < length) {
            return malformed("Truncated $fieldName payload: expected $length bytes, got ${buffer.remaining()}")
        }
        return SecurityOutcome.Success(ByteArray(length).also { buffer.get(it) })
    }

    private fun readOptionalUint32Bytes(
        buffer: ByteBuffer,
        fieldName: String,
        minSize: Int,
        maxSize: Int,
    ): SecurityOutcome<ByteArray?> {
        if (buffer.remaining() < 1) {
            return malformed("Truncated $fieldName presence byte")
        }
        return when (val presence = buffer.get().toInt() and 0xFF) {
            PRESENCE_ABSENT -> SecurityOutcome.Success(null)
            PRESENCE_PRESENT -> {
                when (val result = readUint32Bytes(buffer, fieldName, minSize, maxSize)) {
                    is SecurityOutcome.Failure -> result
                    is SecurityOutcome.Success -> SecurityOutcome.Success(result.value)
                }
            }

            else -> malformed("Non-canonical $fieldName presence byte=$presence")
        }
    }

    private fun malformed(message: String): SecurityOutcome.Failure = SecurityOutcome.Failure(
        AuthenticationFailure(
            code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            safeMessage = message,
        ),
    )
}
