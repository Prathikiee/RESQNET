package com.resqnet.app.dtn.model

import com.resqnet.app.dtn.db.DtnEnvelopeEntity

/**
 * Domain model representing a verified DTN envelope.
 */
data class DtnEnvelope(
    val messageId: String,
    val protocolVersion: Int = 1,
    val senderIdentity: String,
    val creationTime: Long,
    val ttlExpiry: Long,
    val priority: DtnPriority,
    val coarseCategory: Int,
    val locationFlag: Int,
    val nonceIv: ByteArray,
    val authTag: ByteArray,
    val signature: ByteArray,
    val encryptedPayload: ByteArray,
    val rawEnvelopeBytes: ByteArray,
    val deliveryState: DtnDeliveryState = DtnDeliveryState.QUEUED_OFFLINE,
    val retryCount: Int = 0,
    val lastAttemptTime: Long = 0L,
    val nextRetryTime: Long? = null,
    val createdAtLocal: Long = System.currentTimeMillis(),
    val recipientKeyId: String? = null,
    val encapsulatedDek: ByteArray? = null,
) {
    /**
     * Legacy pre-v3 or unsealed records carry null/undersized [encapsulatedDek] and must never be
     * accepted as valid HPKE-sealed `DEC-03` payloads by gateway decryption paths.
     */
    fun hasValidDec03EncapsulationMetadata(): Boolean {
        val dek = encapsulatedDek ?: return false
        return dek.size >= 48 && dek.size <= 4096
    }

    fun toEntity(): DtnEnvelopeEntity = DtnEnvelopeEntity(
        messageId = messageId,
        protocolVersion = protocolVersion,
        senderIdentity = senderIdentity,
        creationTime = creationTime,
        ttlExpiry = ttlExpiry,
        priority = priority.rawValue,
        coarseCategory = coarseCategory,
        locationFlag = locationFlag,
        nonceIv = nonceIv.copyOf(),
        authTag = authTag.copyOf(),
        signature = signature.copyOf(),
        encryptedPayload = encryptedPayload.copyOf(),
        rawEnvelopeBytes = rawEnvelopeBytes.copyOf(),
        deliveryState = deliveryState.name,
        retryCount = retryCount,
        lastAttemptTime = lastAttemptTime,
        nextRetryTime = nextRetryTime,
        createdAtLocal = createdAtLocal,
        recipientKeyId = recipientKeyId,
        encapsulatedDek = encapsulatedDek?.copyOf(),
    )

    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as DtnEnvelope

        if (messageId != other.messageId) return false
        if (protocolVersion != other.protocolVersion) return false
        if (senderIdentity != other.senderIdentity) return false
        if (creationTime != other.creationTime) return false
        if (ttlExpiry != other.ttlExpiry) return false
        if (priority != other.priority) return false
        if (coarseCategory != other.coarseCategory) return false
        if (locationFlag != other.locationFlag) return false
        if (!nonceIv.contentEquals(other.nonceIv)) return false
        if (!authTag.contentEquals(other.authTag)) return false
        if (!signature.contentEquals(other.signature)) return false
        if (!encryptedPayload.contentEquals(other.encryptedPayload)) return false
        if (!rawEnvelopeBytes.contentEquals(other.rawEnvelopeBytes)) return false
        if (deliveryState != other.deliveryState) return false
        if (retryCount != other.retryCount) return false
        if (lastAttemptTime != other.lastAttemptTime) return false
        if (nextRetryTime != other.nextRetryTime) return false
        if (createdAtLocal != other.createdAtLocal) return false
        if (recipientKeyId != other.recipientKeyId) return false
        if (!nullableBytesEqual(encapsulatedDek, other.encapsulatedDek)) return false

        return true
    }

    override fun hashCode(): Int {
        var result = messageId.hashCode()
        result = 31 * result + protocolVersion
        result = 31 * result + senderIdentity.hashCode()
        result = 31 * result + creationTime.hashCode()
        result = 31 * result + ttlExpiry.hashCode()
        result = 31 * result + priority.hashCode()
        result = 31 * result + coarseCategory
        result = 31 * result + locationFlag
        result = 31 * result + nonceIv.contentHashCode()
        result = 31 * result + authTag.contentHashCode()
        result = 31 * result + signature.contentHashCode()
        result = 31 * result + encryptedPayload.contentHashCode()
        result = 31 * result + rawEnvelopeBytes.contentHashCode()
        result = 31 * result + deliveryState.hashCode()
        result = 31 * result + retryCount
        result = 31 * result + lastAttemptTime.hashCode()
        result = 31 * result + (nextRetryTime?.hashCode() ?: 0)
        result = 31 * result + createdAtLocal.hashCode()
        result = 31 * result + (recipientKeyId?.hashCode() ?: 0)
        result = 31 * result + (encapsulatedDek?.contentHashCode() ?: 0)
        return result
    }

    private fun nullableBytesEqual(a: ByteArray?, b: ByteArray?): Boolean = when {
        a == null && b == null -> true
        a != null && b != null -> a.contentEquals(b)
        else -> false
    }

    companion object {
        fun fromEntity(entity: DtnEnvelopeEntity): DtnEnvelope = DtnEnvelope(
            messageId = entity.messageId,
            protocolVersion = entity.protocolVersion,
            senderIdentity = entity.senderIdentity,
            creationTime = entity.creationTime,
            ttlExpiry = entity.ttlExpiry,
            priority = DtnPriority.fromInt(entity.priority),
            coarseCategory = entity.coarseCategory,
            locationFlag = entity.locationFlag,
            nonceIv = entity.nonceIv,
            authTag = entity.authTag,
            signature = entity.signature,
            encryptedPayload = entity.encryptedPayload,
            rawEnvelopeBytes = entity.rawEnvelopeBytes,
            deliveryState = DtnDeliveryState.fromString(entity.deliveryState),
            retryCount = entity.retryCount,
            lastAttemptTime = entity.lastAttemptTime,
            nextRetryTime = entity.nextRetryTime,
            createdAtLocal = entity.createdAtLocal,
            recipientKeyId = entity.recipientKeyId,
            encapsulatedDek = entity.encapsulatedDek?.copyOf(),
        )
    }
}
