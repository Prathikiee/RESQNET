package com.resqnet.app.dtn.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Room SQLite table storing encrypted DTN message envelopes.
 *
 * Emergency payloads remain encrypted; only metadata required for priority queueing,
 * expiry management, and forwarding disposition is indexed.
 */
@Entity(
    tableName = "dtn_envelopes",
    indices = [
        Index(value = ["priority", "ttl_expiry"], name = "idx_dtn_priority_ttl"),
        Index(value = ["delivery_state"], name = "idx_dtn_state"),
    ],
)
data class DtnEnvelopeEntity(
    @PrimaryKey
    @ColumnInfo(name = "message_id")
    val messageId: String,

    @ColumnInfo(name = "protocol_version")
    val protocolVersion: Int,

    @ColumnInfo(name = "sender_identity")
    val senderIdentity: String,

    @ColumnInfo(name = "creation_time")
    val creationTime: Long,

    @ColumnInfo(name = "ttl_expiry")
    val ttlExpiry: Long,

    @ColumnInfo(name = "priority")
    val priority: Int,

    @ColumnInfo(name = "coarse_category")
    val coarseCategory: Int,

    @ColumnInfo(name = "location_flag")
    val locationFlag: Int,

    @ColumnInfo(name = "nonce_iv")
    val nonceIv: ByteArray,

    @ColumnInfo(name = "auth_tag")
    val authTag: ByteArray,

    @ColumnInfo(name = "signature")
    val signature: ByteArray,

    @ColumnInfo(name = "encrypted_payload")
    val encryptedPayload: ByteArray,

    @ColumnInfo(name = "raw_envelope_bytes")
    val rawEnvelopeBytes: ByteArray,

    @ColumnInfo(name = "delivery_state")
    val deliveryState: String,

    @ColumnInfo(name = "retry_count")
    val retryCount: Int = 0,

    @ColumnInfo(name = "last_attempt_time")
    val lastAttemptTime: Long = 0L,

    @ColumnInfo(name = "next_retry_time")
    val nextRetryTime: Long? = null,

    @ColumnInfo(name = "created_at_local")
    val createdAtLocal: Long,

    @ColumnInfo(name = "recipient_key_id")
    val recipientKeyId: String? = null,

    @ColumnInfo(name = "encapsulated_dek")
    val encapsulatedDek: ByteArray? = null,
) {
    override fun equals(other: Any?): Boolean {
        if (this === other) return true
        if (javaClass != other?.javaClass) return false

        other as DtnEnvelopeEntity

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
        result = 31 * result + priority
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
}
