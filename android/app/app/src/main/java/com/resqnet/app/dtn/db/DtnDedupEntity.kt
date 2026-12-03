package com.resqnet.app.dtn.db

import androidx.room.ColumnInfo
import androidx.room.Entity
import androidx.room.Index
import androidx.room.PrimaryKey

/**
 * Deduplication record table surviving application restarts to prevent message re-ingestion.
 */
@Entity(
    tableName = "dtn_dedup_cache",
    indices = [
        Index(value = ["expires_at"], name = "idx_dedup_expiry"),
    ],
)
data class DtnDedupEntity(
    @PrimaryKey
    @ColumnInfo(name = "message_id")
    val messageId: String,

    @ColumnInfo(name = "first_seen_time")
    val firstSeenTime: Long,

    @ColumnInfo(name = "expires_at")
    val expiresAt: Long?,
)
