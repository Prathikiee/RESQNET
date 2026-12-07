package com.resqnet.app.dtn.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query
import kotlinx.coroutines.flow.Flow

@Dao
interface DtnEnvelopeDao {
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertEnvelope(entity: DtnEnvelopeEntity): Long

    @Query("SELECT * FROM dtn_envelopes WHERE message_id = :messageId")
    suspend fun getEnvelopeById(messageId: String): DtnEnvelopeEntity?

    @Query("SELECT * FROM dtn_envelopes ORDER BY created_at_local DESC")
    fun observeAllEnvelopes(): Flow<List<DtnEnvelopeEntity>>

    @Query("SELECT * FROM dtn_envelopes ORDER BY created_at_local DESC")
    suspend fun getAllEnvelopes(): List<DtnEnvelopeEntity>

    @Query(
        "SELECT * FROM dtn_envelopes " +
            "WHERE delivery_state = 'QUEUED_OFFLINE' AND ttl_expiry > :nowMillis " +
            "AND (next_retry_time IS NULL OR next_retry_time <= :nowMillis) " +
            "ORDER BY priority DESC, ttl_expiry ASC " +
            "LIMIT :limit",
    )
    suspend fun getPendingEnvelopes(nowMillis: Long, limit: Int): List<DtnEnvelopeEntity>

    @Query(
        "UPDATE dtn_envelopes " +
            "SET delivery_state = :newState, last_attempt_time = :lastAttemptTime " +
            "WHERE message_id = :messageId",
    )
    suspend fun updateDeliveryState(
        messageId: String,
        newState: String,
        lastAttemptTime: Long,
    ): Int

    @Query(
        "UPDATE dtn_envelopes " +
            "SET delivery_state = :newState, last_attempt_time = :lastAttemptTime, next_retry_time = NULL " +
            "WHERE message_id = :messageId AND delivery_state = 'TRANSMITTING'",
    )
    suspend fun updateDeliveryStateIfTransmitting(
        messageId: String,
        newState: String,
        lastAttemptTime: Long,
    ): Int

    @Query(
        "UPDATE dtn_envelopes " +
            "SET delivery_state = 'TRANSMITTING', last_attempt_time = :lastAttemptTime, next_retry_time = NULL " +
            "WHERE message_id = :messageId AND delivery_state = 'QUEUED_OFFLINE' " +
            "AND ttl_expiry > :lastAttemptTime",
    )
    suspend fun claimEnvelopeForTransmission(
        messageId: String,
        lastAttemptTime: Long,
    ): Int

    @Query(
        "UPDATE dtn_envelopes " +
            "SET delivery_state = :newState, retry_count = :retryCount, last_attempt_time = :lastAttemptTime, next_retry_time = :nextRetryTime " +
            "WHERE message_id = :messageId AND delivery_state = 'TRANSMITTING'",
    )
    suspend fun updateDeliveryStateRetryAndNextRetry(
        messageId: String,
        newState: String,
        retryCount: Int,
        lastAttemptTime: Long,
        nextRetryTime: Long?,
    ): Int

    suspend fun updateDeliveryStateAndRetry(
        messageId: String,
        newState: String,
        retryCount: Int,
        lastAttemptTime: Long,
    ): Int = updateDeliveryStateRetryAndNextRetry(messageId, newState, retryCount, lastAttemptTime, null)

    @Query(
        "UPDATE dtn_envelopes " +
            "SET delivery_state = 'QUEUED_OFFLINE' " +
            "WHERE delivery_state = 'TRANSMITTING'",
    )
    suspend fun resetTransmittingToQueued(): Int

    @Query(
        "UPDATE dtn_envelopes " +
            "SET delivery_state = 'EXPIRED' " +
            "WHERE ttl_expiry <= :nowMillis AND delivery_state NOT IN ('EXPIRED', 'DELIVERED_TO_GATEWAY', 'FORWARDED_TO_PEER')",
    )
    suspend fun markExpiredEnvelopes(nowMillis: Long): Int

    @Query(
        "DELETE FROM dtn_envelopes " +
            "WHERE delivery_state = 'EXPIRED' OR ttl_expiry <= :nowMillis",
    )
    suspend fun purgeExpiredEnvelopes(nowMillis: Long): Int

    @Query("SELECT COUNT(*) FROM dtn_envelopes")
    suspend fun countEnvelopes(): Int

    @Query(
        "SELECT COUNT(*) FROM dtn_envelopes " +
            "WHERE delivery_state IN ('QUEUED_OFFLINE', 'TRANSMITTING') AND ttl_expiry > :nowMillis",
    )
    suspend fun countActiveEnvelopes(nowMillis: Long): Int

    @Query(
        "SELECT * FROM dtn_envelopes " +
            "WHERE priority < 2 AND delivery_state = 'QUEUED_OFFLINE' " +
            "ORDER BY priority ASC, creation_time ASC " +
            "LIMIT :limit",
    )
    suspend fun getLowestPriorityEvictionCandidates(limit: Int): List<DtnEnvelopeEntity>

    @Query("DELETE FROM dtn_envelopes WHERE message_id IN (:ids)")
    suspend fun deleteEnvelopesByIds(ids: List<String>): Int

    @Query("DELETE FROM dtn_envelopes WHERE message_id = :messageId")
    suspend fun deleteEnvelopeById(messageId: String): Int
}
