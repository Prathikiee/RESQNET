package com.resqnet.app.dtn.db

import androidx.room.Dao
import androidx.room.Insert
import androidx.room.OnConflictStrategy
import androidx.room.Query

@Dao
interface DtnDedupDao {
    @Insert(onConflict = OnConflictStrategy.IGNORE)
    suspend fun insertRecord(entity: DtnDedupEntity): Long

    @Query("SELECT * FROM dtn_dedup_cache WHERE message_id = :messageId")
    suspend fun getRecordById(messageId: String): DtnDedupEntity?

    @Query("DELETE FROM dtn_dedup_cache WHERE expires_at IS NOT NULL AND expires_at <= :nowMillis")
    suspend fun purgeExpiredRecords(nowMillis: Long): Int

    @Query("SELECT COUNT(*) FROM dtn_dedup_cache")
    suspend fun countRecords(): Int

    @Query("DELETE FROM dtn_dedup_cache WHERE message_id = :messageId")
    suspend fun deleteRecordById(messageId: String): Int
}
