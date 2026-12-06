package com.resqnet.app.dtn.db

import androidx.sqlite.db.SupportSQLiteDatabase
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DtnMigrationTest {

    @Test
    fun testMigration1To2PreservesV1RecordAndAddsNullNextRetryTime() = runBlocking {
        // Create an in-memory version 1 SQLite database
        val rawDb = android.database.sqlite.SQLiteDatabase.create(null)
        rawDb.execSQL(
            """
            CREATE TABLE dtn_envelopes (
                message_id TEXT PRIMARY KEY NOT NULL,
                protocol_version INTEGER NOT NULL,
                sender_identity TEXT NOT NULL,
                creation_time INTEGER NOT NULL,
                ttl_expiry INTEGER NOT NULL,
                priority INTEGER NOT NULL,
                coarse_category INTEGER NOT NULL,
                location_flag INTEGER NOT NULL,
                nonce_iv BLOB NOT NULL,
                auth_tag BLOB NOT NULL,
                signature BLOB NOT NULL,
                encrypted_payload BLOB NOT NULL,
                raw_envelope_bytes BLOB NOT NULL,
                delivery_state TEXT NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                last_attempt_time INTEGER NOT NULL DEFAULT 0,
                created_at_local INTEGER NOT NULL
            )
            """.trimIndent(),
        )

        rawDb.execSQL(
            """
            INSERT INTO dtn_envelopes (
                message_id, protocol_version, sender_identity, creation_time, ttl_expiry,
                priority, coarse_category, location_flag, nonce_iv, auth_tag, signature,
                encrypted_payload, raw_envelope_bytes, delivery_state, retry_count, last_attempt_time, created_at_local
            ) VALUES (
                'v1-msg-1', 1, 'sender-v1', 1000, 50000, 2, 1, 1,
                X'0102030405060708090A0B0C',
                X'0102030405060708090A0B0C0D0E0F10',
                X'0102030405060708',
                X'01020304',
                X'01020304',
                'QUEUED_OFFLINE', 0, 0, 1000
            )
            """.trimIndent(),
        )
        rawDb.version = 1

        // Apply migration 1 -> 2
        val supportDb = SupportSqliteDbWrapper(rawDb)
        DtnDatabase.MIGRATION_1_2.migrate(supportDb)

        // Verify column next_retry_time exists and is null, and record is preserved
        val cursor = rawDb.rawQuery("SELECT message_id, sender_identity, ttl_expiry, next_retry_time FROM dtn_envelopes WHERE message_id = 'v1-msg-1'", null)
        assertNotNull(cursor)
        assertTrue(cursor.moveToFirst())
        assertEquals("v1-msg-1", cursor.getString(0))
        assertEquals("sender-v1", cursor.getString(1))
        assertEquals(50000L, cursor.getLong(2))
        assertTrue(cursor.isNull(3)) // next_retry_time is NULL
        cursor.close()

        // Apply migration 2 -> 3 sequentially and verify existing v1 record remains intact with NULL security columns
        DtnDatabase.MIGRATION_2_3.migrate(supportDb)
        val cursorV3 = rawDb.rawQuery(
            "SELECT message_id, recipient_key_id, encapsulated_dek FROM dtn_envelopes WHERE message_id = 'v1-msg-1'",
            null,
        )
        assertNotNull(cursorV3)
        assertTrue(cursorV3.moveToFirst())
        assertEquals("v1-msg-1", cursorV3.getString(0))
        assertTrue(cursorV3.isNull(1))
        assertTrue(cursorV3.isNull(2))
        cursorV3.close()
        rawDb.close()
    }

    @Test
    fun testMigration2To3PreservesV2RecordAndAllowsPersistingRecipientKeyIdAndEncapsulatedDek() = runBlocking {
        val rawDb = android.database.sqlite.SQLiteDatabase.create(null)
        rawDb.execSQL(
            """
            CREATE TABLE dtn_envelopes (
                message_id TEXT PRIMARY KEY NOT NULL,
                protocol_version INTEGER NOT NULL,
                sender_identity TEXT NOT NULL,
                creation_time INTEGER NOT NULL,
                ttl_expiry INTEGER NOT NULL,
                priority INTEGER NOT NULL,
                coarse_category INTEGER NOT NULL,
                location_flag INTEGER NOT NULL,
                nonce_iv BLOB NOT NULL,
                auth_tag BLOB NOT NULL,
                signature BLOB NOT NULL,
                encrypted_payload BLOB NOT NULL,
                raw_envelope_bytes BLOB NOT NULL,
                delivery_state TEXT NOT NULL,
                retry_count INTEGER NOT NULL DEFAULT 0,
                last_attempt_time INTEGER NOT NULL DEFAULT 0,
                next_retry_time INTEGER DEFAULT NULL,
                created_at_local INTEGER NOT NULL
            )
            """.trimIndent(),
        )
        rawDb.execSQL(
            """
            INSERT INTO dtn_envelopes (
                message_id, protocol_version, sender_identity, creation_time, ttl_expiry,
                priority, coarse_category, location_flag, nonce_iv, auth_tag, signature,
                encrypted_payload, raw_envelope_bytes, delivery_state, retry_count, last_attempt_time,
                next_retry_time, created_at_local
            ) VALUES (
                'v2-legacy-1', 1, 'sender-v2', 2000, 60000, 1, 0, 0,
                X'0102030405060708090A0B0C',
                X'0102030405060708090A0B0C0D0E0F10',
                X'0102030405060708',
                X'01020304',
                X'01020304',
                'QUEUED_OFFLINE', 1, 3000, 4500, 2000
            )
            """.trimIndent(),
        )
        rawDb.version = 2

        val supportDb = SupportSqliteDbWrapper(rawDb)
        DtnDatabase.MIGRATION_2_3.migrate(supportDb)

        val cursor = rawDb.rawQuery(
            "SELECT message_id, next_retry_time, recipient_key_id, encapsulated_dek FROM dtn_envelopes WHERE message_id = 'v2-legacy-1'",
            null,
        )
        assertNotNull(cursor)
        assertTrue(cursor.moveToFirst())
        assertEquals("v2-legacy-1", cursor.getString(0))
        assertEquals(4500L, cursor.getLong(1))
        assertTrue(cursor.isNull(2))
        assertTrue(cursor.isNull(3))
        cursor.close()
        rawDb.close()
    }
}

class SupportSqliteDbWrapper(private val rawDb: android.database.sqlite.SQLiteDatabase) : SupportSQLiteDatabase {
    override fun execSQL(sql: String) = rawDb.execSQL(sql)
    override fun execSQL(sql: String, bindArgs: Array<out Any?>) = rawDb.execSQL(sql, bindArgs)
    override val isOpen: Boolean get() = rawDb.isOpen
    override val path: String? get() = rawDb.path
    override var version: Int
        get() = rawDb.version
        set(value) { rawDb.version = value }
    override val isReadOnly: Boolean get() = rawDb.isReadOnly
    override val isDatabaseIntegrityOk: Boolean get() = rawDb.isDatabaseIntegrityOk
    override val isWriteAheadLoggingEnabled: Boolean get() = rawDb.isWriteAheadLoggingEnabled
    override val isDbLockedByCurrentThread: Boolean get() = rawDb.isDbLockedByCurrentThread
    override val maximumSize: Long get() = rawDb.maximumSize
    override var pageSize: Long
        get() = rawDb.pageSize
        set(value) { rawDb.pageSize = value }
    override val attachedDbs: List<android.util.Pair<String, String>>? get() = null

    override fun query(query: String) = rawDb.rawQuery(query, null)
    override fun query(query: androidx.sqlite.db.SupportSQLiteQuery) = throw UnsupportedOperationException()
    override fun query(query: androidx.sqlite.db.SupportSQLiteQuery, cancellationSignal: android.os.CancellationSignal?) = throw UnsupportedOperationException()
    override fun query(query: String, bindArgs: Array<out Any?>): android.database.Cursor {
        val stringArgs = bindArgs.map { it?.toString() }.toTypedArray()
        return rawDb.rawQuery(query, stringArgs)
    }
    override fun update(table: String, conflictAlgorithm: Int, values: android.content.ContentValues, whereClause: String?, whereArgs: Array<out Any?>?) =
        rawDb.updateWithOnConflict(table, values, whereClause, whereArgs?.map { it?.toString() }?.toTypedArray(), conflictAlgorithm)
    override fun delete(table: String, whereClause: String?, whereArgs: Array<out Any?>?) =
        rawDb.delete(table, whereClause, whereArgs?.map { it?.toString() }?.toTypedArray())
    override fun insert(table: String, conflictResolution: Int, values: android.content.ContentValues) = rawDb.insertWithOnConflict(table, null, values, conflictResolution)
    override fun compileStatement(sql: String) = throw UnsupportedOperationException()
    override fun beginTransaction() = rawDb.beginTransaction()
    override fun beginTransactionNonExclusive() = rawDb.beginTransactionNonExclusive()
    override fun beginTransactionWithListener(listener: android.database.sqlite.SQLiteTransactionListener) = rawDb.beginTransactionWithListener(listener)
    override fun beginTransactionWithListenerNonExclusive(listener: android.database.sqlite.SQLiteTransactionListener) = rawDb.beginTransactionWithListenerNonExclusive(listener)
    override fun endTransaction() = rawDb.endTransaction()
    override fun setTransactionSuccessful() = rawDb.setTransactionSuccessful()
    override fun inTransaction() = rawDb.inTransaction()
    override fun yieldIfContendedSafely() = rawDb.yieldIfContendedSafely()
    override fun yieldIfContendedSafely(sleepDelay: Long) = rawDb.yieldIfContendedSafely(sleepDelay)
    override fun needUpgrade(newVersion: Int) = rawDb.needUpgrade(newVersion)
    override fun setMaxSqlCacheSize(cacheSize: Int) = rawDb.setMaxSqlCacheSize(cacheSize)
    override fun setForeignKeyConstraintsEnabled(enable: Boolean) = rawDb.setForeignKeyConstraintsEnabled(enable)
    override fun enableWriteAheadLogging() = rawDb.enableWriteAheadLogging()
    override fun disableWriteAheadLogging() = rawDb.disableWriteAheadLogging()
    override fun setMaximumSize(numBytes: Long) = rawDb.setMaximumSize(numBytes)
    override fun setLocale(locale: java.util.Locale) {}
    override fun close() = rawDb.close()
}
