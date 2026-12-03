package com.resqnet.app.dtn.db

import androidx.room.Database
import androidx.room.RoomDatabase
import androidx.room.migration.Migration
import androidx.sqlite.db.SupportSQLiteDatabase

@Database(
    entities = [
        DtnEnvelopeEntity::class,
        DtnDedupEntity::class,
    ],
    version = 2,
    exportSchema = false,
)
abstract class DtnDatabase : RoomDatabase() {
    abstract fun envelopeDao(): DtnEnvelopeDao
    abstract fun dedupDao(): DtnDedupDao

    companion object {
        val MIGRATION_1_2 = object : Migration(1, 2) {
            override fun migrate(db: SupportSQLiteDatabase) {
                db.execSQL("ALTER TABLE dtn_envelopes ADD COLUMN next_retry_time INTEGER DEFAULT NULL")
            }
        }
    }
}
