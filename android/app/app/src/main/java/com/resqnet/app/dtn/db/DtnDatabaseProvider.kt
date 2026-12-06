package com.resqnet.app.dtn.db

import android.content.Context
import androidx.annotation.VisibleForTesting
import androidx.room.Room

/**
 * Thread-safe singleton provider for the persistent SQLite Room [DtnDatabase] instance.
 * Registers [DtnDatabase.MIGRATION_1_2] and [DtnDatabase.MIGRATION_2_3] and uses stable filename "resqnet_dtn.db".
 * Destructive migration is explicitly disallowed.
 */
object DtnDatabaseProvider {
    @Volatile
    private var INSTANCE: DtnDatabase? = null

    fun getInstance(context: Context): DtnDatabase {
        return INSTANCE ?: synchronized(this) {
            INSTANCE ?: buildDatabase(context.applicationContext).also { INSTANCE = it }
        }
    }

    private fun buildDatabase(context: Context): DtnDatabase {
        return Room.databaseBuilder(
            context,
            DtnDatabase::class.java,
            DATABASE_NAME,
        )
            .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
            .build()
    }

    @VisibleForTesting
    internal fun resetForTesting() {
        synchronized(this) {
            INSTANCE?.close()
            INSTANCE = null
        }
    }

    const val DATABASE_NAME: String = "resqnet_dtn.db"
}
