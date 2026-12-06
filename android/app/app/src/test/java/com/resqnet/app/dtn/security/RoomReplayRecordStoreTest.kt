package com.resqnet.app.dtn.security

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.db.DtnDedupDao
import com.resqnet.app.dtn.db.DtnDedupEntity
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.replay.ReplayEntry
import com.resqnet.app.security.replay.ReplayStoreRecordOutcome
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class RoomReplayRecordStoreTest {

    private lateinit var database: DtnDatabase
    private lateinit var store: RoomReplayRecordStore

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext(),
            DtnDatabase::class.java,
        ).allowMainThreadQueries().build()
        store = RoomReplayRecordStore(database, database.dedupDao())
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun testRecordIfAbsentNewAndDuplicate() = runBlocking {
        val entry = ReplayEntry(messageId = "msg-100", firstSeenTimeMillis = 10_000L, expiresAtMillis = 50_000L)

        val firstOutcome = store.recordIfAbsent(entry)
        assertTrue(firstOutcome is SecurityOutcome.Success)
        assertEquals(ReplayStoreRecordOutcome.RecordedAsNew, (firstOutcome as SecurityOutcome.Success).value)

        val duplicateOutcome = store.recordIfAbsent(entry)
        assertTrue(duplicateOutcome is SecurityOutcome.Success)
        val value = (duplicateOutcome as SecurityOutcome.Success).value
        assertTrue(value is ReplayStoreRecordOutcome.AlreadySeen)
        assertEquals("msg-100", (value as ReplayStoreRecordOutcome.AlreadySeen).existingEntry.messageId)
    }

    @Test
    fun testConcurrentDuplicateInsertion() = runBlocking {
        val entry = ReplayEntry(messageId = "msg-concurrent", firstSeenTimeMillis = 10_000L, expiresAtMillis = 50_000L)

        // Launch multiple concurrent coroutines attempting to record the same message ID
        val deferreds = (1..5).map {
            async {
                store.recordIfAbsent(entry)
            }
        }
        val outcomes = deferreds.awaitAll()

        var newCount = 0
        var alreadySeenCount = 0

        for (outcome in outcomes) {
            assertTrue(outcome is SecurityOutcome.Success)
            when ((outcome as SecurityOutcome.Success).value) {
                ReplayStoreRecordOutcome.RecordedAsNew -> newCount++
                is ReplayStoreRecordOutcome.AlreadySeen -> alreadySeenCount++
            }
        }

        // Exactly one call must be recorded as new, and the rest must detect already seen (atomic check-and-record)
        assertEquals(1, newCount)
        assertEquals(4, alreadySeenCount)
    }

    @Test
    fun testRecordIfAbsentReplacesExpired() = runBlocking {
        val expiredEntry = ReplayEntry(messageId = "msg-exp", firstSeenTimeMillis = 10_000L, expiresAtMillis = 20_000L)
        store.recordIfAbsent(expiredEntry)

        val newEntry = ReplayEntry(messageId = "msg-exp", firstSeenTimeMillis = 30_000L, expiresAtMillis = 60_000L)
        val outcome = store.recordIfAbsent(newEntry)
        assertTrue(outcome is SecurityOutcome.Success)
        assertEquals(ReplayStoreRecordOutcome.RecordedAsNew, (outcome as SecurityOutcome.Success).value)
    }

    @Test
    fun testInsertConflictHandledGracefully() = runBlocking {
        // Simulate a DAO where insertRecord returns -1L even when getRecordById missed
        val conflictingDao = object : DtnDedupDao {
            private val realDao = database.dedupDao()
            override suspend fun insertRecord(entity: DtnDedupEntity): Long {
                realDao.insertRecord(entity)
                return -1L // Force conflict indicator
            }
            override suspend fun getRecordById(messageId: String) = realDao.getRecordById(messageId)
            override suspend fun purgeExpiredRecords(nowMillis: Long) = realDao.purgeExpiredRecords(nowMillis)
            override suspend fun countRecords() = realDao.countRecords()
            override suspend fun deleteRecordById(messageId: String) = realDao.deleteRecordById(messageId)
        }

        val conflictStore = RoomReplayRecordStore(database, conflictingDao)
        val outcome = conflictStore.recordIfAbsent(ReplayEntry("msg-conflict", 10_000L, 50_000L))
        assertTrue(outcome is SecurityOutcome.Success)
    }

    @Test
    fun testPurgeExpiredRecords() = runBlocking {
        store.recordIfAbsent(ReplayEntry("exp-1", 10_000L, 20_000L))
        store.recordIfAbsent(ReplayEntry("exp-2", 10_000L, 25_000L))
        store.recordIfAbsent(ReplayEntry("valid-1", 10_000L, 50_000L))

        val purgeOutcome = store.purgeExpired(nowMillis = 30_000L)
        assertTrue(purgeOutcome is SecurityOutcome.Success)
        assertEquals(2, (purgeOutcome as SecurityOutcome.Success).value)

        val remaining = database.dedupDao().countRecords()
        assertEquals(1, remaining)
    }

    @Test
    fun testFailClosedOnDatabaseError() = runBlocking {
        val throwingDao = object : DtnDedupDao {
            override suspend fun insertRecord(entity: DtnDedupEntity): Long {
                throw RuntimeException("SQLITE_CORRUPT: Database disk corrupt")
            }

            override suspend fun getRecordById(messageId: String): DtnDedupEntity? {
                throw RuntimeException("SQLITE_CORRUPT: Database disk corrupt")
            }

            override suspend fun purgeExpiredRecords(nowMillis: Long): Int {
                throw RuntimeException("SQLITE_CORRUPT: Database disk corrupt")
            }

            override suspend fun countRecords(): Int = 0
            override suspend fun deleteRecordById(messageId: String): Int = 0
        }

        val failingStore = RoomReplayRecordStore(database, throwingDao)
        val outcome = failingStore.recordIfAbsent(ReplayEntry("msg-fail", 1000L))

        assertTrue(outcome is SecurityOutcome.Failure)
        val failure = (outcome as SecurityOutcome.Failure).failure
        assertEquals("DTN replay persistence store failed during duplicate check", failure.safeMessage)
    }

    @Test
    fun testPreservesCoroutineCancellation() = runBlocking {
        val cancellingDao = object : DtnDedupDao {
            override suspend fun insertRecord(entity: DtnDedupEntity): Long {
                throw CancellationException("Job cancelled")
            }

            override suspend fun getRecordById(messageId: String): DtnDedupEntity? {
                throw CancellationException("Job cancelled")
            }

            override suspend fun purgeExpiredRecords(nowMillis: Long): Int {
                throw CancellationException("Job cancelled")
            }

            override suspend fun countRecords(): Int = 0
            override suspend fun deleteRecordById(messageId: String): Int = 0
        }

        val cancellingStore = RoomReplayRecordStore(database, cancellingDao)
        var caughtCancellation = false
        try {
            cancellingStore.recordIfAbsent(ReplayEntry("msg-cancel", 1000L))
        } catch (e: CancellationException) {
            caughtCancellation = true
        }
        assertTrue(caughtCancellation)
    }

    @Test
    fun testFailsClosedWhenRetryInsertAlsoFails() = runBlocking {
        val alwaysIgnoreInsertDao = object : DtnDedupDao {
            private val realDao = database.dedupDao()
            override suspend fun insertRecord(entity: DtnDedupEntity): Long = -1L
            override suspend fun getRecordById(messageId: String) = realDao.getRecordById(messageId)
            override suspend fun purgeExpiredRecords(nowMillis: Long) = realDao.purgeExpiredRecords(nowMillis)
            override suspend fun countRecords() = realDao.countRecords()
            override suspend fun deleteRecordById(messageId: String) = realDao.deleteRecordById(messageId)
        }

        val brokenStore = RoomReplayRecordStore(database, alwaysIgnoreInsertDao)
        val outcome = brokenStore.recordIfAbsent(ReplayEntry("msg-silent-insert-fail", 10_000L, 50_000L))
        assertTrue(outcome is SecurityOutcome.Failure)
    }
}
