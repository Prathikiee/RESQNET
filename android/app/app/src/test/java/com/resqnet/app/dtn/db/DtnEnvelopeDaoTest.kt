package com.resqnet.app.dtn.db

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DtnEnvelopeDaoTest {

    private lateinit var database: DtnDatabase
    private lateinit var envelopeDao: DtnEnvelopeDao

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext(),
            DtnDatabase::class.java,
        ).allowMainThreadQueries().build()
        envelopeDao = database.envelopeDao()
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun testEnvelopeInsertAndRetrieve() = runBlocking {
        val envelope = createSampleEnvelope("msg-1", DtnPriority.URGENT, ttlExpiry = 100_000L)
        val rowId = envelopeDao.insertEnvelope(envelope.toEntity())

        assertNotNull(rowId)
        val retrieved = envelopeDao.getEnvelopeById("msg-1")
        assertNotNull(retrieved)
        assertEquals("msg-1", retrieved?.messageId)
        assertEquals(DtnPriority.URGENT.rawValue, retrieved?.priority)
        assertEquals("sender-pubkey-1", retrieved?.senderIdentity)
    }

    @Test
    fun testDuplicateMessageIdIgnored() = runBlocking {
        val envelope1 = createSampleEnvelope("msg-dup", DtnPriority.ROUTINE, ttlExpiry = 100_000L)
        val envelope2 = createSampleEnvelope("msg-dup", DtnPriority.CRITICAL, ttlExpiry = 200_000L)

        val firstInsert = envelopeDao.insertEnvelope(envelope1.toEntity())
        assertEquals(true, firstInsert > 0)

        val secondInsert = envelopeDao.insertEnvelope(envelope2.toEntity())
        assertEquals(-1L, secondInsert)

        val retrieved = envelopeDao.getEnvelopeById("msg-dup")
        assertEquals(DtnPriority.ROUTINE.rawValue, retrieved?.priority)
    }

    @Test
    fun testPendingPriorityOrdering() = runBlocking {
        val now = 10_000L
        val eRoutine = createSampleEnvelope("msg-routine", DtnPriority.ROUTINE, ttlExpiry = 50_000L, creationTime = 1_000L)
        val eCritical = createSampleEnvelope("msg-critical", DtnPriority.CRITICAL, ttlExpiry = 40_000L, creationTime = 2_000L)
        val eUrgent = createSampleEnvelope("msg-urgent", DtnPriority.URGENT, ttlExpiry = 30_000L, creationTime = 3_000L)

        envelopeDao.insertEnvelope(eRoutine.toEntity())
        envelopeDao.insertEnvelope(eCritical.toEntity())
        envelopeDao.insertEnvelope(eUrgent.toEntity())

        val pending = envelopeDao.getPendingEnvelopes(nowMillis = now, limit = 10)
        assertEquals(3, pending.size)
        assertEquals("msg-critical", pending[0].messageId)
        assertEquals("msg-urgent", pending[1].messageId)
        assertEquals("msg-routine", pending[2].messageId)
    }

    @Test
    fun testDeliveryStateUpdatesAndRetryIncrement() = runBlocking {
        val envelope = createSampleEnvelope("msg-state", DtnPriority.ROUTINE, ttlExpiry = 100_000L)
        envelopeDao.insertEnvelope(envelope.toEntity())

        envelopeDao.updateDeliveryState("msg-state", DtnDeliveryState.TRANSMITTING.name, 1000L)
        var retrieved = envelopeDao.getEnvelopeById("msg-state")
        assertEquals(DtnDeliveryState.TRANSMITTING.name, retrieved?.deliveryState)
        assertEquals(1000L, retrieved?.lastAttemptTime)

        envelopeDao.updateDeliveryStateAndRetry("msg-state", DtnDeliveryState.QUEUED_OFFLINE.name, 2, 2000L)
        retrieved = envelopeDao.getEnvelopeById("msg-state")
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, retrieved?.deliveryState)
        assertEquals(2, retrieved?.retryCount)
        assertEquals(2000L, retrieved?.lastAttemptTime)
    }

    @Test
    fun testLowestPriorityEvictionCandidates() = runBlocking {
        val eRoutine1 = createSampleEnvelope("r1", DtnPriority.ROUTINE, ttlExpiry = 100_000L, creationTime = 100L)
        val eRoutine2 = createSampleEnvelope("r2", DtnPriority.ROUTINE, ttlExpiry = 100_000L, creationTime = 200L)
        val eUrgent = createSampleEnvelope("u1", DtnPriority.URGENT, ttlExpiry = 100_000L, creationTime = 150L)
        val eCritical = createSampleEnvelope("c1", DtnPriority.CRITICAL, ttlExpiry = 100_000L, creationTime = 50L)

        envelopeDao.insertEnvelope(eRoutine1.toEntity())
        envelopeDao.insertEnvelope(eRoutine2.toEntity())
        envelopeDao.insertEnvelope(eUrgent.toEntity())
        envelopeDao.insertEnvelope(eCritical.toEntity())

        val candidates = envelopeDao.getLowestPriorityEvictionCandidates(limit = 2)
        assertEquals(2, candidates.size)
        assertEquals("r1", candidates[0].messageId)
        assertEquals("r2", candidates[1].messageId)
    }

    private fun createSampleEnvelope(
        messageId: String,
        priority: DtnPriority,
        ttlExpiry: Long,
        creationTime: Long = 1000L,
    ): DtnEnvelope = DtnEnvelope(
        messageId = messageId,
        protocolVersion = 1,
        senderIdentity = "sender-pubkey-1",
        creationTime = creationTime,
        ttlExpiry = ttlExpiry,
        priority = priority,
        coarseCategory = 1,
        locationFlag = 1,
        nonceIv = ByteArray(12) { 0x01 },
        authTag = ByteArray(16) { 0x02 },
        signature = ByteArray(64) { 0x03 },
        encryptedPayload = ByteArray(32) { 0x04 },
        rawEnvelopeBytes = ByteArray(128) { 0x05 },
        deliveryState = DtnDeliveryState.QUEUED_OFFLINE,
        retryCount = 0,
        lastAttemptTime = 0L,
        createdAtLocal = creationTime,
    )
}
