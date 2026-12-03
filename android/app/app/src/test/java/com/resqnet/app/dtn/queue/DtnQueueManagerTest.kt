package com.resqnet.app.dtn.queue

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DtnQueueManagerTest {

    private lateinit var database: DtnDatabase
    private var simulatedTime: Long = 10_000L
    private lateinit var queueManager: DtnQueueManager

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext(),
            DtnDatabase::class.java,
        ).addMigrations(DtnDatabase.MIGRATION_1_2)
            .allowMainThreadQueries()
            .build()

        queueManager = DtnQueueManager(
            database = database,
            maxCapacity = 3,
            maxRetries = 3,
            currentTimeMillis = { simulatedTime },
        )
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun testPriorityQueueOrdering() = runBlocking {
        database.envelopeDao().insertEnvelope(createSampleEnvelope("r1", DtnPriority.ROUTINE, 50_000L).toEntity())
        database.envelopeDao().insertEnvelope(createSampleEnvelope("c1", DtnPriority.CRITICAL, 50_000L).toEntity())
        database.envelopeDao().insertEnvelope(createSampleEnvelope("u1", DtnPriority.URGENT, 50_000L).toEntity())

        val pending = queueManager.getPendingEnvelopesForTransmission(limit = 10)
        assertEquals(3, pending.size)
        assertEquals("c1", pending[0].messageId)
        assertEquals("u1", pending[1].messageId)
        assertEquals("r1", pending[2].messageId)
    }

    @Test
    fun testTtlExpiryAndPurge() = runBlocking {
        val valid = createSampleEnvelope("valid", DtnPriority.URGENT, ttlExpiry = 30_000L)
        val expired = createSampleEnvelope("expired", DtnPriority.URGENT, ttlExpiry = 5_000L)

        database.envelopeDao().insertEnvelope(valid.toEntity())
        database.envelopeDao().insertEnvelope(expired.toEntity())

        val purged = queueManager.purgeExpiredMessages(nowMillis = 10_000L)
        assertEquals(1, purged)

        val pending = queueManager.getPendingEnvelopesForTransmission(limit = 10)
        assertEquals(1, pending.size)
        assertEquals("valid", pending[0].messageId)
    }

    @Test
    fun testApplicationRestartRecoveryPreservesRetryTimestamp() = runBlocking {
        val msg = createSampleEnvelope("retry-persist", DtnPriority.CRITICAL, ttlExpiry = 50_000L)
            .copy(deliveryState = DtnDeliveryState.TRANSMITTING, retryCount = 1, nextRetryTime = 25_000L)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        val recoveredCount = queueManager.initializeOnStartup()
        assertEquals(1, recoveredCount)

        val saved = database.envelopeDao().getEnvelopeById("retry-persist")
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, saved?.deliveryState)
        assertEquals(1, saved?.retryCount)
        assertEquals(25_000L, saved?.nextRetryTime)
    }

    @Test
    fun testFailedMessageIneligibleBeforeNextRetryTimeAndEligibleAfter() = runBlocking {
        val msg = createSampleEnvelope("backoff-msg", DtnPriority.URGENT, ttlExpiry = 100_000L)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        assertTrue(queueManager.onTransmissionStarted("backoff-msg"))
        simulatedTime = 10_000L
        queueManager.onTransmissionFailed("backoff-msg")

        val saved = database.envelopeDao().getEnvelopeById("backoff-msg")
        assertEquals(1, saved?.retryCount)
        assertNotNull(saved?.nextRetryTime)
        val nextRetry = saved?.nextRetryTime!!

        simulatedTime = 10_000L
        var pending = queueManager.getPendingEnvelopesForTransmission(limit = 10)
        assertTrue(pending.isEmpty())

        simulatedTime = nextRetry + 1
        pending = queueManager.getPendingEnvelopesForTransmission(limit = 10)
        assertEquals(1, pending.size)
        assertEquals("backoff-msg", pending[0].messageId)
        assertTrue(queueManager.onTransmissionStarted("backoff-msg"))
        val claimed = database.envelopeDao().getEnvelopeById("backoff-msg")
        assertNull(claimed?.nextRetryTime)
    }

    @Test
    fun testTransmissionLifecycleAndMaxRetries() = runBlocking {
        val msg = createSampleEnvelope("retry-msg", DtnPriority.ROUTINE, 50_000L)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        val claimed = queueManager.onTransmissionStarted("retry-msg")
        assertTrue(claimed)
        var saved = database.envelopeDao().getEnvelopeById("retry-msg")
        assertEquals(DtnDeliveryState.TRANSMITTING.name, saved?.deliveryState)

        // Retry 1
        queueManager.onTransmissionFailed("retry-msg")
        saved = database.envelopeDao().getEnvelopeById("retry-msg")
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, saved?.deliveryState)
        assertEquals(1, saved?.retryCount)

        // Retry 2
        assertTrue(queueManager.onTransmissionStarted("retry-msg"))
        queueManager.onTransmissionFailed("retry-msg")
        saved = database.envelopeDao().getEnvelopeById("retry-msg")
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, saved?.deliveryState)
        assertEquals(2, saved?.retryCount)

        // Retry 3 -> hits maxRetries = 3 -> transitions to FAILED
        assertTrue(queueManager.onTransmissionStarted("retry-msg"))
        queueManager.onTransmissionFailed("retry-msg")
        saved = database.envelopeDao().getEnvelopeById("retry-msg")
        assertEquals(DtnDeliveryState.FAILED.name, saved?.deliveryState)
        assertEquals(3, saved?.retryCount)
        assertNull(saved?.nextRetryTime)
    }

    @Test
    fun testValidTransmittingMessageCanStillBeRetried() = runBlocking {
        val msg = createSampleEnvelope("valid-retry", DtnPriority.URGENT, 50_000L)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        assertTrue(queueManager.onTransmissionStarted("valid-retry"))
        queueManager.onTransmissionFailed("valid-retry")

        val saved = database.envelopeDao().getEnvelopeById("valid-retry")
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, saved?.deliveryState)
        assertEquals(1, saved?.retryCount)
    }

    @Test
    fun testDelayedFailureCannotOverwriteDeliveredToGateway() = runBlocking {
        val msg = createSampleEnvelope("term-msg", DtnPriority.ROUTINE, 50_000L)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        assertTrue(queueManager.onTransmissionStarted("term-msg"))
        queueManager.onTransmissionSuccess("term-msg", reachedGateway = true)

        var saved = database.envelopeDao().getEnvelopeById("term-msg")
        assertEquals(DtnDeliveryState.DELIVERED_TO_GATEWAY.name, saved?.deliveryState)

        // Stale/delayed failure callback
        queueManager.onTransmissionFailed("term-msg")

        saved = database.envelopeDao().getEnvelopeById("term-msg")
        assertEquals(DtnDeliveryState.DELIVERED_TO_GATEWAY.name, saved?.deliveryState)
        assertEquals(0, saved?.retryCount)
    }

    @Test
    fun testExpiredQueuedMessageIsNotCountedAsActive() = runBlocking {
        val msg = createSampleEnvelope("exp-queued", DtnPriority.ROUTINE, ttlExpiry = 5_000L)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        simulatedTime = 10_000L // past ttlExpiry
        val activeCount = database.envelopeDao().countActiveEnvelopes(simulatedTime)
        assertEquals(0, activeCount)
    }

    @Test
    fun testExpiredTransmittingMessageIsNotCountedAsActive() = runBlocking {
        val msg = createSampleEnvelope("exp-trans", DtnPriority.ROUTINE, ttlExpiry = 5_000L)
            .copy(deliveryState = DtnDeliveryState.TRANSMITTING)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        simulatedTime = 10_000L // past ttlExpiry
        val activeCount = database.envelopeDao().countActiveEnvelopes(simulatedTime)
        assertEquals(0, activeCount)
    }

    @Test
    fun testDuplicateSuccessCallbacksCannotChangeCompletedMessage() = runBlocking {
        val msg = createSampleEnvelope("comp-msg", DtnPriority.ROUTINE, 50_000L)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        assertTrue(queueManager.onTransmissionStarted("comp-msg"))
        queueManager.onTransmissionSuccess("comp-msg", reachedGateway = true)

        queueManager.onTransmissionSuccess("comp-msg", reachedGateway = false)

        val saved = database.envelopeDao().getEnvelopeById("comp-msg")
        assertEquals(DtnDeliveryState.DELIVERED_TO_GATEWAY.name, saved?.deliveryState)
    }

    @Test
    fun testTransmittingAndCriticalMessagesAreNeverEvicted() = runBlocking {
        val c1 = createSampleEnvelope("c1", DtnPriority.CRITICAL, 50_000L, creationTime = 1000L)
        val t1 = createSampleEnvelope("t1", DtnPriority.ROUTINE, 50_000L, creationTime = 2000L).copy(deliveryState = DtnDeliveryState.TRANSMITTING)
        val r1 = createSampleEnvelope("r1", DtnPriority.ROUTINE, 50_000L, creationTime = 3000L)
        val r2 = createSampleEnvelope("r2", DtnPriority.ROUTINE, 50_000L, creationTime = 4000L)

        database.envelopeDao().insertEnvelope(c1.toEntity())
        database.envelopeDao().insertEnvelope(t1.toEntity())
        database.envelopeDao().insertEnvelope(r1.toEntity())
        database.envelopeDao().insertEnvelope(r2.toEntity())

        val spaceFreed = queueManager.enforceQueueCapacity()
        assertTrue(spaceFreed)

        assertNull(database.envelopeDao().getEnvelopeById("r1"))
        assertNotNull(database.envelopeDao().getEnvelopeById("c1"))
        assertNotNull(database.envelopeDao().getEnvelopeById("t1"))
        assertNotNull(database.envelopeDao().getEnvelopeById("r2"))
    }

    @Test
    fun testCapacityEnforcementWhenInsufficientCandidatesExist() = runBlocking {
        database.envelopeDao().insertEnvelope(createSampleEnvelope("c1", DtnPriority.CRITICAL, 50_000L, creationTime = 1000L).toEntity())
        database.envelopeDao().insertEnvelope(createSampleEnvelope("c2", DtnPriority.CRITICAL, 50_000L, creationTime = 2000L).toEntity())
        database.envelopeDao().insertEnvelope(createSampleEnvelope("c3", DtnPriority.CRITICAL, 50_000L, creationTime = 3000L).toEntity())
        database.envelopeDao().insertEnvelope(createSampleEnvelope("c4", DtnPriority.CRITICAL, 50_000L, creationTime = 4000L).toEntity())

        val spaceFreed = queueManager.enforceQueueCapacity()
        assertFalse(spaceFreed)
    }

    @Test
    fun testFailedMessagesDoNotCountAsActive() = runBlocking {
        val msg = createSampleEnvelope("fail-msg", DtnPriority.ROUTINE, 50_000L).copy(deliveryState = DtnDeliveryState.FAILED)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        assertEquals(0, database.envelopeDao().countActiveEnvelopes(simulatedTime))
        assertEquals(1, database.envelopeDao().countEnvelopes())
    }

    @Test
    fun testConcurrentTransmissionClaiming() = runBlocking {
        val msg = createSampleEnvelope("concurrent-claim", DtnPriority.CRITICAL, 50_000L)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        val deferred1 = async { queueManager.onTransmissionStarted("concurrent-claim") }
        val deferred2 = async { queueManager.onTransmissionStarted("concurrent-claim") }
        val results = listOf(deferred1.await(), deferred2.await())

        assertEquals(1, results.count { it })
        assertEquals(1, results.count { !it })

        val saved = database.envelopeDao().getEnvelopeById("concurrent-claim")
        assertEquals(DtnDeliveryState.TRANSMITTING.name, saved?.deliveryState)
    }

    @Test
    fun testTransactionSafeRetryHandling() = runBlocking {
        val msg = createSampleEnvelope("tx-retry", DtnPriority.ROUTINE, 50_000L)
        database.envelopeDao().insertEnvelope(msg.toEntity())

        assertTrue(queueManager.onTransmissionStarted("tx-retry"))
        queueManager.onTransmissionFailed("tx-retry")
        val saved = database.envelopeDao().getEnvelopeById("tx-retry")
        assertEquals(1, saved?.retryCount)
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, saved?.deliveryState)
    }

    @Test
    fun testCalculateBackoffDelay() {
        val delay0 = queueManager.calculateBackoffDelayMillis(0)
        assertEquals(0L, delay0)

        val delay1 = queueManager.calculateBackoffDelayMillis(1, baseDelayMillis = 1000L)
        assertTrue(delay1 in 1000L..1100L)

        val delay2 = queueManager.calculateBackoffDelayMillis(2, baseDelayMillis = 1000L)
        assertTrue(delay2 in 2000L..2200L)

        val delay5 = queueManager.calculateBackoffDelayMillis(5, baseDelayMillis = 1000L, maxDelayMillis = 10000L)
        assertTrue(delay5 in 10000L..10000L)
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
        nextRetryTime = null,
        createdAtLocal = creationTime,
    )
}
