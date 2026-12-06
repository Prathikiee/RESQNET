package com.resqnet.app.dtn.queue

import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.db.DtnDedupEntity
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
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
        ).addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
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

    @Test
    fun testDeliveredAndForwardedBundlesAreNotRetransmitted() = runBlocking {
        val gatewayMsg = createSampleEnvelope("gw-done", DtnPriority.CRITICAL, 50_000L)
        val peerMsg = createSampleEnvelope("peer-done", DtnPriority.URGENT, 50_000L)
        val queuedMsg = createSampleEnvelope("still-queued", DtnPriority.ROUTINE, 50_000L)

        database.envelopeDao().insertEnvelope(gatewayMsg.toEntity())
        database.envelopeDao().insertEnvelope(peerMsg.toEntity())
        database.envelopeDao().insertEnvelope(queuedMsg.toEntity())

        assertTrue(queueManager.onTransmissionStarted("gw-done"))
        queueManager.onTransmissionSuccess("gw-done", reachedGateway = true)

        assertTrue(queueManager.onTransmissionStarted("peer-done"))
        queueManager.onTransmissionSuccess("peer-done", reachedGateway = false)

        val pending = queueManager.getPendingEnvelopesForTransmission(limit = 10)
        assertEquals(listOf("still-queued"), pending.map { it.messageId })

        assertFalse(queueManager.onTransmissionStarted("gw-done"))
        assertFalse(queueManager.onTransmissionStarted("peer-done"))
    }

    @Test
    fun testExpiredBundleCannotBeClaimedOrRequeuedOnFailure() = runBlocking {
        val expClaim = createSampleEnvelope("exp-claim", DtnPriority.CRITICAL, ttlExpiry = 15_000L)
        val expFail = createSampleEnvelope("exp-fail", DtnPriority.URGENT, ttlExpiry = 15_000L)
        database.envelopeDao().insertEnvelope(expClaim.toEntity())
        database.envelopeDao().insertEnvelope(expFail.toEntity())

        // Claim exp-fail before expiry
        assertTrue(queueManager.onTransmissionStarted("exp-fail"))

        // Advance time past TTL
        simulatedTime = 20_000L

        assertFalse(queueManager.onTransmissionStarted("exp-claim"))
        queueManager.onTransmissionFailed("exp-fail")

        val failedRow = database.envelopeDao().getEnvelopeById("exp-fail")
        assertEquals(DtnDeliveryState.EXPIRED.name, failedRow?.deliveryState)
        assertNull(failedRow?.nextRetryTime)

        assertTrue(queueManager.getPendingEnvelopesForTransmission(limit = 10).isEmpty())
        assertNull(database.envelopeDao().getEnvelopeById("exp-claim"))
        assertNull(database.envelopeDao().getEnvelopeById("exp-fail"))
    }

    @Test
    fun testZeroOrNegativeLimitReturnsEmptyList() = runBlocking {
        database.envelopeDao().insertEnvelope(createSampleEnvelope("q1", DtnPriority.CRITICAL, 50_000L).toEntity())

        assertTrue(queueManager.getPendingEnvelopesForTransmission(0).isEmpty())
        assertTrue(queueManager.getPendingEnvelopesForTransmission(-1).isEmpty())
    }

    @Test
    fun testFileBackedRestartRecoveryAndLifecyclePersistence() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val dbName = "queue_restart_${java.util.UUID.randomUUID()}.db"
        val dbFile = context.getDatabasePath(dbName)
        dbFile.parentFile?.mkdirs()

        var db1: DtnDatabase? = null
        var db2: DtnDatabase? = null
        try {
            var clock = 10_000L
            db1 = Room.databaseBuilder(context, DtnDatabase::class.java, dbName)
                .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
                .allowMainThreadQueries()
                .build()
            val qm1 = DtnQueueManager(db1, currentTimeMillis = { clock })

            db1.envelopeDao().insertEnvelope(createSampleEnvelope("queued-1", DtnPriority.URGENT, 100_000L).toEntity())
            db1.envelopeDao().insertEnvelope(createSampleEnvelope("inflight-1", DtnPriority.CRITICAL, 100_000L).toEntity())
            db1.envelopeDao().insertEnvelope(createSampleEnvelope("delivered-1", DtnPriority.CRITICAL, 100_000L).toEntity())
            db1.envelopeDao().insertEnvelope(createSampleEnvelope("expired-1", DtnPriority.ROUTINE, 15_000L).toEntity())

            assertTrue(qm1.onTransmissionStarted("inflight-1"))
            assertTrue(qm1.onTransmissionStarted("delivered-1"))
            qm1.onTransmissionSuccess("delivered-1", reachedGateway = true)

            db1.close()
            db1 = null

            // Simulate process restart at a later timestamp where expired-1 has expired
            clock = 20_000L
            db2 = Room.databaseBuilder(context, DtnDatabase::class.java, dbName)
                .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
                .allowMainThreadQueries()
                .build()
            val qm2 = DtnQueueManager(db2, currentTimeMillis = { clock })

            val recovered = qm2.initializeOnStartup()
            assertEquals(1, recovered)

            val pending = qm2.getPendingEnvelopesForTransmission(limit = 10)
            assertEquals(listOf("inflight-1", "queued-1"), pending.map { it.messageId })
            assertNull(db2.envelopeDao().getEnvelopeById("expired-1"))
            assertEquals(
                DtnDeliveryState.DELIVERED_TO_GATEWAY.name,
                db2.envelopeDao().getEnvelopeById("delivered-1")?.deliveryState,
            )
            assertFalse(qm2.onTransmissionStarted("delivered-1"))
        } finally {
            db1?.close()
            db2?.close()
            if (dbFile.exists()) {
                dbFile.delete()
            }
        }
    }

    @Test
    fun testEnqueueOutboundEnvelopePersistsEnvelopeAndDedupRecordAtomically() = runBlocking {
        val envelope = createSampleEnvelope("out-1", DtnPriority.CRITICAL, ttlExpiry = 60_000L)

        val result = queueManager.enqueueOutboundEnvelope(envelope)
        assertTrue(result is DtnOutboundEnqueueResult.Enqueued)
        assertEquals(envelope, (result as DtnOutboundEnqueueResult.Enqueued).envelope)

        val storedEnvelope = database.envelopeDao().getEnvelopeById("out-1")
        assertNotNull(storedEnvelope)
        assertEquals(envelope, DtnEnvelope.fromEntity(storedEnvelope!!))

        val storedDedup = database.dedupDao().getRecordById("out-1")
        assertNotNull(storedDedup)
        assertEquals("out-1", storedDedup?.messageId)
        assertEquals(simulatedTime, storedDedup?.firstSeenTime)
        assertEquals(60_000L, storedDedup?.expiresAt)
    }

    @Test
    fun testEnqueueOutboundEnvelopeRejectsDuplicateWithoutOverwriting() = runBlocking {
        val original = createSampleEnvelope("out-dup", DtnPriority.ROUTINE, ttlExpiry = 50_000L)
        val replacement = createSampleEnvelope("out-dup", DtnPriority.CRITICAL, ttlExpiry = 90_000L)

        assertTrue(queueManager.enqueueOutboundEnvelope(original) is DtnOutboundEnqueueResult.Enqueued)

        val dupResult = queueManager.enqueueOutboundEnvelope(replacement)
        assertTrue(dupResult is DtnOutboundEnqueueResult.Duplicate)
        assertEquals("out-dup", (dupResult as DtnOutboundEnqueueResult.Duplicate).messageId)

        val stored = database.envelopeDao().getEnvelopeById("out-dup")
        assertEquals(DtnPriority.ROUTINE.rawValue, stored?.priority)
        assertEquals(50_000L, stored?.ttlExpiry)
        assertEquals(1, database.envelopeDao().countEnvelopes())
        assertEquals(1, database.dedupDao().countRecords())
    }

    @Test
    fun testEnqueueOutboundEnvelopeRejectsWhenAlreadyPresentInDedupCache() = runBlocking {
        database.dedupDao().insertRecord(
            DtnDedupEntity(messageId = "seen-only", firstSeenTime = 5_000L, expiresAt = 50_000L),
        )
        val envelope = createSampleEnvelope("seen-only", DtnPriority.CRITICAL, ttlExpiry = 60_000L)

        val result = queueManager.enqueueOutboundEnvelope(envelope)
        assertTrue(result is DtnOutboundEnqueueResult.Duplicate)
        assertNull(database.envelopeDao().getEnvelopeById("seen-only"))
    }

    @Test
    fun testEnqueueOutboundEnvelopeEvictsLowestPriorityWhileProtectingCriticalAndTransmitting() = runBlocking {
        val critical = createSampleEnvelope("c-keep", DtnPriority.CRITICAL, ttlExpiry = 50_000L, creationTime = 1_000L)
        val transmitting = createSampleEnvelope("t-keep", DtnPriority.ROUTINE, ttlExpiry = 50_000L, creationTime = 1_500L)
        val routineOldest = createSampleEnvelope("r-evict", DtnPriority.ROUTINE, ttlExpiry = 50_000L, creationTime = 2_000L)

        assertTrue(queueManager.enqueueOutboundEnvelope(critical) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(queueManager.enqueueOutboundEnvelope(transmitting) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(queueManager.enqueueOutboundEnvelope(routineOldest) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(queueManager.onTransmissionStarted("t-keep"))

        val incoming = createSampleEnvelope("u-new", DtnPriority.URGENT, ttlExpiry = 60_000L, creationTime = 3_000L)
        val result = queueManager.enqueueOutboundEnvelope(incoming)
        assertTrue(result is DtnOutboundEnqueueResult.Enqueued)

        assertNull(database.envelopeDao().getEnvelopeById("r-evict"))
        assertNotNull(database.envelopeDao().getEnvelopeById("c-keep"))
        assertNotNull(database.envelopeDao().getEnvelopeById("t-keep"))
        assertNotNull(database.envelopeDao().getEnvelopeById("u-new"))
        assertEquals(3, database.envelopeDao().countActiveEnvelopes(simulatedTime))
    }

    @Test
    fun testEnqueueOutboundEnvelopeReturnsCapacityExhaustedWhenOnlyCriticalAndTransmittingRemain() = runBlocking {
        val c1 = createSampleEnvelope("c1", DtnPriority.CRITICAL, ttlExpiry = 50_000L, creationTime = 1_000L)
        val c2 = createSampleEnvelope("c2", DtnPriority.CRITICAL, ttlExpiry = 50_000L, creationTime = 2_000L)
        val t1 = createSampleEnvelope("t1", DtnPriority.ROUTINE, ttlExpiry = 50_000L, creationTime = 3_000L)

        assertTrue(queueManager.enqueueOutboundEnvelope(c1) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(queueManager.enqueueOutboundEnvelope(c2) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(queueManager.enqueueOutboundEnvelope(t1) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(queueManager.onTransmissionStarted("t1"))

        val overflow = createSampleEnvelope("overflow", DtnPriority.CRITICAL, ttlExpiry = 60_000L, creationTime = 4_000L)
        val result = queueManager.enqueueOutboundEnvelope(overflow)
        assertTrue(result is DtnOutboundEnqueueResult.CapacityExhausted)
        val exhausted = result as DtnOutboundEnqueueResult.CapacityExhausted
        assertEquals("overflow", exhausted.messageId)
        assertEquals(3, exhausted.activeCount)
        assertEquals(3, exhausted.maxCapacity)

        assertNull(database.envelopeDao().getEnvelopeById("overflow"))
        assertNull(database.dedupDao().getRecordById("overflow"))
        assertNotNull(database.envelopeDao().getEnvelopeById("c1"))
        assertNotNull(database.envelopeDao().getEnvelopeById("c2"))
        assertNotNull(database.envelopeDao().getEnvelopeById("t1"))
    }

    @Test
    fun testEnqueueOutboundEnvelopeRollsBackOnDedupInsertFailure() = runBlocking {
        val evictable = createSampleEnvelope("evictable-1", DtnPriority.ROUTINE, ttlExpiry = 50_000L, creationTime = 1_000L)
        val critical1 = createSampleEnvelope("c-1", DtnPriority.CRITICAL, ttlExpiry = 50_000L, creationTime = 2_000L)
        val critical2 = createSampleEnvelope("c-2", DtnPriority.CRITICAL, ttlExpiry = 50_000L, creationTime = 3_000L)

        assertTrue(queueManager.enqueueOutboundEnvelope(evictable) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(queueManager.enqueueOutboundEnvelope(critical1) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(queueManager.enqueueOutboundEnvelope(critical2) is DtnOutboundEnqueueResult.Enqueued)

        database.openHelper.writableDatabase.execSQL(
            """
            CREATE TRIGGER fail_dedup_insert
            BEFORE INSERT ON dtn_dedup_cache
            BEGIN
                SELECT RAISE(ABORT, 'Simulated dedup insertion failure');
            END;
            """.trimIndent(),
        )

        val candidate = createSampleEnvelope("rollback-msg", DtnPriority.URGENT, ttlExpiry = 60_000L, creationTime = 4_000L)
        val result = queueManager.enqueueOutboundEnvelope(candidate)
        assertTrue(result is DtnOutboundEnqueueResult.Failed)

        // Entire transaction (eviction + envelope insert + dedup insert) must roll back
        assertNull(database.envelopeDao().getEnvelopeById("rollback-msg"))
        assertNull(database.dedupDao().getRecordById("rollback-msg"))
        assertNotNull(database.envelopeDao().getEnvelopeById("evictable-1"))
        assertEquals(3, database.envelopeDao().countEnvelopes())
        assertEquals(3, database.dedupDao().countRecords())
    }

    @Test
    fun testEnqueueOutboundEnvelopeHandlesConcurrentDuplicatesSafely() = runBlocking {
        val envelope = createSampleEnvelope("concurrent-out", DtnPriority.CRITICAL, ttlExpiry = 60_000L)

        val results = (1..5).map {
            async {
                queueManager.enqueueOutboundEnvelope(envelope)
            }
        }.awaitAll()

        assertEquals(1, results.count { it is DtnOutboundEnqueueResult.Enqueued })
        assertEquals(4, results.count { it is DtnOutboundEnqueueResult.Duplicate })
        assertEquals(1, database.envelopeDao().countEnvelopes())
        assertEquals(1, database.dedupDao().countRecords())
    }

    @Test
    fun testEnqueueOutboundEnvelopeRejectsExpiredOrNonQueuedEnvelope() = runBlocking {
        val expired = createSampleEnvelope("expired-out", DtnPriority.CRITICAL, ttlExpiry = 5_000L)
        val nonQueued = createSampleEnvelope("transmitting-out", DtnPriority.CRITICAL, ttlExpiry = 60_000L)
            .copy(deliveryState = DtnDeliveryState.TRANSMITTING)

        assertTrue(queueManager.enqueueOutboundEnvelope(expired) is DtnOutboundEnqueueResult.Failed)
        assertTrue(queueManager.enqueueOutboundEnvelope(nonQueued) is DtnOutboundEnqueueResult.Failed)
        assertEquals(0, database.envelopeDao().countEnvelopes())
        assertEquals(0, database.dedupDao().countRecords())
    }

    @Test
    fun testEnqueueOutboundEnvelopeSurvivesRestartAndRetrievesViaTransportBridge() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val dbName = "outbound_restart_${java.util.UUID.randomUUID()}.db"
        val dbFile = context.getDatabasePath(dbName)
        dbFile.parentFile?.mkdirs()

        var db1: DtnDatabase? = null
        var db2: DtnDatabase? = null
        try {
            var clock = 10_000L
            db1 = Room.databaseBuilder(context, DtnDatabase::class.java, dbName)
                .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
                .setJournalMode(RoomDatabase.JournalMode.TRUNCATE)
                .allowMainThreadQueries()
                .build()
            val qm1 = DtnQueueManager(db1, currentTimeMillis = { clock })

            val routine = createSampleEnvelope("bridge-r1", DtnPriority.ROUTINE, ttlExpiry = 100_000L)
            val critical = createSampleEnvelope("bridge-c1", DtnPriority.CRITICAL, ttlExpiry = 100_000L)
            assertTrue(qm1.enqueueOutboundEnvelope(routine) is DtnOutboundEnqueueResult.Enqueued)
            assertTrue(qm1.enqueueOutboundEnvelope(critical) is DtnOutboundEnqueueResult.Enqueued)

            // Claim critical to simulate mid-flight crash before restart
            val bridge1: DtnTransportBridge = qm1
            assertTrue(bridge1.onTransmissionStarted("bridge-c1"))

            db1.close()
            db1 = null

            clock = 15_000L
            db2 = Room.databaseBuilder(context, DtnDatabase::class.java, dbName)
                .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
                .setJournalMode(RoomDatabase.JournalMode.TRUNCATE)
                .allowMainThreadQueries()
                .build()
            val qm2 = DtnQueueManager(db2, currentTimeMillis = { clock })
            assertEquals(1, qm2.initializeOnStartup())

            val bridge2: DtnTransportBridge = qm2
            val pending = bridge2.getPendingEnvelopesForTransmission(limit = 10)
            assertEquals(listOf("bridge-c1", "bridge-r1"), pending.map { it.messageId })

            // Verify dedup entry survived restart as well
            assertNotNull(db2.dedupDao().getRecordById("bridge-c1"))
            assertNotNull(db2.dedupDao().getRecordById("bridge-r1"))
            assertTrue(qm2.enqueueOutboundEnvelope(critical) is DtnOutboundEnqueueResult.Duplicate)

            // Complete delivery via DtnTransportBridge and verify no retransmission
            assertTrue(bridge2.onTransmissionStarted("bridge-c1"))
            bridge2.onTransmissionSuccess("bridge-c1", reachedGateway = true)
            val remainingPending = bridge2.getPendingEnvelopesForTransmission(limit = 10)
            assertEquals(listOf("bridge-r1"), remainingPending.map { it.messageId })
        } finally {
            db1?.close()
            db2?.close()
            if (dbFile.exists()) {
                dbFile.delete()
            }
        }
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
