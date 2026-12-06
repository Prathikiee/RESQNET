package com.resqnet.app.dtn

import android.content.Context
import android.database.sqlite.SQLiteDatabase
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.resqnet.app.DtnResqnetApplication
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.db.DtnDatabaseProvider
import com.resqnet.app.dtn.ingress.DtnIngressResult
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.dtn.queue.DtnOutboundEnqueueResult
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.queue.DtnTransportBridge
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.keystore.AndroidKeystoreKeyProtectionProvider
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.replay.ReplayEntry
import com.resqnet.app.security.replay.ReplayStoreRecordOutcome
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import com.resqnet.app.security.verification.SecurityVerificationRequest
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertSame
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.io.File
import java.util.UUID

/**
 * Android ART instrumented verification of DTN Room SQLite persistence, startup recovery,
 * TTL cleanup, replay deduplication, DtnTransportBridge lifecycle, and database migrations.
 *
 * Each mutating test creates and cleans up an isolated temporary database file and never
 * modifies production database state (`resqnet_dtn.db`).
 */
@RunWith(AndroidJUnit4::class)
class DtnPersistenceInstrumentedTest {

    private lateinit var context: Context
    private val trackedDbNames = mutableListOf<String>()
    private val trackedDatabases = mutableListOf<DtnDatabase>()

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
    }

    @After
    fun tearDown() {
        trackedDatabases.forEach { db ->
            if (db.isOpen) {
                db.close()
            }
        }
        trackedDatabases.clear()

        trackedDbNames.forEach { dbName ->
            deleteTempDatabaseFiles(dbName)
        }
        trackedDbNames.clear()
    }

    @Test
    fun databaseCreationUsingDtnDatabaseProvider_isSingletonAndReadyWithoutMutatingProductionData() = runBlocking {
        val dbFirst = DtnDatabaseProvider.getInstance(context)
        val dbSecond = DtnDatabaseProvider.getInstance(context)

        assertNotNull(dbFirst)
        assertSame(dbFirst, dbSecond)
        assertEquals(DtnDatabaseProvider.DATABASE_NAME, dbFirst.openHelper.databaseName)

        // Read-only sanity check verifying DAOs and SQLite schema are operational without mutating production rows.
        assertTrue(dbFirst.envelopeDao().countEnvelopes() >= 0)
        assertTrue(dbFirst.dedupDao().countRecords() >= 0)

        val app = context as? DtnResqnetApplication
        if (app != null) {
            assertTrue(app.isInitialized)
            assertNotNull(app.dtnQueueManager)
            assertNotNull(app.secureDtnIngress)
        }
    }

    @Test
    fun outboundEnvelopePersistence_storesAllFieldsAndBytesInSqlite() = runBlocking {
        val dbName = newTempDbName("outbound")
        val db = openTempDatabase(dbName)
        val queueManager = DtnQueueManager(db, currentTimeMillis = { 10_000L })

        val envelope = createSampleEnvelope(
            messageId = "art-out-1",
            priority = DtnPriority.CRITICAL,
            ttlExpiry = 90_000L,
            creationTime = 9_500L,
        )

        val result = queueManager.enqueueOutboundEnvelope(envelope)
        assertTrue(result is DtnOutboundEnqueueResult.Enqueued)

        val stored = db.envelopeDao().getEnvelopeById("art-out-1")
        assertNotNull(stored)
        val restored = DtnEnvelope.fromEntity(stored!!)
        assertEquals(envelope.messageId, restored.messageId)
        assertEquals(envelope.protocolVersion, restored.protocolVersion)
        assertEquals(envelope.senderIdentity, restored.senderIdentity)
        assertEquals(envelope.creationTime, restored.creationTime)
        assertEquals(envelope.ttlExpiry, restored.ttlExpiry)
        assertEquals(envelope.priority, restored.priority)
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE, restored.deliveryState)
        assertArrayEquals(envelope.nonceIv, restored.nonceIv)
        assertArrayEquals(envelope.authTag, restored.authTag)
        assertArrayEquals(envelope.signature, restored.signature)
        assertArrayEquals(envelope.encryptedPayload, restored.encryptedPayload)
        assertArrayEquals(envelope.rawEnvelopeBytes, restored.rawEnvelopeBytes)
    }

    @Test
    fun deduplicationRecordPersistence_storesRecordWithTtlExpiry() = runBlocking {
        val dbName = newTempDbName("dedup")
        val db = openTempDatabase(dbName)
        val queueManager = DtnQueueManager(db, currentTimeMillis = { 12_345L })

        val envelope = createSampleEnvelope("art-dedup-1", DtnPriority.URGENT, ttlExpiry = 75_000L)
        assertTrue(queueManager.enqueueOutboundEnvelope(envelope) is DtnOutboundEnqueueResult.Enqueued)

        val dedupRecord = db.dedupDao().getRecordById("art-dedup-1")
        assertNotNull(dedupRecord)
        assertEquals("art-dedup-1", dedupRecord?.messageId)
        assertEquals(12_345L, dedupRecord?.firstSeenTime)
        assertEquals(75_000L, dedupRecord?.expiresAt)
    }

    @Test
    fun databaseCloseAndReopen_preservesQueuedEnvelopeAndDedupRecord() = runBlocking {
        val dbName = newTempDbName("reopen")
        val db1 = openTempDatabase(dbName)
        val qm1 = DtnQueueManager(db1, currentTimeMillis = { 10_000L })

        val envelope = createSampleEnvelope("art-reopen-1", DtnPriority.URGENT, ttlExpiry = 120_000L)
        assertTrue(qm1.enqueueOutboundEnvelope(envelope) is DtnOutboundEnqueueResult.Enqueued)
        closeTempDatabase(db1)

        val db2 = openTempDatabase(dbName)
        val storedEnvelope = db2.envelopeDao().getEnvelopeById("art-reopen-1")
        val storedDedup = db2.dedupDao().getRecordById("art-reopen-1")

        assertNotNull(storedEnvelope)
        assertEquals(envelope, DtnEnvelope.fromEntity(storedEnvelope!!))
        assertNotNull(storedDedup)
        assertEquals(10_000L, storedDedup?.firstSeenTime)
        assertEquals(120_000L, storedDedup?.expiresAt)
    }

    @Test
    fun pendingEnvelopeRecoveryAfterRestart_resetsTransmittingToQueued() = runBlocking {
        val dbName = newTempDbName("recovery")
        val db1 = openTempDatabase(dbName)
        val qm1 = DtnQueueManager(db1, currentTimeMillis = { 10_000L })

        val critical = createSampleEnvelope("art-rec-crit", DtnPriority.CRITICAL, ttlExpiry = 100_000L)
        val routine = createSampleEnvelope("art-rec-rout", DtnPriority.ROUTINE, ttlExpiry = 100_000L)
        assertTrue(qm1.enqueueOutboundEnvelope(critical) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(qm1.enqueueOutboundEnvelope(routine) is DtnOutboundEnqueueResult.Enqueued)

        // Simulate active transmission interrupted by process termination
        assertTrue(qm1.onTransmissionStarted("art-rec-crit"))
        assertEquals(DtnDeliveryState.TRANSMITTING.name, db1.envelopeDao().getEnvelopeById("art-rec-crit")?.deliveryState)
        closeTempDatabase(db1)

        val db2 = openTempDatabase(dbName)
        val qm2 = DtnQueueManager(db2, currentTimeMillis = { 15_000L })
        val recoveredCount = qm2.initializeOnStartup()

        assertEquals(1, recoveredCount)
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, db2.envelopeDao().getEnvelopeById("art-rec-crit")?.deliveryState)
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, db2.envelopeDao().getEnvelopeById("art-rec-rout")?.deliveryState)
    }

    @Test
    fun expiredEnvelopeCleanup_purgesExpiredEnvelopesAndDedupRecords() = runBlocking {
        val dbName = newTempDbName("expiry")
        var clock = 10_000L
        val db1 = openTempDatabase(dbName)
        val qm1 = DtnQueueManager(db1, currentTimeMillis = { clock })

        val shortLived = createSampleEnvelope("art-exp-short", DtnPriority.CRITICAL, ttlExpiry = 20_000L)
        val longLived = createSampleEnvelope("art-exp-long", DtnPriority.URGENT, ttlExpiry = 100_000L)
        assertTrue(qm1.enqueueOutboundEnvelope(shortLived) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(qm1.enqueueOutboundEnvelope(longLived) is DtnOutboundEnqueueResult.Enqueued)
        closeTempDatabase(db1)

        clock = 30_000L
        val db2 = openTempDatabase(dbName)
        val qm2 = DtnQueueManager(db2, currentTimeMillis = { clock })
        val pending = qm2.getPendingEnvelopesForTransmission(limit = 10)

        assertEquals(listOf("art-exp-long"), pending.map { it.messageId })
        assertNull(db2.envelopeDao().getEnvelopeById("art-exp-short"))
        assertNull(db2.dedupDao().getRecordById("art-exp-short"))
        assertNotNull(db2.envelopeDao().getEnvelopeById("art-exp-long"))
        assertNotNull(db2.dedupDao().getRecordById("art-exp-long"))
    }

    @Test
    fun outboundDeduplicationAfterRestart_rejectsDuplicateAndPreservesOriginalEnvelope() = runBlocking {
        val dbName = newTempDbName("outbound_dedup_restart")
        val db1 = openTempDatabase(dbName)
        val qm1 = DtnQueueManager(db1, currentTimeMillis = { 10_000L })

        val original = createSampleEnvelope("art-out-dedup-1", DtnPriority.CRITICAL, ttlExpiry = 100_000L)
        assertTrue(qm1.enqueueOutboundEnvelope(original) is DtnOutboundEnqueueResult.Enqueued)
        closeTempDatabase(db1)

        val db2 = openTempDatabase(dbName)
        val qm2 = DtnQueueManager(db2, currentTimeMillis = { 15_000L })
        val conflictingDuplicate = createSampleEnvelope("art-out-dedup-1", DtnPriority.ROUTINE, ttlExpiry = 200_000L)

        val dupResult = qm2.enqueueOutboundEnvelope(conflictingDuplicate)
        assertTrue(dupResult is DtnOutboundEnqueueResult.Duplicate)
        assertEquals("art-out-dedup-1", (dupResult as DtnOutboundEnqueueResult.Duplicate).messageId)

        val stored = db2.envelopeDao().getEnvelopeById("art-out-dedup-1")
        assertNotNull(stored)
        assertEquals(original, DtnEnvelope.fromEntity(stored!!))
        assertEquals(1, db2.envelopeDao().countEnvelopes())
        assertEquals(1, db2.dedupDao().countRecords())

        // Originating-node dedup record seeded at enqueue must also suppress replay re-ingestion after restart.
        val replayStore = RoomReplayRecordStore(db2, db2.dedupDao())
        val replayOutcome = replayStore.recordIfAbsent(
            ReplayEntry(
                messageId = "art-out-dedup-1",
                firstSeenTimeMillis = 15_000L,
                expiresAtMillis = 100_000L,
            ),
        )
        assertTrue(replayOutcome is SecurityOutcome.Success)
        val recordValue = (replayOutcome as SecurityOutcome.Success).value
        assertTrue(recordValue is ReplayStoreRecordOutcome.AlreadySeen)
        assertEquals("art-out-dedup-1", (recordValue as ReplayStoreRecordOutcome.AlreadySeen).existingEntry.messageId)
        assertEquals(10_000L, recordValue.existingEntry.firstSeenTimeMillis)
    }

    /**
     * Signed ingress replay integration test across database restart.
     *
     * Blocked on devices such as OPPO CPH2705 (Android 15) until Medha resolves the
     * AndroidKeystoreEd25519Backend / Ed25519PublicKeyCodec KEY_PURPOSE_MISMATCH defect
     * in HybridEd25519SigningProvider.getOrCreateSigningKey().
     */
    @Test
    fun duplicateRejectionAfterRestart_rejectsDuplicateOutboundAndIngressReplay() = runBlocking {
        val dbName = newTempDbName("dup_restart")
        val signingProvider = HybridEd25519SigningProvider(context, AndroidKeystoreKeyProtectionProvider(context))
        val signingHandle = SigningKeyHandle(KeyAlias("resqnet_dtn_inst_${UUID.randomUUID()}"))

        try {
            val descriptorOutcome = signingProvider.getOrCreateSigningKey(signingHandle)
            assertTrue(
                "Expected getOrCreateSigningKey Success but got $descriptorOutcome",
                descriptorOutcome is SecurityOutcome.Success,
            )
            val descriptor = (descriptorOutcome as SecurityOutcome.Success).value
            val payload = "RESQNET-ART-DUP-PAYLOAD".encodeToByteArray()
            val signatureOutcome = signingProvider.sign(signingHandle, payload)
            assertTrue(
                "Expected sign Success but got $signatureOutcome",
                signatureOutcome is SecurityOutcome.Success,
            )
            val signature = (signatureOutcome as SecurityOutcome.Success).value

            val outboundEnvelope = createSampleEnvelope("art-dup-out", DtnPriority.CRITICAL, ttlExpiry = 100_000L)
            val ingressEnvelope = createSampleEnvelope("art-dup-in", DtnPriority.URGENT, ttlExpiry = 100_000L)
            val verificationRequest = SecurityVerificationRequest(
                senderPublicKey = descriptor.publicKey,
                canonicalPayload = payload,
                signature = signature,
                claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
                replayCheckRequest = ReplayCheckRequest(
                    messageId = "art-dup-in",
                    messageTimestampMillis = 9_000L,
                    expirationTimeMillis = 100_000L,
                ),
            )

            val db1 = openTempDatabase(dbName)
            val qm1 = DtnQueueManager(db1, currentTimeMillis = { 10_000L })
            val ingress1 = createTestIngress(db1, currentTimeMillis = { 10_000L })

            assertTrue(qm1.enqueueOutboundEnvelope(outboundEnvelope) is DtnOutboundEnqueueResult.Enqueued)
            assertTrue(ingress1.processIncomingEnvelope(ingressEnvelope, verificationRequest) is DtnIngressResult.Enqueued)
            closeTempDatabase(db1)

            val db2 = openTempDatabase(dbName)
            val qm2 = DtnQueueManager(db2, currentTimeMillis = { 15_000L })
            val ingress2 = createTestIngress(db2, currentTimeMillis = { 15_000L })

            val dupOutbound = qm2.enqueueOutboundEnvelope(outboundEnvelope)
            assertTrue(dupOutbound is DtnOutboundEnqueueResult.Duplicate)

            val dupIngress = ingress2.processIncomingEnvelope(ingressEnvelope, verificationRequest)
            assertTrue(dupIngress is DtnIngressResult.Rejected)
            assertEquals(
                ReplayOutcome.REPLAY_DETECTED,
                (dupIngress as DtnIngressResult.Rejected).decision.verificationOutcome.replayOutcome,
            )
            assertEquals(2, db2.envelopeDao().countEnvelopes())
        } finally {
            signingProvider.deleteSigningKey(signingHandle)
        }
    }

    @Test
    fun transportBridgeRetrievalAfterRestart_returnsRecoveredMessagesInPriorityOrder() = runBlocking {
        val dbName = newTempDbName("bridge_retrieve")
        val db1 = openTempDatabase(dbName)
        val qm1 = DtnQueueManager(db1, currentTimeMillis = { 10_000L })

        val routine = createSampleEnvelope("art-br-r", DtnPriority.ROUTINE, ttlExpiry = 100_000L)
        val urgent = createSampleEnvelope("art-br-u", DtnPriority.URGENT, ttlExpiry = 100_000L)
        val critical = createSampleEnvelope("art-br-c", DtnPriority.CRITICAL, ttlExpiry = 100_000L)

        assertTrue(qm1.enqueueOutboundEnvelope(routine) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(qm1.enqueueOutboundEnvelope(urgent) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(qm1.enqueueOutboundEnvelope(critical) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(qm1.onTransmissionStarted("art-br-u"))
        closeTempDatabase(db1)

        val db2 = openTempDatabase(dbName)
        val qm2 = DtnQueueManager(db2, currentTimeMillis = { 15_000L })
        assertEquals(1, qm2.initializeOnStartup())

        val bridge: DtnTransportBridge = qm2
        val retrieved = bridge.getPendingEnvelopesForTransmission(limit = 10)
        assertEquals(listOf("art-br-c", "art-br-u", "art-br-r"), retrieved.map { it.messageId })
    }

    @Test
    fun forwardedAndDeliveredMessages_areNotRetransmittedAcrossRestart() = runBlocking {
        val dbName = newTempDbName("no_retransmit")
        val db1 = openTempDatabase(dbName)
        val qm1 = DtnQueueManager(db1, currentTimeMillis = { 10_000L })

        val peerForwarded = createSampleEnvelope("art-peer-1", DtnPriority.URGENT, ttlExpiry = 100_000L)
        val gatewayDelivered = createSampleEnvelope("art-gw-1", DtnPriority.CRITICAL, ttlExpiry = 100_000L)
        val stillQueued = createSampleEnvelope("art-q-1", DtnPriority.ROUTINE, ttlExpiry = 100_000L)

        assertTrue(qm1.enqueueOutboundEnvelope(peerForwarded) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(qm1.enqueueOutboundEnvelope(gatewayDelivered) is DtnOutboundEnqueueResult.Enqueued)
        assertTrue(qm1.enqueueOutboundEnvelope(stillQueued) is DtnOutboundEnqueueResult.Enqueued)

        val bridge1: DtnTransportBridge = qm1
        assertTrue(bridge1.onTransmissionStarted("art-peer-1"))
        bridge1.onTransmissionSuccess("art-peer-1", reachedGateway = false)

        assertTrue(bridge1.onTransmissionStarted("art-gw-1"))
        bridge1.onTransmissionSuccess("art-gw-1", reachedGateway = true)
        closeTempDatabase(db1)

        val db2 = openTempDatabase(dbName)
        val qm2 = DtnQueueManager(db2, currentTimeMillis = { 20_000L })
        assertEquals(0, qm2.initializeOnStartup())

        val bridge2: DtnTransportBridge = qm2
        val pending = bridge2.getPendingEnvelopesForTransmission(limit = 10)
        assertEquals(listOf("art-q-1"), pending.map { it.messageId })
        assertFalse(bridge2.onTransmissionStarted("art-peer-1"))
        assertFalse(bridge2.onTransmissionStarted("art-gw-1"))
        assertEquals(DtnDeliveryState.FORWARDED_TO_PEER.name, db2.envelopeDao().getEnvelopeById("art-peer-1")?.deliveryState)
        assertEquals(DtnDeliveryState.DELIVERED_TO_GATEWAY.name, db2.envelopeDao().getEnvelopeById("art-gw-1")?.deliveryState)
    }

    @Test
    fun databaseMigrationV1ToV2_preservesExistingRecordsAndValidatesSchema() = runBlocking {
        val dbName = newTempDbName("mig_v1_v2")
        val dbFile = context.getDatabasePath(dbName)
        dbFile.parentFile?.mkdirs()

        // Create authentic SQLite v1 schema on Android before opening with Room MIGRATION_1_2.
        val rawDb = SQLiteDatabase.openOrCreateDatabase(dbFile, null)
        try {
            rawDb.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `dtn_envelopes` (
                    `message_id` TEXT NOT NULL,
                    `protocol_version` INTEGER NOT NULL,
                    `sender_identity` TEXT NOT NULL,
                    `creation_time` INTEGER NOT NULL,
                    `ttl_expiry` INTEGER NOT NULL,
                    `priority` INTEGER NOT NULL,
                    `coarse_category` INTEGER NOT NULL,
                    `location_flag` INTEGER NOT NULL,
                    `nonce_iv` BLOB NOT NULL,
                    `auth_tag` BLOB NOT NULL,
                    `signature` BLOB NOT NULL,
                    `encrypted_payload` BLOB NOT NULL,
                    `raw_envelope_bytes` BLOB NOT NULL,
                    `delivery_state` TEXT NOT NULL,
                    `retry_count` INTEGER NOT NULL,
                    `last_attempt_time` INTEGER NOT NULL,
                    `created_at_local` INTEGER NOT NULL,
                    PRIMARY KEY(`message_id`)
                )
                """.trimIndent(),
            )
            rawDb.execSQL("CREATE INDEX IF NOT EXISTS `idx_dtn_priority_ttl` ON `dtn_envelopes` (`priority`, `ttl_expiry`)")
            rawDb.execSQL("CREATE INDEX IF NOT EXISTS `idx_dtn_state` ON `dtn_envelopes` (`delivery_state`)")
            rawDb.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `dtn_dedup_cache` (
                    `message_id` TEXT NOT NULL,
                    `first_seen_time` INTEGER NOT NULL,
                    `expires_at` INTEGER,
                    PRIMARY KEY(`message_id`)
                )
                """.trimIndent(),
            )
            rawDb.execSQL("CREATE INDEX IF NOT EXISTS `idx_dedup_expiry` ON `dtn_dedup_cache` (`expires_at`)")
            rawDb.execSQL(
                """
                INSERT INTO `dtn_envelopes` (
                    message_id, protocol_version, sender_identity, creation_time, ttl_expiry,
                    priority, coarse_category, location_flag, nonce_iv, auth_tag, signature,
                    encrypted_payload, raw_envelope_bytes, delivery_state, retry_count, last_attempt_time, created_at_local
                ) VALUES (
                    'art-v1-msg', 1, 'sender-v1-art', 1000, 90000, 2, 0, 1,
                    X'0102030405060708090A0B0C',
                    X'0102030405060708090A0B0C0D0E0F10',
                    X'0102030405060708',
                    X'0A0B0C0D',
                    X'11223344',
                    'QUEUED_OFFLINE', 1, 2000, 1000
                )
                """.trimIndent(),
            )
            rawDb.version = 1
        } finally {
            rawDb.close()
        }

        val migratedDb = openTempDatabase(dbName)
        val migratedRow = migratedDb.envelopeDao().getEnvelopeById("art-v1-msg")
        assertNotNull(migratedRow)
        assertEquals("sender-v1-art", migratedRow?.senderIdentity)
        assertEquals(90_000L, migratedRow?.ttlExpiry)
        assertEquals(1, migratedRow?.retryCount)
        assertNull(migratedRow?.nextRetryTime)

        val qm = DtnQueueManager(migratedDb, currentTimeMillis = { 10_000L })
        val pending = qm.getPendingEnvelopesForTransmission(limit = 10)
        assertEquals(listOf("art-v1-msg"), pending.map { it.messageId })
        closeTempDatabase(migratedDb)
    }

    @Test
    fun databaseMigrationV2ToV3_preservesRecordsAddsNullableColumnsPersistsV3AndMatchesExportedSchema() = runBlocking {
        val dbName = newTempDbName("mig_v2_v3")
        val dbFile = context.getDatabasePath(dbName)
        dbFile.parentFile?.mkdirs()

        val legacyNonce = ByteArray(12) { 0x11 }
        val legacyTag = ByteArray(16) { 0x22 }
        val legacySig = ByteArray(64) { 0x33 }
        val legacyPayload = ByteArray(24) { 0x44 }
        val legacyRaw = ByteArray(96) { 0x55 }

        // 1. Create authentic SQLite v2 database matching exact v2 schema before Room MIGRATION_2_3.
        val rawDb = SQLiteDatabase.openOrCreateDatabase(dbFile, null)
        try {
            rawDb.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `dtn_envelopes` (
                    `message_id` TEXT NOT NULL,
                    `protocol_version` INTEGER NOT NULL,
                    `sender_identity` TEXT NOT NULL,
                    `creation_time` INTEGER NOT NULL,
                    `ttl_expiry` INTEGER NOT NULL,
                    `priority` INTEGER NOT NULL,
                    `coarse_category` INTEGER NOT NULL,
                    `location_flag` INTEGER NOT NULL,
                    `nonce_iv` BLOB NOT NULL,
                    `auth_tag` BLOB NOT NULL,
                    `signature` BLOB NOT NULL,
                    `encrypted_payload` BLOB NOT NULL,
                    `raw_envelope_bytes` BLOB NOT NULL,
                    `delivery_state` TEXT NOT NULL,
                    `retry_count` INTEGER NOT NULL,
                    `last_attempt_time` INTEGER NOT NULL,
                    `next_retry_time` INTEGER,
                    `created_at_local` INTEGER NOT NULL,
                    PRIMARY KEY(`message_id`)
                )
                """.trimIndent(),
            )
            rawDb.execSQL("CREATE INDEX IF NOT EXISTS `idx_dtn_priority_ttl` ON `dtn_envelopes` (`priority`, `ttl_expiry`)")
            rawDb.execSQL("CREATE INDEX IF NOT EXISTS `idx_dtn_state` ON `dtn_envelopes` (`delivery_state`)")
            rawDb.execSQL(
                """
                CREATE TABLE IF NOT EXISTS `dtn_dedup_cache` (
                    `message_id` TEXT NOT NULL,
                    `first_seen_time` INTEGER NOT NULL,
                    `expires_at` INTEGER,
                    PRIMARY KEY(`message_id`)
                )
                """.trimIndent(),
            )
            rawDb.execSQL("CREATE INDEX IF NOT EXISTS `idx_dedup_expiry` ON `dtn_dedup_cache` (`expires_at`)")

            // 2. Insert representative v2 records (with non-null and null next_retry_time + dedup rows).
            rawDb.execSQL(
                """
                INSERT INTO `dtn_envelopes` (
                    message_id, protocol_version, sender_identity, creation_time, ttl_expiry,
                    priority, coarse_category, location_flag, nonce_iv, auth_tag, signature,
                    encrypted_payload, raw_envelope_bytes, delivery_state, retry_count,
                    last_attempt_time, next_retry_time, created_at_local
                ) VALUES (
                    ?, 1, ?, 2000, 120000, 2, 0, 1, ?, ?, ?, ?, ?, 'QUEUED_OFFLINE', 1, 3000, 9500, 2000
                )
                """.trimIndent(),
                arrayOf<Any>(
                    "art-v2-queued",
                    "sender-v2-queued",
                    legacyNonce,
                    legacyTag,
                    legacySig,
                    legacyPayload,
                    legacyRaw,
                ),
            )
            rawDb.execSQL(
                """
                INSERT INTO `dtn_envelopes` (
                    message_id, protocol_version, sender_identity, creation_time, ttl_expiry,
                    priority, coarse_category, location_flag, nonce_iv, auth_tag, signature,
                    encrypted_payload, raw_envelope_bytes, delivery_state, retry_count,
                    last_attempt_time, next_retry_time, created_at_local
                ) VALUES (
                    ?, 1, ?, 2500, 150000, 1, 0, 0, ?, ?, ?, ?, ?, 'FORWARDED_TO_PEER', 0, 4000, NULL, 2500
                )
                """.trimIndent(),
                arrayOf<Any?>(
                    "art-v2-forwarded",
                    "sender-v2-forwarded",
                    legacyNonce,
                    legacyTag,
                    legacySig,
                    legacyPayload,
                    legacyRaw,
                ),
            )
            rawDb.execSQL(
                "INSERT INTO `dtn_dedup_cache` (message_id, first_seen_time, expires_at) VALUES ('art-v2-queued', 2000, 120000)",
            )
            rawDb.execSQL(
                "INSERT INTO `dtn_dedup_cache` (message_id, first_seen_time, expires_at) VALUES ('art-v2-forwarded', 2500, 150000)",
            )
            rawDb.version = 2
        } finally {
            rawDb.close()
        }

        // 3. Open through Room builder registering production MIGRATION_2_3 (and MIGRATION_1_2, matching DtnDatabaseProvider).
        val migratedDb = openTempDatabase(dbName)

        // 4 & 5. Verify existing v2 records are intact and new v3 columns are NULL for pre-v3 rows.
        val migratedQueued = migratedDb.envelopeDao().getEnvelopeById("art-v2-queued")
        assertNotNull(migratedQueued)
        assertEquals(1, migratedQueued?.protocolVersion)
        assertEquals("sender-v2-queued", migratedQueued?.senderIdentity)
        assertEquals(2000L, migratedQueued?.creationTime)
        assertEquals(120_000L, migratedQueued?.ttlExpiry)
        assertEquals(DtnPriority.CRITICAL.rawValue, migratedQueued?.priority)
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, migratedQueued?.deliveryState)
        assertEquals(1, migratedQueued?.retryCount)
        assertEquals(3000L, migratedQueued?.lastAttemptTime)
        assertEquals(9500L, migratedQueued?.nextRetryTime)
        assertArrayEquals(legacyNonce, migratedQueued?.nonceIv)
        assertArrayEquals(legacyTag, migratedQueued?.authTag)
        assertArrayEquals(legacySig, migratedQueued?.signature)
        assertArrayEquals(legacyPayload, migratedQueued?.encryptedPayload)
        assertArrayEquals(legacyRaw, migratedQueued?.rawEnvelopeBytes)
        assertNull(migratedQueued?.recipientKeyId)
        assertNull(migratedQueued?.encapsulatedDek)
        assertFalse(DtnEnvelope.fromEntity(migratedQueued!!).hasValidDec03EncapsulationMetadata())

        val migratedForwarded = migratedDb.envelopeDao().getEnvelopeById("art-v2-forwarded")
        assertNotNull(migratedForwarded)
        assertEquals(DtnDeliveryState.FORWARDED_TO_PEER.name, migratedForwarded?.deliveryState)
        assertNull(migratedForwarded?.nextRetryTime)
        assertNull(migratedForwarded?.recipientKeyId)
        assertNull(migratedForwarded?.encapsulatedDek)

        assertNotNull(migratedDb.dedupDao().getRecordById("art-v2-queued"))
        assertNotNull(migratedDb.dedupDao().getRecordById("art-v2-forwarded"))

        val sqliteDb = migratedDb.openHelper.writableDatabase
        sqliteDb.query(
            "SELECT recipient_key_id, encapsulated_dek FROM dtn_envelopes WHERE message_id = ?",
            arrayOf("art-v2-queued"),
        ).use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertTrue(cursor.isNull(0))
            assertTrue(cursor.isNull(1))
        }

        // 8. Verify exported v3 schema: version, identity hash, columns, nullability, PKs, and indexes.
        sqliteDb.query("PRAGMA user_version").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals(3, cursor.getInt(0))
        }
        sqliteDb.query("SELECT identity_hash FROM room_master_table WHERE id = 42").use { cursor ->
            assertTrue(cursor.moveToFirst())
            assertEquals("b48870b2b588171fa9cd0da508851744", cursor.getString(0))
        }

        data class ColumnMeta(val type: String, val notNull: Int, val pk: Int)

        val actualEnvelopeColumns = linkedMapOf<String, ColumnMeta>()
        sqliteDb.query("PRAGMA table_info(`dtn_envelopes`)").use { cursor ->
            val nameIdx = cursor.getColumnIndexOrThrow("name")
            val typeIdx = cursor.getColumnIndexOrThrow("type")
            val notNullIdx = cursor.getColumnIndexOrThrow("notnull")
            val pkIdx = cursor.getColumnIndexOrThrow("pk")
            while (cursor.moveToNext()) {
                actualEnvelopeColumns[cursor.getString(nameIdx)] = ColumnMeta(
                    type = cursor.getString(typeIdx),
                    notNull = cursor.getInt(notNullIdx),
                    pk = cursor.getInt(pkIdx),
                )
            }
        }
        val expectedEnvelopeColumns = linkedMapOf(
            "message_id" to ColumnMeta("TEXT", 1, 1),
            "protocol_version" to ColumnMeta("INTEGER", 1, 0),
            "sender_identity" to ColumnMeta("TEXT", 1, 0),
            "creation_time" to ColumnMeta("INTEGER", 1, 0),
            "ttl_expiry" to ColumnMeta("INTEGER", 1, 0),
            "priority" to ColumnMeta("INTEGER", 1, 0),
            "coarse_category" to ColumnMeta("INTEGER", 1, 0),
            "location_flag" to ColumnMeta("INTEGER", 1, 0),
            "nonce_iv" to ColumnMeta("BLOB", 1, 0),
            "auth_tag" to ColumnMeta("BLOB", 1, 0),
            "signature" to ColumnMeta("BLOB", 1, 0),
            "encrypted_payload" to ColumnMeta("BLOB", 1, 0),
            "raw_envelope_bytes" to ColumnMeta("BLOB", 1, 0),
            "delivery_state" to ColumnMeta("TEXT", 1, 0),
            "retry_count" to ColumnMeta("INTEGER", 1, 0),
            "last_attempt_time" to ColumnMeta("INTEGER", 1, 0),
            "next_retry_time" to ColumnMeta("INTEGER", 0, 0),
            "created_at_local" to ColumnMeta("INTEGER", 1, 0),
            "recipient_key_id" to ColumnMeta("TEXT", 0, 0),
            "encapsulated_dek" to ColumnMeta("BLOB", 0, 0),
        )
        assertEquals(expectedEnvelopeColumns, actualEnvelopeColumns)

        val actualDedupColumns = linkedMapOf<String, ColumnMeta>()
        sqliteDb.query("PRAGMA table_info(`dtn_dedup_cache`)").use { cursor ->
            val nameIdx = cursor.getColumnIndexOrThrow("name")
            val typeIdx = cursor.getColumnIndexOrThrow("type")
            val notNullIdx = cursor.getColumnIndexOrThrow("notnull")
            val pkIdx = cursor.getColumnIndexOrThrow("pk")
            while (cursor.moveToNext()) {
                actualDedupColumns[cursor.getString(nameIdx)] = ColumnMeta(
                    type = cursor.getString(typeIdx),
                    notNull = cursor.getInt(notNullIdx),
                    pk = cursor.getInt(pkIdx),
                )
            }
        }
        val expectedDedupColumns = linkedMapOf(
            "message_id" to ColumnMeta("TEXT", 1, 1),
            "first_seen_time" to ColumnMeta("INTEGER", 1, 0),
            "expires_at" to ColumnMeta("INTEGER", 0, 0),
        )
        assertEquals(expectedDedupColumns, actualDedupColumns)

        val envelopeIndexes = linkedMapOf<String, Pair<Int, List<String>>>()
        sqliteDb.query("PRAGMA index_list(`dtn_envelopes`)").use { cursor ->
            val nameIdx = cursor.getColumnIndexOrThrow("name")
            val uniqueIdx = cursor.getColumnIndexOrThrow("unique")
            while (cursor.moveToNext()) {
                val indexName = cursor.getString(nameIdx)
                val isUnique = cursor.getInt(uniqueIdx)
                if (!indexName.startsWith("sqlite_autoindex_")) {
                    val cols = mutableListOf<String>()
                    sqliteDb.query("PRAGMA index_info(`$indexName`)").use { infoCursor ->
                        val colNameIdx = infoCursor.getColumnIndexOrThrow("name")
                        while (infoCursor.moveToNext()) {
                            cols += infoCursor.getString(colNameIdx)
                        }
                    }
                    envelopeIndexes[indexName] = isUnique to cols
                }
            }
        }
        assertEquals(
            mapOf(
                "idx_dtn_priority_ttl" to (0 to listOf("priority", "ttl_expiry")),
                "idx_dtn_state" to (0 to listOf("delivery_state")),
            ),
            envelopeIndexes,
        )

        val dedupIndexes = linkedMapOf<String, Pair<Int, List<String>>>()
        sqliteDb.query("PRAGMA index_list(`dtn_dedup_cache`)").use { cursor ->
            val nameIdx = cursor.getColumnIndexOrThrow("name")
            val uniqueIdx = cursor.getColumnIndexOrThrow("unique")
            while (cursor.moveToNext()) {
                val indexName = cursor.getString(nameIdx)
                val isUnique = cursor.getInt(uniqueIdx)
                if (!indexName.startsWith("sqlite_autoindex_")) {
                    val cols = mutableListOf<String>()
                    sqliteDb.query("PRAGMA index_info(`$indexName`)").use { infoCursor ->
                        val colNameIdx = infoCursor.getColumnIndexOrThrow("name")
                        while (infoCursor.moveToNext()) {
                            cols += infoCursor.getString(colNameIdx)
                        }
                    }
                    dedupIndexes[indexName] = isUnique to cols
                }
            }
        }
        assertEquals(
            mapOf("idx_dedup_expiry" to (0 to listOf("expires_at"))),
            dedupIndexes,
        )

        // 6 & 7. Insert a new v3 record with recipient_key_id and encapsulated_dek and verify persistence across reopen.
        val expectedDek = ByteArray(80) { (it + 1).toByte() }
        val v3Envelope = createSampleEnvelope(
            messageId = "art-v3-sealed-1",
            priority = DtnPriority.CRITICAL,
            ttlExpiry = 130_000L,
            creationTime = 10_000L,
        ).copy(
            recipientKeyId = "gw-v3-art-key-1",
            encapsulatedDek = expectedDek,
        )
        val queueManager = DtnQueueManager(migratedDb, currentTimeMillis = { 10_000L })
        assertTrue(queueManager.enqueueOutboundEnvelope(v3Envelope) is DtnOutboundEnqueueResult.Enqueued)
        // Verify PRIMARY KEY constraint rejects duplicate message_id insert on migrated table
        assertEquals(-1L, migratedDb.envelopeDao().insertEnvelope(v3Envelope.toEntity()))
        closeTempDatabase(migratedDb)

        val reopenedV3Db = openTempDatabase(dbName)
        val persistedV3 = reopenedV3Db.envelopeDao().getEnvelopeById("art-v3-sealed-1")
        assertNotNull(persistedV3)
        assertEquals("gw-v3-art-key-1", persistedV3?.recipientKeyId)
        assertArrayEquals(expectedDek, persistedV3?.encapsulatedDek)
        assertTrue(DtnEnvelope.fromEntity(persistedV3!!).hasValidDec03EncapsulationMetadata())
        assertNotNull(reopenedV3Db.dedupDao().getRecordById("art-v3-sealed-1"))

        val bridge: DtnTransportBridge = DtnQueueManager(reopenedV3Db, currentTimeMillis = { 10_000L })
        val pendingAfterMigration = bridge.getPendingEnvelopesForTransmission(limit = 10)
        assertEquals(listOf("art-v2-queued", "art-v3-sealed-1"), pendingAfterMigration.map { it.messageId })

        closeTempDatabase(reopenedV3Db)
        deleteTempDatabaseFiles(dbName)
    }

    private fun newTempDbName(label: String): String {
        val name = "dtn_inst_${label}_${UUID.randomUUID()}.db"
        trackedDbNames += name
        return name
    }

    private fun openTempDatabase(dbName: String): DtnDatabase {
        val db = Room.databaseBuilder(context, DtnDatabase::class.java, dbName)
            .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
            .build()
        trackedDatabases += db
        return db
    }

    private fun closeTempDatabase(db: DtnDatabase) {
        if (db.isOpen) {
            db.close()
        }
        trackedDatabases.remove(db)
    }

    private fun deleteTempDatabaseFiles(dbName: String) {
        val mainFile = context.getDatabasePath(dbName)
        listOf(
            mainFile,
            File("${mainFile.path}-wal"),
            File("${mainFile.path}-shm"),
            File("${mainFile.path}-journal"),
        ).forEach { file ->
            if (file.exists()) {
                file.delete()
            }
        }
    }

    private fun createTestIngress(
        db: DtnDatabase,
        currentTimeMillis: () -> Long,
    ): SecureDtnIngress {
        val replayStore = RoomReplayRecordStore(db, db.dedupDao())
        val coordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = currentTimeMillis),
        )
        return SecureDtnIngress(db, CoordinatorMeshIncomingSecurityPort(coordinator))
    }

    private fun createSampleEnvelope(
        messageId: String,
        priority: DtnPriority,
        ttlExpiry: Long,
        creationTime: Long = 1_000L,
    ): DtnEnvelope = DtnEnvelope(
        messageId = messageId,
        protocolVersion = 1,
        senderIdentity = "art-sender-pubkey-1",
        creationTime = creationTime,
        ttlExpiry = ttlExpiry,
        priority = priority,
        coarseCategory = 0,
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
