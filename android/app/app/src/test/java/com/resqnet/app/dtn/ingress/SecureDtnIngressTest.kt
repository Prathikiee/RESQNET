package com.resqnet.app.dtn.ingress

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.MeshIncomingSecurityPort
import com.resqnet.app.security.integration.RelayForwardingDisposition
import com.resqnet.app.security.integration.RelayVerificationDecision
import com.resqnet.app.security.integration.SecurityFailureSanitizer
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.trust.AuthorizationStatus
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderAuthorizationDecision
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.AuthorizationOutcome
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import com.resqnet.app.security.verification.SecurityVerificationOutcome
import com.resqnet.app.security.verification.SecurityVerificationRequest
import com.resqnet.app.security.verification.SignatureOutcome
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class SecureDtnIngressTest {

    private lateinit var database: DtnDatabase
    private lateinit var replayStore: RoomReplayRecordStore
    private lateinit var securityPort: MeshIncomingSecurityPort
    private lateinit var ingress: SecureDtnIngress

    private val keyPair = TinkEd25519Support.generateRawKeyPair()
    private val senderPublicKey = SigningPublicKey(keyPair.rawPublicKeyBytes)

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext(),
            DtnDatabase::class.java,
        ).allowMainThreadQueries().build()

        replayStore = RoomReplayRecordStore(database, database.dedupDao())

        val coordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 10_000L }),
        )

        securityPort = CoordinatorMeshIncomingSecurityPort(coordinator)
        ingress = SecureDtnIngress(database, securityPort)
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun testValidAuthenticatedMessageEnqueuedAtomically() = runBlocking {
        val messageId = "valid-msg-1"
        val payload = "Emergency assistance needed".toByteArray()
        val sigBytes = TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, payload)
        val signature = SignatureBytes(sigBytes)

        val request = SecurityVerificationRequest(
            senderPublicKey = senderPublicKey,
            canonicalPayload = payload,
            signature = signature,
            claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
            replayCheckRequest = ReplayCheckRequest(messageId = messageId, messageTimestampMillis = 9000L, expirationTimeMillis = 50000L),
        )

        val envelope = createSampleEnvelope(messageId, DtnPriority.CRITICAL, ttlExpiry = 50000L)
        val result = ingress.processIncomingEnvelope(envelope, request)

        assertTrue(result is DtnIngressResult.Enqueued)
        assertEquals(1, database.envelopeDao().countEnvelopes())
        assertEquals(1, database.dedupDao().countRecords())

        val savedEnvelope = database.envelopeDao().getEnvelopeById(messageId)
        assertNotNull(savedEnvelope)
        assertEquals(messageId, savedEnvelope?.messageId)
    }

    @Test
    fun testRejectedSecurityVerificationRollsBackReplayRecord() = runBlocking {
        val messageId = "rejected-msg-1"
        val payload = "Emergency assistance needed".toByteArray()
        val badSignature = SignatureBytes(ByteArray(64) { 0xFF.toByte() })

        val request = SecurityVerificationRequest(
            senderPublicKey = senderPublicKey,
            canonicalPayload = payload,
            signature = badSignature,
            claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
            replayCheckRequest = ReplayCheckRequest(messageId = messageId, messageTimestampMillis = 9000L, expirationTimeMillis = 50000L),
        )

        val envelope = createSampleEnvelope(messageId, DtnPriority.CRITICAL, ttlExpiry = 50000L)
        val result = ingress.processIncomingEnvelope(envelope, request)

        assertTrue(result is DtnIngressResult.Rejected)
        assertEquals(0, database.envelopeDao().countEnvelopes())
        assertEquals(0, database.dedupDao().countRecords())
    }

    @Test
    fun testAtomicRollbackWhenEnvelopePersistenceFails() = runBlocking {
        val messageId = "failed-persist-1"
        val payload = "Emergency assistance needed".toByteArray()
        val sigBytes = TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, payload)
        val signature = SignatureBytes(sigBytes)

        val request = SecurityVerificationRequest(
            senderPublicKey = senderPublicKey,
            canonicalPayload = payload,
            signature = signature,
            claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
            replayCheckRequest = ReplayCheckRequest(messageId = messageId, messageTimestampMillis = 9000L, expirationTimeMillis = 50000L),
        )

        val mockPort = object : MeshIncomingSecurityPort {
            override suspend fun verifyIncomingForRelay(request: SecurityVerificationRequest): RelayVerificationDecision {
                replayStore.recordIfAbsent(com.resqnet.app.security.replay.ReplayEntry(messageId, 10_000L, 50_000L))

                val dummyOutcome = SecurityVerificationOutcome(
                    signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                    authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                    payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
                    replayOutcome = ReplayOutcome.CLEAR,
                    senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    failure = null,
                )
                val report = SecurityFailureSanitizer.toReport(dummyOutcome)
                return RelayVerificationDecision(
                    messageId = messageId,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    verificationOutcome = dummyOutcome,
                    forwardingDisposition = RelayForwardingDisposition.ALLOW_CIPHERTEXT_FORWARD,
                    securityReport = report,
                )
            }
        }

        val failingIngress = SecureDtnIngress(database, mockPort)

        val envelope = createSampleEnvelope(messageId, DtnPriority.CRITICAL, ttlExpiry = 50000L)
        database.envelopeDao().insertEnvelope(envelope.toEntity())
        assertEquals(1, database.envelopeDao().countEnvelopes())
        assertEquals(0, database.dedupDao().countRecords())

        val result = failingIngress.processIncomingEnvelope(envelope, request)

        assertTrue(result is DtnIngressResult.Failed)
        assertEquals(0, database.dedupDao().countRecords())
    }

    @Test
    fun testPreservesCancellationException() = runBlocking {
        val cancellingPort = object : MeshIncomingSecurityPort {
            override suspend fun verifyIncomingForRelay(request: SecurityVerificationRequest): RelayVerificationDecision {
                throw CancellationException("Cancelled")
            }
        }

        val cancellingIngress = SecureDtnIngress(database, cancellingPort)
        val envelope = createSampleEnvelope("cancel-msg", DtnPriority.ROUTINE, 50000L)

        val request = SecurityVerificationRequest(
            senderPublicKey = senderPublicKey,
            canonicalPayload = "data".toByteArray(),
            signature = SignatureBytes(ByteArray(64)),
            claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
            replayCheckRequest = ReplayCheckRequest("cancel-msg", 9000L, 50000L),
        )

        var caughtCancellation = false
        try {
            cancellingIngress.processIncomingEnvelope(envelope, request)
        } catch (e: CancellationException) {
            caughtCancellation = true
        }
        assertTrue(caughtCancellation)
    }

    @Test
    fun testDuplicateIncomingEnvelopeIsRejectedAndNotStoredTwice() = runBlocking {
        val messageId = "dup-ingress-1"
        val payload = "Duplicate check payload".toByteArray()
        val sigBytes = TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, payload)
        val signature = SignatureBytes(sigBytes)

        val request = SecurityVerificationRequest(
            senderPublicKey = senderPublicKey,
            canonicalPayload = payload,
            signature = signature,
            claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
            replayCheckRequest = ReplayCheckRequest(
                messageId = messageId,
                messageTimestampMillis = 9000L,
                expirationTimeMillis = 50000L,
            ),
        )
        val envelope = createSampleEnvelope(messageId, DtnPriority.CRITICAL, ttlExpiry = 50000L)

        val first = ingress.processIncomingEnvelope(envelope, request)
        assertTrue(first is DtnIngressResult.Enqueued)

        val second = ingress.processIncomingEnvelope(envelope, request)
        assertTrue(second is DtnIngressResult.Rejected)
        val rejected = second as DtnIngressResult.Rejected
        assertEquals(ReplayOutcome.REPLAY_DETECTED, rejected.decision.verificationOutcome.replayOutcome)
        assertEquals(1, database.envelopeDao().countEnvelopes())
        assertEquals(1, database.dedupDao().countRecords())
    }

    @Test
    fun testDuplicateIncomingEnvelopeRejectedAcrossFileBackedRestart() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val dbName = "ingress_dup_${java.util.UUID.randomUUID()}.db"
        val dbFile = context.getDatabasePath(dbName)
        dbFile.parentFile?.mkdirs()

        val messageId = "dup-restart-1"
        val payload = "Restart duplicate check".toByteArray()
        val sigBytes = TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, payload)
        val request = SecurityVerificationRequest(
            senderPublicKey = senderPublicKey,
            canonicalPayload = payload,
            signature = SignatureBytes(sigBytes),
            claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
            replayCheckRequest = ReplayCheckRequest(
                messageId = messageId,
                messageTimestampMillis = 9000L,
                expirationTimeMillis = 50000L,
            ),
        )
        val envelope = createSampleEnvelope(messageId, DtnPriority.URGENT, ttlExpiry = 50000L)

        var db1: DtnDatabase? = null
        var db2: DtnDatabase? = null
        try {
            db1 = Room.databaseBuilder(context, DtnDatabase::class.java, dbName)
                .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
                .allowMainThreadQueries()
                .build()
            val ingress1 = SecureDtnIngress(
                db1,
                CoordinatorMeshIncomingSecurityPort(
                    SecurityVerificationCoordinator(
                        signatureVerifier = TinkEd25519SignatureVerifier(),
                        senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                        replayDetector = DefaultReplayDetector(
                            RoomReplayRecordStore(db1, db1.dedupDao()),
                            currentTimeMillis = { 10_000L },
                        ),
                    ),
                ),
            )
            assertTrue(ingress1.processIncomingEnvelope(envelope, request) is DtnIngressResult.Enqueued)
            db1.close()
            db1 = null

            db2 = Room.databaseBuilder(context, DtnDatabase::class.java, dbName)
                .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
                .allowMainThreadQueries()
                .build()
            val ingress2 = SecureDtnIngress(
                db2,
                CoordinatorMeshIncomingSecurityPort(
                    SecurityVerificationCoordinator(
                        signatureVerifier = TinkEd25519SignatureVerifier(),
                        senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                        replayDetector = DefaultReplayDetector(
                            RoomReplayRecordStore(db2, db2.dedupDao()),
                            currentTimeMillis = { 12_000L },
                        ),
                    ),
                ),
            )
            val afterRestart = ingress2.processIncomingEnvelope(envelope, request)
            assertTrue(afterRestart is DtnIngressResult.Rejected)
            assertEquals(1, db2.envelopeDao().countEnvelopes())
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
    ): DtnEnvelope = DtnEnvelope(
        messageId = messageId,
        protocolVersion = 1,
        senderIdentity = "01020304",
        creationTime = 9000L,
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
        createdAtLocal = 9000L,
    )
}
