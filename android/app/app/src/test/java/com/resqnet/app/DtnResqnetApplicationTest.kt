package com.resqnet.app

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = DtnResqnetApplication::class)
class DtnResqnetApplicationTest {

    @Test
    fun testApplicationInitializationSuccess() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        assertNotNull(app)
        assertTrue(app.isInitialized)
        assertNotNull(app.database)
        assertNotNull(app.dtnQueueManager)
        assertNotNull(app.secureDtnIngress)
        assertNotNull(app.meshToDtnIngressBridge)
        assertNotNull(app.meshTransportCoordinator)
        assertNotNull(app.sosSubmissionGateway)

        app.startupRecoveryJob?.join()
        assertTrue(app.isStartupRecoveryComplete)
    }

    @Test
    fun testApplicationStartupRecoveryResetsStuckTransmittingEnvelopes() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        val db = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val stuckEnvelope = DtnEnvelope(
                messageId = "app-recovery-1",
                protocolVersion = 1,
                senderIdentity = "sender-1",
                creationTime = 1_000L,
                ttlExpiry = Long.MAX_VALUE / 2,
                priority = DtnPriority.CRITICAL,
                coarseCategory = 1,
                locationFlag = 1,
                nonceIv = ByteArray(12) { 0x01 },
                authTag = ByteArray(16) { 0x02 },
                signature = ByteArray(64) { 0x03 },
                encryptedPayload = ByteArray(32) { 0x04 },
                rawEnvelopeBytes = ByteArray(64) { 0x05 },
                deliveryState = DtnDeliveryState.TRANSMITTING,
                retryCount = 1,
                lastAttemptTime = 2_000L,
                nextRetryTime = null,
                createdAtLocal = 1_000L,
            )
            db.envelopeDao().insertEnvelope(stuckEnvelope.toEntity())

            val testApp = DtnResqnetApplication()
            testApp.dtnInitializer = object : DtnInitializer() {
                override fun createDatabase(context: android.content.Context): DtnDatabase = db
            }
            testApp.onCreate()
            testApp.startupRecoveryJob?.join()

            assertTrue(testApp.isInitialized)
            assertTrue(testApp.isStartupRecoveryComplete)
            val recovered = db.envelopeDao().getEnvelopeById("app-recovery-1")
            assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, recovered?.deliveryState)
        } finally {
            db.close()
        }
    }

    @Test
    fun testApplicationInitializationFailureHandling() {
        // Create an uninitialized application instance and inject a failing DtnInitializer
        val failingApp = DtnResqnetApplication()
        failingApp.dtnInitializer = object : DtnInitializer() {
            override fun createDatabase(context: android.content.Context): com.resqnet.app.dtn.db.DtnDatabase {
                throw RuntimeException("Simulated database construction failure")
            }
        }

        failingApp.onCreate()

        assertFalse(failingApp.isInitialized)
        assertFalse(failingApp.isStartupRecoveryComplete)
        assertNull(failingApp.database)
        assertNull(failingApp.dtnQueueManager)
        assertNull(failingApp.secureDtnIngress)
        assertNull(failingApp.meshToDtnIngressBridge)
        assertNull(failingApp.meshTransportCoordinator)
        assertNull(failingApp.sosSubmissionGateway)
    }
}
