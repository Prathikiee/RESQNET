package com.resqnet.app.dtn.integration

import android.content.Context
import androidx.room.Room
import androidx.room.RoomDatabase
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.dtn.queue.DtnOutboundEnqueueResult
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.queue.DtnTransportBridge
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.WireEnvelopeParseResult
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.DtnSecureSosSubmissionGateway
import com.resqnet.app.security.integration.OutboundSosSecuritySealer
import com.resqnet.app.security.integration.ProvisionedRecipientEncryptionKeyProvider
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.RecipientEncryptionKeyDescriptor
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import com.resqnet.app.security.keystore.InMemoryHpkeKeyRecordStore
import com.resqnet.app.security.keystore.InMemorySigningKeyRecordStore
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = android.app.Application::class)
class DtnGatewayRestartLifecycleTest {

    @Test
    fun sosDraftSurvivesRestartAndTransitions() = runBlocking {
        val context = ApplicationProvider.getApplicationContext<Context>()
        val dbName = "gw_${UUID.randomUUID().toString().take(8)}.db"
        val dbFile = context.getDatabasePath(dbName)
        dbFile.parentFile?.mkdirs()

        var dbPhase1: DtnDatabase? = null
        var dbPhase2: DtnDatabase? = null
        try {
            var nowMillis = 2_000_000L

            val keyProtection = InMemoryTestKeyProtectionProvider()
            val signingProvider = HybridEd25519SigningProvider(
                keyProtectionProvider = keyProtection,
                recordStore = InMemorySigningKeyRecordStore(),
                apiLevelProvider = { 30 },
                keystoreBackendProvider = { null },
            )
            val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
                keyProtectionProvider = keyProtection,
                recordStore = InMemoryHpkeKeyRecordStore(),
            )
            val hpkeCipher = TinkHpkeDekCipher(hpkeManager)
            val testGatewayKeyId = KeyId("test-gw-restart-key")
            val gatewayPublicKey = (
                hpkeManager.getOrCreateRecipientKey(
                    DecryptionKeyHandle(KeyAlias("test.gw.restart"), keyId = testGatewayKeyId),
                ) as SecurityOutcome.Success
                ).value.publicKey!!
            val keyProvider = ProvisionedRecipientEncryptionKeyProvider(
                listOf(RecipientEncryptionKeyDescriptor(testGatewayKeyId, gatewayPublicKey)),
            )

            // Phase 1: Open file-backed DB and submit SOS envelopes through DtnSecureSosSubmissionGateway
            dbPhase1 = openFileBackedDb(context, dbName)
            val queuePhase1 = DtnQueueManager(dbPhase1, currentTimeMillis = { nowMillis })
            val logsPhase1 = mutableListOf<String>()
            val gatewayPhase1 = DtnSecureSosSubmissionGateway(
                sealer = OutboundSosSecuritySealer(
                    signingKeyManager = signingProvider,
                    messageSigner = signingProvider,
                    encryptionKeyProvider = keyProvider,
                    dekGenerator = SecureRandomDekGenerator(),
                    payloadCipher = TinkAesGcmPayloadCipher(),
                    hpkeDekCipher = hpkeCipher,
                ),
                dtnQueueManager = queuePhase1,
                ioDispatcher = Dispatchers.Unconfined,
                safeLogger = { logsPhase1.add(it) },
            )

            val primaryDraft = SosDraft(
                messageId = "restart-sos-critical-1",
                category = EmergencyCategory.MEDICAL,
                description = "Collapsed stairwell, person trapped",
                creationTimeMillis = nowMillis,
                location = SosLocation(
                    status = LocationStatus.AVAILABLE,
                    latitude = 12.9716,
                    longitude = 77.5946,
                    accuracyMeters = 4.5,
                    fixTimestampMillis = nowMillis - 50L,
                ),
                batteryLevelPercent = 58,
            )
            val interruptedDraft = SosDraft(
                messageId = "restart-sos-urgent-2",
                category = EmergencyCategory.FLOOD,
                description = "Road submerged near clinic",
                creationTimeMillis = nowMillis + 100L,
                batteryLevelPercent = 57,
            )

            val res1 = gatewayPhase1.submit(primaryDraft)
            assertTrue("Expected QueuedOffline for primaryDraft, got $res1; logs=$logsPhase1", res1 is SosSubmissionResult.QueuedOffline)
            val res2 = gatewayPhase1.submit(interruptedDraft)
            assertTrue("Expected QueuedOffline for interruptedDraft, got $res2; logs=$logsPhase1", res2 is SosSubmissionResult.QueuedOffline)

            val initialStored1 = DtnEnvelope.fromEntity(
                dbPhase1.envelopeDao().getEnvelopeById(primaryDraft.messageId)!!,
            )
            val initialStored2 = DtnEnvelope.fromEntity(
                dbPhase1.envelopeDao().getEnvelopeById(interruptedDraft.messageId)!!,
            )
            // Simulate an interrupted transmission on message 2 prior to DB close/restart
            assertTrue(queuePhase1.onTransmissionStarted(interruptedDraft.messageId))
            assertEquals(
                DtnDeliveryState.TRANSMITTING.name,
                dbPhase1.envelopeDao().getEnvelopeById(interruptedDraft.messageId)?.deliveryState,
            )

            dbPhase1.close()
            dbPhase1 = null

            // Phase 2: Reopen the same SQLite database and run startup recovery
            nowMillis += 1_000L
            dbPhase2 = openFileBackedDb(context, dbName)
            val queuePhase2 = DtnQueueManager(dbPhase2, currentTimeMillis = { nowMillis })
            val bridgePhase2: DtnTransportBridge = queuePhase2

            val recoveredTransmitting = queuePhase2.initializeOnStartup()
            assertEquals(1, recoveredTransmitting)

            // Retrieve pending envelopes via DtnTransportBridge (CRITICAL first, URGENT second)
            val pending = bridgePhase2.getPendingEnvelopesForTransmission(limit = 10)
            assertEquals(listOf(primaryDraft.messageId, interruptedDraft.messageId), pending.map { it.messageId })

            val recovered1 = pending[0]
            assertArrayEquals(initialStored1.rawEnvelopeBytes, recovered1.rawEnvelopeBytes)
            assertEquals(testGatewayKeyId.value, recovered1.recipientKeyId)
            assertArrayEquals(initialStored1.encapsulatedDek, recovered1.encapsulatedDek)
            assertTrue(recovered1.hasValidDec03EncapsulationMetadata())
            assertEquals(DtnPriority.CRITICAL, recovered1.priority)
            assertEquals(DtnDeliveryState.QUEUED_OFFLINE, recovered1.deliveryState)
            val parsedWire = Dec06BinaryWireEnvelopeCodec().parse(recovered1.rawEnvelopeBytes)
            assertTrue(parsedWire is WireEnvelopeParseResult.Parsed)

            val recovered2 = pending[1]
            assertArrayEquals(initialStored2.rawEnvelopeBytes, recovered2.rawEnvelopeBytes)
            assertEquals(testGatewayKeyId.value, recovered2.recipientKeyId)
            assertArrayEquals(initialStored2.encapsulatedDek, recovered2.encapsulatedDek)
            assertEquals(DtnDeliveryState.QUEUED_OFFLINE, recovered2.deliveryState)

            // Duplicate rejection after restart via both DtnSecureSosSubmissionGateway and DtnQueueManager
            val gatewayPhase2 = DtnSecureSosSubmissionGateway(
                sealer = OutboundSosSecuritySealer(
                    signingKeyManager = signingProvider,
                    messageSigner = signingProvider,
                    encryptionKeyProvider = keyProvider,
                    dekGenerator = SecureRandomDekGenerator(),
                    payloadCipher = TinkAesGcmPayloadCipher(),
                    hpkeDekCipher = hpkeCipher,
                ),
                dtnQueueManager = queuePhase2,
                ioDispatcher = Dispatchers.Unconfined,
            )
            val overwriteDraft = primaryDraft.copy(
                category = EmergencyCategory.OTHER,
                description = "Conflicting overwrite attempt after restart",
                creationTimeMillis = nowMillis,
            )
            val dupGatewayResult = gatewayPhase2.submit(overwriteDraft)
            assertTrue(dupGatewayResult is SosSubmissionResult.Failed)
            assertFalse((dupGatewayResult as SosSubmissionResult.Failed).isRetryable)

            val dupDirectResult = queuePhase2.enqueueOutboundEnvelope(
                initialStored1.copy(priority = DtnPriority.ROUTINE, rawEnvelopeBytes = byteArrayOf(0x01, 0x02)),
            )
            assertTrue(dupDirectResult is DtnOutboundEnqueueResult.Duplicate)

            val afterDuplicateCheck = DtnEnvelope.fromEntity(
                dbPhase2.envelopeDao().getEnvelopeById(primaryDraft.messageId)!!,
            )
            assertEquals(initialStored1, afterDuplicateCheck)
            assertEquals(2, dbPhase2.envelopeDao().countEnvelopes())
            assertEquals(2, dbPhase2.dedupDao().countRecords())

            // Transmission state transitions across DtnTransportBridge
            assertTrue(bridgePhase2.onTransmissionStarted(primaryDraft.messageId))
            assertFalse(bridgePhase2.onTransmissionStarted(primaryDraft.messageId))
            assertEquals(
                DtnDeliveryState.TRANSMITTING.name,
                dbPhase2.envelopeDao().getEnvelopeById(primaryDraft.messageId)?.deliveryState,
            )

            bridgePhase2.onTransmissionFailed(primaryDraft.messageId)
            val failedEntity = dbPhase2.envelopeDao().getEnvelopeById(primaryDraft.messageId)!!
            assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, failedEntity.deliveryState)
            assertEquals(1, failedEntity.retryCount)
            val scheduledRetryTime = failedEntity.nextRetryTime!!
            assertTrue(scheduledRetryTime >= nowMillis + 1_000L)

            // Inside backoff window: primaryDraft is held back; interruptedDraft remains eligible
            assertEquals(
                listOf(interruptedDraft.messageId),
                bridgePhase2.getPendingEnvelopesForTransmission(limit = 10).map { it.messageId },
            )

            // Advance past backoff window and complete peer + gateway deliveries
            nowMillis = scheduledRetryTime
            assertEquals(
                listOf(primaryDraft.messageId, interruptedDraft.messageId),
                bridgePhase2.getPendingEnvelopesForTransmission(limit = 10).map { it.messageId },
            )

            assertTrue(bridgePhase2.onTransmissionStarted(primaryDraft.messageId))
            bridgePhase2.onTransmissionSuccess(primaryDraft.messageId, reachedGateway = false)
            val forwardedEntity = dbPhase2.envelopeDao().getEnvelopeById(primaryDraft.messageId)!!
            assertEquals(DtnDeliveryState.FORWARDED_TO_PEER.name, forwardedEntity.deliveryState)
            assertNull(forwardedEntity.nextRetryTime)

            assertTrue(bridgePhase2.onTransmissionStarted(interruptedDraft.messageId))
            bridgePhase2.onTransmissionSuccess(interruptedDraft.messageId, reachedGateway = true)
            val deliveredEntity = dbPhase2.envelopeDao().getEnvelopeById(interruptedDraft.messageId)!!
            assertEquals(DtnDeliveryState.DELIVERED_TO_GATEWAY.name, deliveredEntity.deliveryState)
            assertNull(deliveredEntity.nextRetryTime)

            assertTrue(bridgePhase2.getPendingEnvelopesForTransmission(limit = 10).isEmpty())
        } finally {
            dbPhase1?.close()
            dbPhase2?.close()
            deleteSqliteFiles(dbFile)
        }
    }

    private fun openFileBackedDb(context: Context, dbName: String): DtnDatabase =
        Room.databaseBuilder(context, DtnDatabase::class.java, dbName)
            .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
            .setJournalMode(RoomDatabase.JournalMode.TRUNCATE)
            .allowMainThreadQueries()
            .build()

    private fun deleteSqliteFiles(dbFile: File) {
        listOf("", "-wal", "-shm", "-journal").forEach { suffix ->
            val candidate = File("${dbFile.path}$suffix")
            if (candidate.exists()) {
                candidate.delete()
            }
        }
    }

    private class InMemoryTestKeyProtectionProvider : KeyProtectionProvider {
        private val keys = ConcurrentHashMap<String, SecretKey>()
        private val random = SecureRandom()

        override fun supportedProtectionLevels(role: KeyRole): Set<KeyProtectionLevel> =
            setOf(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE)

        override suspend fun protectKeyMaterial(
            wrappingKey: WrappingKeyHandle,
            keyMaterial: SecretKeyMaterial,
        ): SecurityOutcome<ProtectedKeyBlob> {
            val key = keys.computeIfAbsent(wrappingKey.alias.value) {
                KeyGenerator.getInstance("AES").apply { init(256, random) }.generateKey()
            }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val iv = ByteArray(12).also { random.nextBytes(it) }
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
            return SecurityOutcome.Success(
                ProtectedKeyBlob(
                    ciphertext = keyMaterial.useBytes { cipher.doFinal(it) },
                    metadata = iv,
                ),
            )
        }

        override suspend fun unprotectKeyMaterial(
            wrappingKey: WrappingKeyHandle,
            protectedBlob: ProtectedKeyBlob,
        ): SecurityOutcome<SecretKeyMaterial> {
            val key = keys.getValue(wrappingKey.alias.value)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, protectedBlob.toMetadataByteArray()))
            return SecurityOutcome.Success(
                SecretKeyMaterial.takeOwnership(cipher.doFinal(protectedBlob.toCiphertextByteArray())),
            )
        }

        override suspend fun deleteWrappingKey(wrappingKey: WrappingKeyHandle): SecurityOutcome<Unit> {
            keys.remove(wrappingKey.alias.value)
            return SecurityOutcome.Success(Unit)
        }
    }
}
