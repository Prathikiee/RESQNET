package com.resqnet.app

import android.Manifest
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosSubmissionGateway
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.db.DtnDatabaseProvider
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.mesh.BleMeshNodeHost
import com.resqnet.app.mesh.MeshTransportCoordinator
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.advertiser.BleAdvertiseController
import com.resqnet.app.mesh.advertiser.BleAdvertiser
import com.resqnet.app.mesh.config.MeshProtocolConfig
import com.resqnet.app.mesh.gatt.BleGattClientController
import com.resqnet.app.mesh.gatt.BleGattClientSession
import com.resqnet.app.mesh.gatt.BleGattFrameSendStatus
import com.resqnet.app.mesh.gatt.BleGattIncomingReceiver
import com.resqnet.app.mesh.gatt.BleGattOutgoingSender
import com.resqnet.app.mesh.gatt.BleGattServerController
import com.resqnet.app.mesh.gatt.OutboundMeshTransferResult
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.FrameProcessResult
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.ingress.TransportFrameReassembler
import com.resqnet.app.mesh.ingress.WireEnvelopeParseResult
import com.resqnet.app.mesh.scanner.BlePeer
import com.resqnet.app.mesh.scanner.BleScanController
import com.resqnet.app.mesh.scanner.BleScanner
import com.resqnet.app.mesh.wifidirect.WifiDirectAdapterManager
import com.resqnet.app.mesh.wifidirect.WifiDirectConnectionManager
import com.resqnet.app.mesh.wifidirect.WifiDirectDiscoveryManager
import com.resqnet.app.mesh.wifidirect.WifiDirectNodeHost
import com.resqnet.app.mesh.wifidirect.WifiDirectPeer
import com.resqnet.app.mesh.wifidirect.WifiDirectSocketReceiver
import com.resqnet.app.mesh.wifidirect.WifiP2pConnectionController
import com.resqnet.app.mesh.wifidirect.WifiP2pDiscoveryController
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.DtnSecureSosSubmissionGateway
import com.resqnet.app.security.integration.OutboundSosSecuritySealer
import com.resqnet.app.security.integration.ProvisionedRecipientEncryptionKeyProvider
import com.resqnet.app.security.integration.UnprovisionedEncryptionKeyProvider
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.EncryptionKeyProvider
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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.BeforeClass
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.net.InetAddress
import java.security.SecureRandom
import java.util.Collections
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34], application = DtnResqnetApplication::class)
class DtnResqnetApplicationTest {

    @After
    fun tearDown() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        app.startupRecoveryJob?.join()
        app.meshTransportCoordinator?.stop()
        DtnDatabaseProvider.resetForTesting()
    }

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

    @Test
    fun testUnprovisionedProductionEncryptionKeyProviderFailsClosedWithRetryableFailureAndNoPersistence() = runBlocking {
        // 1a. Live DtnResqnetApplication with production UnprovisionedEncryptionKeyProvider
        val liveApp = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        liveApp.startupRecoveryJob?.join()
        val liveDb = liveApp.database!!
        val initialEnvelopeCount = liveDb.envelopeDao().countEnvelopes()
        val initialDedupCount = liveDb.dedupDao().countRecords()

        val draft = SosDraft(
            messageId = "app-unprovisioned-1",
            category = EmergencyCategory.MEDICAL,
            description = "Production key unprovisioned test",
            creationTimeMillis = 1_500_000L,
        )
        val liveResult = liveApp.sosSubmissionGateway!!.submit(draft)
        assertTrue(liveResult is SosSubmissionResult.Failed)
        assertEquals(SosDeliveryState.REJECTED_OR_FAILED, liveResult.deliveryState)
        assertTrue((liveResult as SosSubmissionResult.Failed).isRetryable)
        assertEquals(initialEnvelopeCount, liveDb.envelopeDao().countEnvelopes())
        assertEquals(initialDedupCount, liveDb.dedupDao().countRecords())
        assertNull(liveDb.envelopeDao().getEnvelopeById(draft.messageId))
        assertNull(liveDb.dedupDao().getRecordById(draft.messageId))

        // 1b. Isolate UnprovisionedEncryptionKeyProvider on DtnResqnetApplication (with test-only Robolectric signing)
        val isolatedDb = Room.inMemoryDatabaseBuilder(liveApp, DtnDatabase::class.java)
            .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
            .allowMainThreadQueries()
            .build()
        try {
            val testProtection = InMemoryTestKeyProtectionProvider()
            val signingProvider = createTestSigningProvider(testProtection)
            val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
                testProtection,
                InMemoryHpkeKeyRecordStore(),
            )
            val nowMillis = 2_000_000L

            liveApp.dtnInitializer = object : DtnInitializer() {
                override fun createDatabase(context: Context): DtnDatabase = isolatedDb

                override fun createQueueManager(database: DtnDatabase): DtnQueueManager =
                    DtnQueueManager(database, currentTimeMillis = { nowMillis })

                // Keep super.createEncryptionKeyProvider() -> UnprovisionedEncryptionKeyProvider
                override fun createSosSubmissionGateway(
                    context: Context,
                    queueManager: DtnQueueManager,
                ): SosSubmissionGateway {
                    assertTrue(createEncryptionKeyProvider() is UnprovisionedEncryptionKeyProvider)
                    return DtnSecureSosSubmissionGateway(
                        sealer = OutboundSosSecuritySealer(
                            signingKeyManager = signingProvider,
                            messageSigner = signingProvider,
                            encryptionKeyProvider = createEncryptionKeyProvider(),
                            dekGenerator = SecureRandomDekGenerator(),
                            payloadCipher = TinkAesGcmPayloadCipher(),
                            hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
                        ),
                        dtnQueueManager = queueManager,
                        wireCodec = Dec06BinaryWireEnvelopeCodec(),
                        ioDispatcher = Dispatchers.Unconfined,
                    )
                }

                override fun createMeshTransportCoordinator(
                    context: Context,
                    ingressBridge: MeshToDtnIngressBridge,
                    queueManager: DtnQueueManager,
                    applicationScope: CoroutineScope,
                    awaitStartupRecovery: suspend () -> Unit,
                ): MeshTransportCoordinator? = null
            }
            liveApp.onCreate()
            liveApp.startupRecoveryJob?.join()

            val result = liveApp.sosSubmissionGateway!!.submit(draft.copy(creationTimeMillis = nowMillis))
            assertTrue(result is SosSubmissionResult.Failed)
            assertEquals(SosDeliveryState.REJECTED_OR_FAILED, result.deliveryState)
            assertTrue((result as SosSubmissionResult.Failed).isRetryable)
            assertEquals(0, isolatedDb.envelopeDao().countEnvelopes())
            assertEquals(0, isolatedDb.dedupDao().countRecords())
        } finally {
            isolatedDb.close()
        }
    }

    @Test
    fun testSosSubmissionWithTestDependenciesQueuesOfflinePreservesFieldsAndRejectsDuplicates() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        app.startupRecoveryJob?.join()

        val isolatedDb = Room.inMemoryDatabaseBuilder(app, DtnDatabase::class.java)
            .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
            .allowMainThreadQueries()
            .build()
        try {
            val fixedNow = 3_000_000L
            val testProtection = InMemoryTestKeyProtectionProvider()
            val signingProvider = createTestSigningProvider(testProtection)
            val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
                testProtection,
                InMemoryHpkeKeyRecordStore(),
            )
            val testGatewayKeyId = KeyId("test-gw-app-key-1")
            val gatewayPub = (
                hpkeManager.getOrCreateRecipientKey(
                    DecryptionKeyHandle(KeyAlias("test.gw.app"), keyId = testGatewayKeyId),
                ) as SecurityOutcome.Success
                ).value.publicKey!!

            app.dtnInitializer = object : DtnInitializer() {
                override fun createDatabase(context: Context): DtnDatabase = isolatedDb

                override fun createQueueManager(database: DtnDatabase): DtnQueueManager =
                    DtnQueueManager(database, currentTimeMillis = { fixedNow })

                override fun createEncryptionKeyProvider(): EncryptionKeyProvider =
                    ProvisionedRecipientEncryptionKeyProvider(
                        listOf(RecipientEncryptionKeyDescriptor(testGatewayKeyId, gatewayPub)),
                    )

                override fun createSosSubmissionGateway(
                    context: Context,
                    queueManager: DtnQueueManager,
                ): SosSubmissionGateway = DtnSecureSosSubmissionGateway(
                    sealer = OutboundSosSecuritySealer(
                        signingKeyManager = signingProvider,
                        messageSigner = signingProvider,
                        encryptionKeyProvider = createEncryptionKeyProvider(),
                        dekGenerator = SecureRandomDekGenerator(),
                        payloadCipher = TinkAesGcmPayloadCipher(),
                        hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
                    ),
                    dtnQueueManager = queueManager,
                    wireCodec = Dec06BinaryWireEnvelopeCodec(),
                    ioDispatcher = Dispatchers.Unconfined,
                )

                override fun createMeshTransportCoordinator(
                    context: Context,
                    ingressBridge: MeshToDtnIngressBridge,
                    queueManager: DtnQueueManager,
                    applicationScope: CoroutineScope,
                    awaitStartupRecovery: suspend () -> Unit,
                ): MeshTransportCoordinator? = null
            }
            app.onCreate()
            app.startupRecoveryJob?.join()

            val primaryDraft = SosDraft(
                messageId = "app-sos-valid-1",
                category = EmergencyCategory.MEDICAL,
                description = "Two injured people at north bridge",
                creationTimeMillis = fixedNow,
                location = SosLocation(
                    status = LocationStatus.AVAILABLE,
                    latitude = 12.9716,
                    longitude = 77.5946,
                    accuracyMeters = 6.0,
                    fixTimestampMillis = fixedNow - 100L,
                ),
                batteryLevelPercent = 72,
            )

            val firstResult = app.sosSubmissionGateway!!.submit(primaryDraft)
            assertTrue(firstResult is SosSubmissionResult.QueuedOffline)
            assertEquals(primaryDraft.messageId, (firstResult as SosSubmissionResult.QueuedOffline).messageId)
            assertEquals(SosDeliveryState.QUEUED_OFFLINE, firstResult.deliveryState)

            val storedEntity = isolatedDb.envelopeDao().getEnvelopeById(primaryDraft.messageId)
            assertNotNull(storedEntity)
            val stored = DtnEnvelope.fromEntity(storedEntity!!)
            assertEquals(primaryDraft.messageId, stored.messageId)
            assertTrue(stored.rawEnvelopeBytes.isNotEmpty())
            assertTrue(Dec06BinaryWireEnvelopeCodec().parse(stored.rawEnvelopeBytes) is WireEnvelopeParseResult.Parsed)
            assertEquals(testGatewayKeyId.value, stored.recipientKeyId)
            assertNotNull(stored.encapsulatedDek)
            assertTrue(stored.hasValidDec03EncapsulationMetadata())
            assertEquals(DtnDeliveryState.QUEUED_OFFLINE, stored.deliveryState)
            assertEquals(DtnPriority.CRITICAL, stored.priority)

            val dedupRecord = isolatedDb.dedupDao().getRecordById(primaryDraft.messageId)
            assertNotNull(dedupRecord)
            assertEquals(stored.ttlExpiry, dedupRecord?.expiresAt)

            // Duplicate message ID must fail closed without overwriting the original queued envelope
            val conflictingDraft = primaryDraft.copy(
                category = EmergencyCategory.OTHER,
                description = "Attempted overwrite with different content",
                creationTimeMillis = fixedNow + 5_000L,
            )
            val duplicateResult = app.sosSubmissionGateway!!.submit(conflictingDraft)
            assertTrue(duplicateResult is SosSubmissionResult.Failed)
            assertFalse((duplicateResult as SosSubmissionResult.Failed).isRetryable)

            val afterDuplicateEntity = isolatedDb.envelopeDao().getEnvelopeById(primaryDraft.messageId)!!
            assertEquals(stored, DtnEnvelope.fromEntity(afterDuplicateEntity))
            assertArrayEquals(stored.rawEnvelopeBytes, afterDuplicateEntity.rawEnvelopeBytes)
            assertArrayEquals(stored.encapsulatedDek, afterDuplicateEntity.encapsulatedDek)
            assertEquals(1, isolatedDb.envelopeDao().countEnvelopes())
            assertEquals(1, isolatedDb.dedupDao().countRecords())
        } finally {
            isolatedDb.close()
        }
    }

    @Test
    fun testSuccessfulEnqueueTriggersOutboundMeshSyncWithForceResetCooldownTrue() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        prepareReadyBleDevice(app)
        app.startupRecoveryJob?.join()

        val isolatedDb = Room.inMemoryDatabaseBuilder(app, DtnDatabase::class.java)
            .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
            .allowMainThreadQueries()
            .build()
        var coordinator: MeshTransportCoordinator? = null
        try {
            var nowMillis = 5_000_000L
            val testProtection = InMemoryTestKeyProtectionProvider()
            val signingProvider = createTestSigningProvider(testProtection)
            val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
                testProtection,
                InMemoryHpkeKeyRecordStore(),
            )
            val testGatewayKeyId = KeyId("test-gw-sync-key-1")
            val gatewayPub = (
                hpkeManager.getOrCreateRecipientKey(
                    DecryptionKeyHandle(KeyAlias("test.gw.sync"), keyId = testGatewayKeyId),
                ) as SecurityOutcome.Success
                ).value.publicKey!!

            val gattController = FakeGattServerController()
            val advController = FakeAdvertiseController()
            val scanController = FakeScanController()
            var outgoingSessionOpens = 0
            val sentFrames = Collections.synchronizedList(mutableListOf<ByteArray>())
            val transferResults = Collections.synchronizedList(mutableListOf<OutboundMeshTransferResult>())

            val bleConfig = MeshProtocolConfig.defaultBleEndpointConfig()
            val bleClientController = object : BleGattClientController {
                override suspend fun sendFrames(
                    device: BluetoothDevice,
                    serviceUuid: UUID,
                    characteristicUuid: UUID,
                    frames: List<ByteArray>,
                    writeTimeoutMillis: Long,
                ): Boolean = false

                override suspend fun openSession(
                    device: BluetoothDevice,
                    serviceUuid: UUID,
                    characteristicUuid: UUID,
                    requestedMtu: Int,
                    defaultMtu: Int,
                    connectTimeoutMillis: Long,
                ): BleGattClientSession {
                    outgoingSessionOpens++
                    return object : BleGattClientSession {
                        override val negotiatedMtu: Int = 517
                        override suspend fun sendFrames(
                            frames: List<ByteArray>,
                            transferTimeoutMillis: Long,
                            maxChunkRetries: Int,
                        ): BleGattFrameSendStatus {
                            frames.forEach { sentFrames.add(it) }
                            return BleGattFrameSendStatus.SENT
                        }

                        override fun close() = Unit
                    }
                }
            }

            app.dtnInitializer = object : DtnInitializer() {
                override fun createDatabase(context: Context): DtnDatabase = isolatedDb

                override fun createQueueManager(database: DtnDatabase): DtnQueueManager =
                    DtnQueueManager(database, currentTimeMillis = { nowMillis })

                override fun createEncryptionKeyProvider(): EncryptionKeyProvider =
                    ProvisionedRecipientEncryptionKeyProvider(
                        listOf(RecipientEncryptionKeyDescriptor(testGatewayKeyId, gatewayPub)),
                    )

                override fun createSosSubmissionGateway(
                    context: Context,
                    queueManager: DtnQueueManager,
                ): SosSubmissionGateway = DtnSecureSosSubmissionGateway(
                    sealer = OutboundSosSecuritySealer(
                        signingKeyManager = signingProvider,
                        messageSigner = signingProvider,
                        encryptionKeyProvider = createEncryptionKeyProvider(),
                        dekGenerator = SecureRandomDekGenerator(),
                        payloadCipher = TinkAesGcmPayloadCipher(),
                        hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
                    ),
                    dtnQueueManager = queueManager,
                    wireCodec = Dec06BinaryWireEnvelopeCodec(),
                    ioDispatcher = Dispatchers.Unconfined,
                )

                override fun createMeshTransportCoordinator(
                    context: Context,
                    ingressBridge: MeshToDtnIngressBridge,
                    queueManager: DtnQueueManager,
                    applicationScope: CoroutineScope,
                    awaitStartupRecovery: suspend () -> Unit,
                ): MeshTransportCoordinator {
                    val adapterManager = BleAdapterManager(context)
                    val bleHost = BleMeshNodeHost(
                        config = bleConfig,
                        advertiser = BleAdvertiser(bleConfig.serviceUuid, adapterManager, advController),
                        scanner = BleScanner(context, bleConfig.serviceUuid, adapterManager, scanController),
                        gattIncomingReceiver = BleGattIncomingReceiver(
                            serviceUuid = bleConfig.serviceUuid,
                            incomingCharacteristicUuid = bleConfig.incomingCharacteristicUuid,
                            ingressBridge = ingressBridge,
                            adapterManager = adapterManager,
                            gattController = gattController,
                            coroutineScope = applicationScope,
                        ),
                        gattOutgoingSender = BleGattOutgoingSender(
                            serviceUuid = bleConfig.serviceUuid,
                            incomingCharacteristicUuid = bleConfig.incomingCharacteristicUuid,
                            dtnTransportBridge = queueManager,
                            adapterManager = adapterManager,
                            clientController = bleClientController,
                        ),
                        coroutineScope = applicationScope,
                        autoSyncDiscoveredPeers = true,
                        monitorAdapterState = false,
                        peerSyncCooldownMillis = 60_000L,
                        elapsedRealtimeMillis = { nowMillis },
                    )
                    val wfdConfig = MeshProtocolConfig.defaultWifiDirectConfig().copy(listenPort = 0)
                    val wfdAdapterManager = WifiDirectAdapterManager(context)
                    val wfdHost = WifiDirectNodeHost(
                        config = wfdConfig,
                        adapterManager = wfdAdapterManager,
                        socketReceiver = WifiDirectSocketReceiver(
                            ingressBridge = ingressBridge,
                            coroutineScope = applicationScope,
                            config = wfdConfig,
                            bindAddress = InetAddress.getLoopbackAddress(),
                        ),
                        discoveryManager = WifiDirectDiscoveryManager(
                            serviceInstanceName = wfdConfig.serviceInstanceName,
                            serviceType = wfdConfig.serviceType,
                            adapterManager = wfdAdapterManager,
                            discoveryController = FakeWfdDiscoveryController(),
                        ),
                        connectionManager = WifiDirectConnectionManager(
                            adapterManager = wfdAdapterManager,
                            controller = FakeWfdConnectionController(),
                        ),
                        coroutineScope = applicationScope,
                        autoConnectAndSync = false,
                    )
                    return MeshTransportCoordinator(
                        bleHost = bleHost,
                        wifiDirectHost = wfdHost,
                        coroutineScope = applicationScope,
                        awaitStartupRecovery = awaitStartupRecovery,
                    )
                }
            }

            app.onCreate()
            app.startupRecoveryJob?.join()
            coordinator = app.meshTransportCoordinator!!
            val report = coordinator.start(
                listener = object : MeshTransportCoordinator.Listener {
                    override fun onBleTransferCompleted(peer: BlePeer, result: OutboundMeshTransferResult) {
                        transferResults.add(result)
                    }
                },
                sdkInt = 35,
                isPermissionGranted = { true },
            )
            assertTrue(report.bleReport.allAccepted)
            assertNotNull(gattController.callback)
            gattController.callback!!.onStarted()

            // Discover peer while queue is empty -> places peer in 60s cooldown (nextAllowedSyncMillis = +60_000ms)
            val peerDevice = app.getSystemService(BluetoothManager::class.java).adapter
                .getRemoteDevice("AA:BB:CC:DD:EE:42")
            scanController.callbacks.last().onDeviceFound(peerDevice, -55, 100L)
            withTimeout(3_000L) {
                while (transferResults.size < 1) {
                    delay(10L)
                }
            }
            assertEquals(0, outgoingSessionOpens)

            // Advance only 1s (59s left in cooldown). forceResetCooldown=false must NOT flush even if queued directly
            nowMillis += 1_000L
            coordinator.triggerOutboundSync(forceResetCooldown = false)
            delay(100L)
            assertEquals(0, outgoingSessionOpens)

            // Submit SOS through DtnResqnetApplication.sosSubmissionGateway -> QueuedOffline triggers forceResetCooldown=true
            val draft = SosDraft(
                messageId = "app-sos-sync-cooldown-reset-1",
                category = EmergencyCategory.FIRE,
                description = "Roof fire spreading",
                creationTimeMillis = nowMillis,
            )
            val submitResult = app.sosSubmissionGateway!!.submit(draft)
            assertTrue(submitResult is SosSubmissionResult.QueuedOffline)

            withTimeout(3_000L) {
                while (transferResults.size < 2) {
                    delay(10L)
                }
            }
            assertEquals(1, outgoingSessionOpens)
            val syncedEntity = isolatedDb.envelopeDao().getEnvelopeById(draft.messageId)!!
            assertEquals(DtnDeliveryState.FORWARDED_TO_PEER.name, syncedEntity.deliveryState)
            val reassembler = TransportFrameReassembler()
            var reassembledResult: FrameProcessResult? = null
            for (frame in sentFrames) {
                reassembledResult = reassembler.onChunkReceived("test-peer", frame)
            }
            assertTrue(reassembledResult is FrameProcessResult.CompleteMessage)
            assertArrayEquals(
                syncedEntity.rawEnvelopeBytes,
                (reassembledResult as FrameProcessResult.CompleteMessage).rawEnvelopeBytes,
            )
        } finally {
            coordinator?.stop()
            isolatedDb.close()
        }
    }

    private fun createTestSigningProvider(keyProtection: KeyProtectionProvider): HybridEd25519SigningProvider =
        HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )

    @Suppress("DEPRECATION")
    private fun prepareReadyBleDevice(context: Context) {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(context as android.app.Application).grantPermissions(
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_SCAN,
        )
        val adapter = context.getSystemService(BluetoothManager::class.java).adapter
        shadowOf(adapter).setState(BluetoothAdapter.STATE_ON)
        shadowOf(adapter).setIsMultipleAdvertisementSupported(true)
    }

    private class FakeGattServerController : BleGattServerController {
        var callback: BleGattServerController.Callback? = null
        override fun start(serviceUuid: UUID, incomingCharacteristicUuid: UUID, callback: BleGattServerController.Callback) {
            this.callback = callback
        }

        override fun sendResponse(device: BluetoothDevice, requestId: Int, status: Int, offset: Int, value: ByteArray?) = Unit
        override fun stop(callback: BleGattServerController.Callback) = Unit
    }

    private class FakeAdvertiseController : BleAdvertiseController {
        val callbacks = mutableListOf<BleAdvertiseController.Callback>()
        override fun start(serviceUuid: UUID, callback: BleAdvertiseController.Callback) {
            callbacks.add(callback)
            callback.onStarted()
        }

        override fun stop(callback: BleAdvertiseController.Callback) = Unit
    }

    private class FakeScanController : BleScanController {
        val callbacks = mutableListOf<BleScanController.Callback>()
        override fun start(serviceUuid: UUID, scanMode: Int, callback: BleScanController.Callback) {
            callbacks.add(callback)
        }

        override fun stop(callback: BleScanController.Callback) = Unit
    }

    private class FakeWfdDiscoveryController : WifiP2pDiscoveryController {
        override fun start(
            serviceInstanceName: String,
            serviceType: String,
            advertisedPort: Int,
            callback: WifiP2pDiscoveryController.Callback,
        ) {
            callback.onStarted()
        }

        override fun stop(callback: WifiP2pDiscoveryController.Callback) = Unit
    }

    private class FakeWfdConnectionController : WifiP2pConnectionController {
        override fun startMonitoring(callback: WifiP2pConnectionController.Callback) = Unit
        override fun connect(deviceAddress: String, callback: WifiP2pConnectionController.Callback) = Unit
        override fun disconnect(callback: WifiP2pConnectionController.Callback) = Unit
        override fun stopMonitoring(callback: WifiP2pConnectionController.Callback) = Unit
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

    companion object {
        @JvmStatic
        @BeforeClass
        fun resetDatabaseProviderBeforeClass() {
            DtnDatabaseProvider.resetForTesting()
        }
    }
}
