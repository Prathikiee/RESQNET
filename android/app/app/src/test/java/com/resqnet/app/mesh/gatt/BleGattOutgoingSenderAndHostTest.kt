package com.resqnet.app.mesh.gatt

import android.Manifest
import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.mesh.BleMeshNodeHost
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.advertiser.BleAdvertiseController
import com.resqnet.app.mesh.advertiser.BleAdvertiser
import com.resqnet.app.mesh.config.MeshProtocolConfig
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.InboundEnvelopeValidator
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.ingress.TransportFrameChunker
import com.resqnet.app.mesh.ingress.TransportFrameReassembler
import com.resqnet.app.mesh.scanner.BlePeer
import com.resqnet.app.mesh.scanner.BleScanController
import com.resqnet.app.mesh.scanner.BleScanner
import com.resqnet.app.security.config.BleMeshEndpointConfig
import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.CoordinatorGatewayDecryptionPort
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.Dec03GatewayDecryptionRequest
import com.resqnet.app.security.integration.DtnSecureSosSubmissionGateway
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.integration.GatewayDecryptionOutcome
import com.resqnet.app.security.integration.OutboundSosSecuritySealer
import com.resqnet.app.security.integration.ProvisionedRecipientEncryptionKeyProvider
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.EncryptionPublicKey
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
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import org.json.JSONObject
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BleGattOutgoingSenderAndHostTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private val serviceUuid = UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88283a")
    private val charUuid = UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88283b")

    private lateinit var senderDb: DtnDatabase
    private lateinit var receiverDb: DtnDatabase
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        senderDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        receiverDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
    }

    @After
    fun tearDown() {
        scope.cancel()
        senderDb.close()
        receiverDb.close()
    }

    @Test
    fun fullEndToEndSosOverBleGattReachesReceiverDtnDatabase() = runBlocking {
        prepareReadyBleDevice()

        val gwKeys = TinkHpkeSupport.generateRecipientKeyPair()
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())

        val encryptionKeyProvider = ProvisionedRecipientEncryptionKeyProvider(
            listOf(
                RecipientEncryptionKeyDescriptor(
                    keyId = KeyId("gw-e2e-1"),
                    publicKey = EncryptionPublicKey(gwKeys.rawPublicKeyBytes),
                ),
            ),
        )
        val now = System.currentTimeMillis()
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        val sosGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                encryptionKeyProvider = encryptionKeyProvider,
                dekGenerator = SecureRandomDekGenerator(),
                payloadCipher = TinkAesGcmPayloadCipher(),
                hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
            ),
            dtnQueueManager = senderQueue,
            wireCodec = Dec06BinaryWireEnvelopeCodec(),
            ioDispatcher = Dispatchers.Unconfined,
        )

        val submitResult = sosGateway.submit(
            SosDraft(
                messageId = "ble-e2e-msg-1",
                category = EmergencyCategory.MEDICAL,
                description = "Bridge over BLE GATT end-to-end test",
                creationTimeMillis = now,
                location = SosLocation(status = LocationStatus.AVAILABLE, latitude = 12.97, longitude = 77.59),
            ),
        )
        assertTrue(submitResult is SosSubmissionResult.QueuedOffline)
        val messageId = (submitResult as SosSubmissionResult.QueuedOffline).messageId

        val receiverIngress = SecureDtnIngress(
            database = receiverDb,
            securityPort = CoordinatorMeshIncomingSecurityPort(
                SecurityVerificationCoordinator(
                    signatureVerifier = TinkEd25519SignatureVerifier(),
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(
                        FailClosedReplayRecordStoreAdapter(
                            RoomReplayRecordStore(receiverDb, receiverDb.dedupDao()),
                        ),
                    ),
                ),
            ),
        )
        val receiverBridge = MeshToDtnIngressBridge(
            secureDtnIngress = receiverIngress,
            wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(),
            frameReassembler = TransportFrameReassembler(),
            validator = InboundEnvelopeValidator(),
        )
        val serverController = FakeGattServerController()
        val gattReceiver = BleGattIncomingReceiver(
            serviceUuid = serviceUuid,
            incomingCharacteristicUuid = charUuid,
            ingressBridge = receiverBridge,
            adapterManager = BleAdapterManager(context),
            gattController = serverController,
            coroutineScope = scope,
            maxWriteChunkBytes = 128,
        )
        val outcomes = mutableListOf<MeshIngressOutcome>()
        gattReceiver.start(
            object : BleGattIncomingReceiver.Listener {
                override fun onGattServerStarted() = Unit
                override fun onGattServerFailed(errorCode: Int) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) {
                    outcomes.add(outcome)
                }
            },
            sdkInt = 35,
        )
        serverController.callback?.onStarted()

        val peerDevice = remoteDevice("AA:BB:CC:DD:EE:42")
        val clientController = object : BleGattClientController {
            override suspend fun sendFrames(
                device: BluetoothDevice,
                serviceUuid: UUID,
                characteristicUuid: UUID,
                frames: List<ByteArray>,
                writeTimeoutMillis: Long,
            ): Boolean {
                val cb = serverController.callback ?: return false
                frames.forEachIndexed { idx, frame ->
                    cb.onCharacteristicWriteReceived(
                        device = device,
                        requestId = idx + 1,
                        characteristicUuid = characteristicUuid,
                        preparedWrite = false,
                        responseNeeded = true,
                        offset = 0,
                        value = frame,
                    )
                }
                return true
            }
        }
        val gattSender = BleGattOutgoingSender(
            serviceUuid = serviceUuid,
            incomingCharacteristicUuid = charUuid,
            dtnTransportBridge = senderQueue,
            adapterManager = BleAdapterManager(context),
            clientController = clientController,
            maxWriteChunkBytes = 128,
        )

        val result = gattSender.flushPendingToPeer(
            peer = BlePeer("ephemeral-peer-1", -55, 100L, peerDevice),
            reachedGateway = true,
            sdkInt = 35,
        )
        assertTrue(result is OutboundMeshTransferResult.Completed)
        val completed = result as OutboundMeshTransferResult.Completed
        assertEquals(1, completed.attemptedCount)
        assertEquals(1, completed.succeededCount)
        assertEquals(0, completed.failedCount)

        val storedAtReceiver = receiverDb.envelopeDao().getEnvelopeById(messageId)
        assertEquals(messageId, storedAtReceiver?.messageId)
        assertEquals("gw-e2e-1", storedAtReceiver?.recipientKeyId)
        assertTrue((storedAtReceiver?.encapsulatedDek?.size ?: 0) >= 48)
        assertEquals(DtnDeliveryState.DELIVERED_TO_GATEWAY.name, senderDb.envelopeDao().getEnvelopeById(messageId)?.deliveryState)
        assertTrue(outcomes.any { it is MeshIngressOutcome.Enqueued })
    }

    @Test
    fun chunkerRoundTripsAndOutgoingSenderRollsBackOnFailureAndCancellation() = runBlocking {
        prepareReadyBleDevice()
        val payload = ByteArray(1000) { (it % 251).toByte() }
        val frames = TransportFrameChunker.chunkEnvelope(payload, maxFrameBytes = 200)
        assertTrue(frames.size > 1)
        val reassembler = TransportFrameReassembler()
        var assembled: ByteArray? = null
        for (frame in frames) {
            val res = reassembler.onChunkReceived("peer-a", frame)
            if (res is com.resqnet.app.mesh.ingress.FrameProcessResult.CompleteMessage) {
                assembled = res.rawEnvelopeBytes
            }
        }
        assertArrayEquals(payload, assembled)

        val queue = DtnQueueManager(senderDb)
        val sampleEnv = com.resqnet.app.dtn.model.DtnEnvelope(
            messageId = "ble-fail-1",
            senderIdentity = "a".repeat(64),
            creationTime = 1_000L,
            ttlExpiry = System.currentTimeMillis() + 600_000L,
            priority = com.resqnet.app.dtn.model.DtnPriority.CRITICAL,
            coarseCategory = 0,
            locationFlag = 0,
            nonceIv = ByteArray(12) { 1 },
            authTag = ByteArray(16) { 2 },
            signature = ByteArray(64) { 3 },
            encryptedPayload = ByteArray(40) { 4 },
            rawEnvelopeBytes = ByteArray(180) { 5 },
        )
        queue.enqueueOutboundEnvelope(sampleEnv)

        val startedGate = CompletableDeferred<Unit>()
        val cancellableSender = BleGattOutgoingSender(
            serviceUuid = serviceUuid,
            incomingCharacteristicUuid = charUuid,
            dtnTransportBridge = queue,
            adapterManager = BleAdapterManager(context),
            clientController = object : BleGattClientController {
                override suspend fun sendFrames(
                    device: BluetoothDevice,
                    serviceUuid: UUID,
                    characteristicUuid: UUID,
                    frames: List<ByteArray>,
                    writeTimeoutMillis: Long,
                ): Boolean {
                    startedGate.complete(Unit)
                    kotlinx.coroutines.awaitCancellation()
                }
            },
        )
        val job = launch {
            cancellableSender.flushPendingToPeer(
                peer = BlePeer("p1", -60, 1L, remoteDevice("11:22:33:44:55:66")),
                sdkInt = 35,
            )
        }
        startedGate.await()
        job.cancel(CancellationException("test cancel"))
        job.join()

        val afterCancel = senderDb.envelopeDao().getEnvelopeById("ble-fail-1")
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, afterCancel?.deliveryState)
        assertEquals(1, afterCancel?.retryCount)
    }

    @Test
    fun bleMeshNodeHostRollsBackPartialStartWhenScannerFails() {
        prepareReadyBleDevice()
        val gattController = FakeGattServerController()
        val advController = FakeAdvertiseController()
        val scanController = object : BleScanController {
            override fun start(serviceUuid: UUID, scanMode: Int, callback: BleScanController.Callback) {
                throw IllegalStateException("scan start boom")
            }

            override fun stop(callback: BleScanController.Callback) = Unit
        }
        val ingress = SecureDtnIngress(
            database = receiverDb,
            securityPort = CoordinatorMeshIncomingSecurityPort(
                SecurityVerificationCoordinator(
                    signatureVerifier = TinkEd25519SignatureVerifier(),
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(
                        FailClosedReplayRecordStoreAdapter(
                            RoomReplayRecordStore(receiverDb, receiverDb.dedupDao()),
                        ),
                    ),
                ),
            ),
        )
        val host = BleMeshNodeHost(
            config = BleMeshEndpointConfig(serviceUuid = serviceUuid, incomingCharacteristicUuid = charUuid),
            advertiser = BleAdvertiser(serviceUuid, BleAdapterManager(context), advController),
            scanner = BleScanner(context, serviceUuid, BleAdapterManager(context), scanController),
            gattIncomingReceiver = BleGattIncomingReceiver(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                ingressBridge = MeshToDtnIngressBridge(
                    secureDtnIngress = ingress,
                    wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(),
                ),
                adapterManager = BleAdapterManager(context),
                gattController = gattController,
                coroutineScope = scope,
            ),
        )

        val gattFailedErrors = mutableListOf<Int>()
        val scanFailedErrors = mutableListOf<Int>()
        val report = host.start(
            object : BleMeshNodeHost.Listener {
                override fun onGattServerStarted() = Unit
                override fun onGattServerFailed(errorCode: Int) {
                    gattFailedErrors.add(errorCode)
                }
                override fun onAdvertisingStarted() = Unit
                override fun onAdvertisingFailed(errorCode: Int) = Unit
                override fun onPeerUpdated(peer: BlePeer) = Unit
                override fun onScanFailed(errorCode: Int) {
                    scanFailedErrors.add(errorCode)
                }
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            },
            sdkInt = 35,
        )

        // Advertising and scanning must NOT start until GATT service registration confirms success
        assertTrue(report.awaitingGattServiceRegistration)
        assertTrue(host.isStarting())
        assertTrue(advController.callbacks.isEmpty())
        assertFalse(host.advertiser.isAdvertising())
        assertFalse(host.advertiser.isStarting())

        // Once GATT service registration confirms, advertiser starts and scanner failure rolls everything back
        gattController.callback!!.onStarted()
        assertFalse(host.isStarting())
        assertFalse(host.isRunning())
        assertFalse(host.gattIncomingReceiver.isRunning())
        assertFalse(host.advertiser.isAdvertising())
        assertTrue(advController.stopped)
        assertTrue(gattController.stopped)
        assertEquals(1, scanFailedErrors.size)
        assertTrue(gattFailedErrors.isEmpty())
    }

    @Test
    fun mtuNegotiationChunksAt23ByteMtuAndRelaysMultiHopToGatewayDecryption() = runBlocking {
        prepareReadyBleDevice()

        val gwKeys = TinkHpkeSupport.generateRecipientKeyPair()
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)
        val gwKeyId = KeyId("gw-mtu-1")
        val gwHandle = DecryptionKeyHandle(KeyAlias("gw.mtu.1"), keyId = gwKeyId)
        val gwPub = (hpkeManager.getOrCreateRecipientKey(gwHandle) as SecurityOutcome.Success).value.publicKey!!
        val encryptionKeyProvider = ProvisionedRecipientEncryptionKeyProvider(
            listOf(RecipientEncryptionKeyDescriptor(gwKeyId, gwPub)),
        )

        val now = System.currentTimeMillis()
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        val sosGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                encryptionKeyProvider = encryptionKeyProvider,
                dekGenerator = SecureRandomDekGenerator(),
                payloadCipher = TinkAesGcmPayloadCipher(),
                hpkeDekCipher = hpkeCipher,
            ),
            dtnQueueManager = senderQueue,
            wireCodec = Dec06BinaryWireEnvelopeCodec(),
            ioDispatcher = Dispatchers.Unconfined,
        )
        assertTrue(
            sosGateway.submit(
                SosDraft(
                    messageId = "ble-mtu23-msg-1",
                    category = EmergencyCategory.MEDICAL,
                    description = "Multi-hop SOS under 23B ATT MTU",
                    creationTimeMillis = now,
                    location = SosLocation(status = LocationStatus.AVAILABLE, latitude = 12.9716, longitude = 77.5946),
                ),
            ) is SosSubmissionResult.QueuedOffline,
        )

        // Relay receiver & database
        val relayDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val relayQueue = DtnQueueManager(relayDb, currentTimeMillis = { now })
            val relayIngress = SecureDtnIngress(
                relayDb,
                CoordinatorMeshIncomingSecurityPort(
                    SecurityVerificationCoordinator(
                        signatureVerifier = TinkEd25519SignatureVerifier(),
                        senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                        replayDetector = DefaultReplayDetector(
                            FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(relayDb, relayDb.dedupDao())),
                        ),
                    ),
                ),
            )
            val relayServerCtrl = FakeGattServerController()
            val relayReceiver = BleGattIncomingReceiver(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                ingressBridge = MeshToDtnIngressBridge(
                    secureDtnIngress = relayIngress,
                    wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(),
                ),
                adapterManager = BleAdapterManager(context),
                gattController = relayServerCtrl,
                coroutineScope = scope,
            )
            relayReceiver.start(
                object : BleGattIncomingReceiver.Listener {
                    override fun onGattServerStarted() = Unit
                    override fun onGattServerFailed(errorCode: Int) = Unit
                    override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
                },
                sdkInt = 35,
            )
            relayServerCtrl.callback?.onStarted()

            // Hop 1: Originator -> Relay with minimum negotiated ATT MTU = 23 (20-byte frame limit!)
            val observedFrameSizes = mutableListOf<Int>()
            val hop1Sender = BleGattOutgoingSender(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                dtnTransportBridge = senderQueue,
                adapterManager = BleAdapterManager(context),
                clientController = SessionFakeGattClientController(
                    negotiatedMtu = 23,
                    onFrame = { frame ->
                        observedFrameSizes.add(frame.size)
                        relayServerCtrl.callback!!.onCharacteristicWriteReceived(
                            device = remoteDevice("AA:BB:CC:DD:EE:11"),
                            requestId = observedFrameSizes.size,
                            characteristicUuid = charUuid,
                            preparedWrite = false,
                            responseNeeded = true,
                            offset = 0,
                            value = frame,
                        )
                        BleGattFrameSendStatus.SENT
                    },
                ),
            )
            val hop1Res = hop1Sender.flushPendingToPeer(
                peer = BlePeer("peer-relay", -50, 1L, remoteDevice("AA:BB:CC:DD:EE:11")),
                reachedGateway = false,
                sdkInt = 35,
            ) as OutboundMeshTransferResult.Completed
            assertEquals(1, hop1Res.succeededCount)
            assertEquals(23, hop1Res.negotiatedMtu)
            assertTrue(observedFrameSizes.size > 20)
            assertTrue(observedFrameSizes.all { it <= 20 })
            assertEquals(
                DtnDeliveryState.FORWARDED_TO_PEER.name,
                senderDb.envelopeDao().getEnvelopeById("ble-mtu23-msg-1")?.deliveryState,
            )

            // Hop 2: Relay -> Gateway with negotiated ATT MTU = 247 (244-byte frame limit)
            val gwServerCtrl = FakeGattServerController()
            val gwIngress = SecureDtnIngress(
                receiverDb,
                CoordinatorMeshIncomingSecurityPort(
                    SecurityVerificationCoordinator(
                        signatureVerifier = TinkEd25519SignatureVerifier(),
                        senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                        replayDetector = DefaultReplayDetector(
                            FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(receiverDb, receiverDb.dedupDao())),
                        ),
                    ),
                ),
            )
            val gwReceiver = BleGattIncomingReceiver(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                ingressBridge = MeshToDtnIngressBridge(
                    secureDtnIngress = gwIngress,
                    wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(),
                ),
                adapterManager = BleAdapterManager(context),
                gattController = gwServerCtrl,
                coroutineScope = scope,
            )
            gwReceiver.start(
                object : BleGattIncomingReceiver.Listener {
                    override fun onGattServerStarted() = Unit
                    override fun onGattServerFailed(errorCode: Int) = Unit
                    override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
                },
                sdkInt = 35,
            )
            gwServerCtrl.callback?.onStarted()

            val hop2Sender = BleGattOutgoingSender(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                dtnTransportBridge = relayQueue,
                adapterManager = BleAdapterManager(context),
                clientController = SessionFakeGattClientController(
                    negotiatedMtu = 247,
                    onFrame = { frame ->
                        assertTrue(frame.size <= 244)
                        gwServerCtrl.callback!!.onCharacteristicWriteReceived(
                            device = remoteDevice("AA:BB:CC:DD:EE:22"),
                            requestId = 1,
                            characteristicUuid = charUuid,
                            preparedWrite = false,
                            responseNeeded = true,
                            offset = 0,
                            value = frame,
                        )
                        BleGattFrameSendStatus.SENT
                    },
                ),
            )
            val hop2Res = hop2Sender.flushPendingToPeer(
                peer = BlePeer("peer-gw", -45, 2L, remoteDevice("AA:BB:CC:DD:EE:22")),
                reachedGateway = true,
                sdkInt = 35,
            ) as OutboundMeshTransferResult.Completed
            assertEquals(1, hop2Res.succeededCount)
            assertEquals(
                DtnDeliveryState.DELIVERED_TO_GATEWAY.name,
                relayDb.envelopeDao().getEnvelopeById("ble-mtu23-msg-1")?.deliveryState,
            )

            // Gateway decrypts stored DEC-06 wire bytes
            val gwStored = receiverDb.envelopeDao().getEnvelopeById("ble-mtu23-msg-1")!!
            val parsed = (Dec06BinaryWireEnvelopeCodec().parse(gwStored.rawEnvelopeBytes)
                as com.resqnet.app.mesh.ingress.WireEnvelopeParseResult.Parsed).envelope
            val gwPort = CoordinatorGatewayDecryptionPort(
                coordinator = SecurityVerificationCoordinator(
                    signatureVerifier = TinkEd25519SignatureVerifier(),
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore()),
                ),
                hpkeDekCipher = hpkeCipher,
                payloadCipher = TinkAesGcmPayloadCipher(),
            )
            val decrypted = gwPort.verifyAndDecryptDec03(
                Dec03GatewayDecryptionRequest(
                    header = CanonicalHeaderMetadata(
                        protocolVersion = parsed.protocolVersion,
                        messageId = parsed.messageId,
                        senderPublicKey = parsed.senderPublicKeyBytes(),
                        creationTimeMillis = parsed.creationTimeMillis,
                        ttlExpiryMillis = parsed.ttlExpiryMillis,
                        priority = parsed.priorityRaw,
                        coarseCategory = parsed.coarseCategory,
                        locationFlag = parsed.locationFlag,
                        recipientKeyId = parsed.recipientKeyId,
                    ),
                    signature = SignatureBytes(parsed.signatureBytes()),
                    claimedCategory = parsed.claimedCategory,
                    requestedOperation = parsed.requestedOperation,
                    decryptionKey = gwHandle,
                    encapsulatedDek = HpkeEncapsulatedDek(parsed.encapsulatedDekBytes()!!),
                    sealedPayload = AesGcmSealedPayload(parsed.nonceIvBytes(), parsed.encryptedPayloadBytes(), parsed.authTagBytes()),
                    hpkeContextInfo = DtnSecureSosSubmissionGateway.outboundHpkeContextInfoBytes(),
                    receivedCanonicalSignedBytes = parsed.canonicalSignedBytes(),
                ),
            )
            assertTrue(decrypted is GatewayDecryptionOutcome.Decrypted)
            (decrypted as GatewayDecryptionOutcome.Decrypted).use { plain ->
                val json = JSONObject(plain.toByteArray().decodeToString())
                assertEquals("Multi-hop SOS under 23B ATT MTU", json.getString("incident_description"))
            }
        } finally {
            relayDb.close()
        }
    }

    @Test
    fun batchAbortsOnConnectionLostWithoutPenalizingUnclaimedEnvelopesAndPeerRejectedDoesNotAbort() = runBlocking {
        prepareReadyBleDevice()
        val queue = DtnQueueManager(senderDb)
        val env1 = sampleDtnEnvelope("batch-1", com.resqnet.app.dtn.model.DtnPriority.CRITICAL)
        val env2 = sampleDtnEnvelope("batch-2", com.resqnet.app.dtn.model.DtnPriority.URGENT)
        val env3 = sampleDtnEnvelope("batch-3", com.resqnet.app.dtn.model.DtnPriority.ROUTINE)
        queue.enqueueOutboundEnvelope(env1)
        queue.enqueueOutboundEnvelope(env2)
        queue.enqueueOutboundEnvelope(env3)

        var sessionOpens = 0
        var envSendCalls = 0
        val sender = BleGattOutgoingSender(
            serviceUuid = serviceUuid,
            incomingCharacteristicUuid = charUuid,
            dtnTransportBridge = queue,
            adapterManager = BleAdapterManager(context),
            clientController = object : BleGattClientController {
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
                    sessionOpens++
                    return object : BleGattClientSession {
                        override val negotiatedMtu: Int = 517
                        override suspend fun sendFrames(
                            frames: List<ByteArray>,
                            transferTimeoutMillis: Long,
                            maxChunkRetries: Int,
                        ): BleGattFrameSendStatus {
                            envSendCalls++
                            return when (envSendCalls) {
                                1 -> BleGattFrameSendStatus.PEER_REJECTED // batch-1 fails, session continues
                                2 -> BleGattFrameSendStatus.CONNECTION_LOST // batch-2 drops, batch aborts before batch-3
                                else -> BleGattFrameSendStatus.SENT
                            }
                        }

                        override fun close() = Unit
                    }
                }
            },
        )

        val res = sender.flushPendingToPeer(
            peer = BlePeer("p-batch", -55, 1L, remoteDevice("AA:BB:CC:DD:EE:33")),
            sdkInt = 35,
        ) as OutboundMeshTransferResult.Completed

        assertEquals(1, sessionOpens)
        assertEquals(2, res.attemptedCount)
        assertEquals(0, res.succeededCount)
        assertEquals(2, res.failedCount)
        assertTrue(res.abortedDueToLinkLoss)

        val row1 = senderDb.envelopeDao().getEnvelopeById("batch-1")!!
        val row2 = senderDb.envelopeDao().getEnvelopeById("batch-2")!!
        val row3 = senderDb.envelopeDao().getEnvelopeById("batch-3")!!
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, row1.deliveryState)
        assertEquals(1, row1.retryCount)
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, row2.deliveryState)
        assertEquals(1, row2.retryCount)
        // batch-3 was never claimed so retryCount stayed 0!
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, row3.deliveryState)
        assertEquals(0, row3.retryCount)
    }

    @Test
    fun hostHandlesAsyncRollbackAutoSyncCooldownAndAdapterStateRecovery() = runBlocking {
        prepareReadyBleDevice()
        var nowMillis = 10_000L
        val gattController = FakeGattServerController()
        val advController = FakeAdvertiseController(autoConfirm = false)
        val scanController = FakeScanController()
        val queue = DtnQueueManager(senderDb)
        queue.enqueueOutboundEnvelope(sampleDtnEnvelope("host-sync-1", com.resqnet.app.dtn.model.DtnPriority.CRITICAL))

        var outgoingOpens = 0
        var failNextOpen = true
        val outgoingSender = BleGattOutgoingSender(
            serviceUuid = serviceUuid,
            incomingCharacteristicUuid = charUuid,
            dtnTransportBridge = queue,
            adapterManager = BleAdapterManager(context),
            clientController = object : BleGattClientController {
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
                ): BleGattClientSession? {
                    outgoingOpens++
                    if (failNextOpen) return null
                    return object : BleGattClientSession {
                        override val negotiatedMtu: Int = 517
                        override suspend fun sendFrames(
                            frames: List<ByteArray>,
                            transferTimeoutMillis: Long,
                            maxChunkRetries: Int,
                        ): BleGattFrameSendStatus = BleGattFrameSendStatus.SENT

                        override fun close() = Unit
                    }
                }
            },
        )

        val ingress = SecureDtnIngress(
            receiverDb,
            CoordinatorMeshIncomingSecurityPort(
                SecurityVerificationCoordinator(
                    signatureVerifier = TinkEd25519SignatureVerifier(),
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(
                        FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(receiverDb, receiverDb.dedupDao())),
                    ),
                ),
            ),
        )
        val host = BleMeshNodeHost(
            config = BleMeshEndpointConfig(serviceUuid = serviceUuid, incomingCharacteristicUuid = charUuid),
            advertiser = BleAdvertiser(serviceUuid, BleAdapterManager(context), advController),
            scanner = BleScanner(context, serviceUuid, BleAdapterManager(context), scanController),
            gattIncomingReceiver = BleGattIncomingReceiver(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                ingressBridge = MeshToDtnIngressBridge(ingress, Dec06BinaryWireEnvelopeCodec()),
                adapterManager = BleAdapterManager(context),
                gattController = gattController,
                coroutineScope = scope,
            ),
            gattOutgoingSender = outgoingSender,
            coroutineScope = scope,
            autoSyncDiscoveredPeers = true,
            monitorAdapterState = false,
            peerSyncCooldownMillis = 5_000L,
            peerFailureBackoffBaseMillis = 5_000L,
            elapsedRealtimeMillis = { nowMillis },
        )

        val advErrors = java.util.Collections.synchronizedList(mutableListOf<Int>())
        val adapterEvents = java.util.Collections.synchronizedList(mutableListOf<Boolean>())
        val transferResults = java.util.Collections.synchronizedList(mutableListOf<OutboundMeshTransferResult>())
        val listener = object : BleMeshNodeHost.Listener {
            override fun onGattServerStarted() = Unit
            override fun onGattServerFailed(errorCode: Int) = Unit
            override fun onAdvertisingStarted() = Unit
            override fun onAdvertisingFailed(errorCode: Int) {
                advErrors.add(errorCode)
            }

            override fun onPeerUpdated(peer: BlePeer) = Unit
            override fun onScanFailed(errorCode: Int) = Unit
            override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            override fun onOutboundTransferCompleted(peer: BlePeer, result: OutboundMeshTransferResult) {
                transferResults.add(result)
            }

            override fun onAdapterStateChanged(bluetoothEnabled: Boolean) {
                adapterEvents.add(bluetoothEnabled)
            }
        }

        // 1. Async advertising failure rolls back GATT server and scanner cleanly
        val firstStartReport = host.start(listener, sdkInt = 35)
        assertTrue(firstStartReport.allAccepted)
        assertTrue(firstStartReport.awaitingGattServiceRegistration)
        assertTrue(host.isStarting())
        assertTrue(advController.callbacks.isEmpty())
        assertTrue(scanController.callbacks.isEmpty())
        gattController.callback!!.onStarted()
        assertFalse(host.isStarting())
        advController.callbacks.last().onStartFailed(3)
        assertEquals(listOf(3), advErrors)
        assertFalse(host.isRunning())
        assertFalse(host.gattIncomingReceiver.isRunning())
        assertFalse(host.scanner.isScanning())

        // 2. Restart cleanly, discover peer -> fails first open -> cooldown prevents rapid spam -> succeeds after backoff
        val secondStartReport = host.start(listener, sdkInt = 35)
        assertTrue(secondStartReport.allAccepted)
        assertTrue(host.isStarting())
        gattController.callback!!.onStarted()
        advController.callbacks.last().onStarted()
        assertTrue(host.isRunning())
        assertFalse(host.isStarting())

        val dev = remoteDevice("AA:BB:CC:DD:EE:88")
        scanController.callbacks.last().onDeviceFound(dev, -60, 100L)
        withTimeout(3_000L) {
            while (transferResults.size < 1) {
                delay(10L)
            }
        }
        assertEquals(1, outgoingOpens)
        // Immediate duplicate scan within 5s failure backoff does NOT spam connectGatt
        nowMillis += 1_000L
        scanController.callbacks.last().onDeviceFound(dev, -58, 200L)
        delay(50L)
        assertEquals(1, outgoingOpens)

        // Advance past backoff; next scan succeeds and marks host-sync-1 FORWARDED_TO_PEER!
        failNextOpen = false
        nowMillis += 10_000L
        scanController.callbacks.last().onDeviceFound(dev, -52, 300L)
        withTimeout(3_000L) {
            while (transferResults.size < 2) {
                delay(10L)
            }
        }
        assertEquals(2, outgoingOpens)
        assertEquals(
            DtnDeliveryState.FORWARDED_TO_PEER.name,
            senderDb.envelopeDao().getEnvelopeById("host-sync-1")?.deliveryState,
        )

        // 3. Bluetooth STATE_OFF tears down radios, STATE_ON restarts cleanly!
        host.handleAdapterStateChanged(BluetoothAdapter.STATE_OFF)
        assertFalse(host.isRunning())
        assertTrue(host.activePeersSnapshot().isEmpty())

        host.handleAdapterStateChanged(BluetoothAdapter.STATE_ON)
        gattController.callback!!.onStarted()
        advController.callbacks.last().onStarted()
        assertTrue(host.isRunning())
        assertEquals(listOf(false, true), adapterEvents)

        host.stop()
        assertFalse(host.isRunning())
    }

    @Test
    fun bleMeshNodeHostSequencesGattRegistrationBeforeAdvertisingAndScanning() {
        prepareReadyBleDevice()
        val events = mutableListOf<String>()
        lateinit var gattCallback: BleGattServerController.Callback
        val gattController = object : BleGattServerController {
            override fun start(serviceUuid: UUID, incomingCharacteristicUuid: UUID, callback: BleGattServerController.Callback) {
                events.add("gatt_start")
                gattCallback = callback
            }

            override fun sendResponse(device: BluetoothDevice, requestId: Int, status: Int, offset: Int, value: ByteArray?) = Unit
            override fun stop(callback: BleGattServerController.Callback) {
                events.add("gatt_stop")
            }
        }
        val advController = object : BleAdvertiseController {
            override fun start(serviceUuid: UUID, callback: BleAdvertiseController.Callback) {
                events.add("adv_start")
                callback.onStarted()
            }

            override fun stop(callback: BleAdvertiseController.Callback) {
                events.add("adv_stop")
            }
        }
        val scanController = object : BleScanController {
            override fun start(serviceUuid: UUID, scanMode: Int, callback: BleScanController.Callback) {
                events.add("scan_start")
            }

            override fun stop(callback: BleScanController.Callback) {
                events.add("scan_stop")
            }
        }
        val ingress = SecureDtnIngress(
            database = receiverDb,
            securityPort = CoordinatorMeshIncomingSecurityPort(
                SecurityVerificationCoordinator(
                    signatureVerifier = TinkEd25519SignatureVerifier(),
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(
                        FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(receiverDb, receiverDb.dedupDao())),
                    ),
                ),
            ),
        )
        val host = BleMeshNodeHost(
            config = BleMeshEndpointConfig(serviceUuid = serviceUuid, incomingCharacteristicUuid = charUuid),
            advertiser = BleAdvertiser(serviceUuid, BleAdapterManager(context), advController),
            scanner = BleScanner(context, serviceUuid, BleAdapterManager(context), scanController),
            gattIncomingReceiver = BleGattIncomingReceiver(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                ingressBridge = MeshToDtnIngressBridge(ingress, Dec06BinaryWireEnvelopeCodec()),
                adapterManager = BleAdapterManager(context),
                gattController = gattController,
                coroutineScope = scope,
            ),
            coroutineScope = scope,
            monitorAdapterState = false,
        )

        val report = host.start(
            object : BleMeshNodeHost.Listener {
                override fun onGattServerStarted() {
                    events.add("listener_gatt_started")
                }

                override fun onGattServerFailed(errorCode: Int) {
                    events.add("listener_gatt_failed:$errorCode")
                }

                override fun onAdvertisingStarted() {
                    events.add("listener_adv_started")
                }

                override fun onAdvertisingFailed(errorCode: Int) = Unit
                override fun onPeerUpdated(peer: BlePeer) = Unit
                override fun onScanFailed(errorCode: Int) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            },
            sdkInt = 35,
        )

        assertTrue(report.awaitingGattServiceRegistration)
        assertTrue(report.allAccepted)
        assertFalse(report.isFullyStarted)
        assertTrue(host.isStarting())
        assertFalse(host.isRunning())
        assertEquals(listOf("gatt_start"), events)

        // Calling start again while awaiting registration must NOT re-open GATT or start adv/scan prematurely
        val duplicateReport = host.start(
            object : BleMeshNodeHost.Listener {
                override fun onGattServerStarted() = Unit
                override fun onGattServerFailed(errorCode: Int) = Unit
                override fun onAdvertisingStarted() = Unit
                override fun onAdvertisingFailed(errorCode: Int) = Unit
                override fun onPeerUpdated(peer: BlePeer) = Unit
                override fun onScanFailed(errorCode: Int) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            },
            sdkInt = 35,
        )
        assertTrue(duplicateReport.awaitingGattServiceRegistration)
        assertEquals(listOf("gatt_start"), events)

        // GATT service added callback confirms GATT_SUCCESS -> advertising and scanning launch strictly afterwards
        gattCallback.onStarted()

        assertFalse(host.isStarting())
        assertTrue(host.isRunning())
        assertEquals(
            listOf("gatt_start", "adv_start", "scan_start", "listener_gatt_started", "listener_adv_started"),
            events,
        )

        host.stop()
        assertFalse(host.isRunning())
        assertFalse(host.isStarting())
    }

    @Test
    fun bleMeshNodeHostReportsFailureAndCleansUpWhenGattServiceRegistrationFailsOrStoppedEarly() {
        prepareReadyBleDevice()
        val gattController = FakeGattServerController()
        val advController = FakeAdvertiseController()
        val scanController = FakeScanController()
        val ingress = SecureDtnIngress(
            database = receiverDb,
            securityPort = CoordinatorMeshIncomingSecurityPort(
                SecurityVerificationCoordinator(
                    signatureVerifier = TinkEd25519SignatureVerifier(),
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(
                        FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(receiverDb, receiverDb.dedupDao())),
                    ),
                ),
            ),
        )
        val host = BleMeshNodeHost(
            config = BleMeshEndpointConfig(serviceUuid = serviceUuid, incomingCharacteristicUuid = charUuid),
            advertiser = BleAdvertiser(serviceUuid, BleAdapterManager(context), advController),
            scanner = BleScanner(context, serviceUuid, BleAdapterManager(context), scanController),
            gattIncomingReceiver = BleGattIncomingReceiver(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                ingressBridge = MeshToDtnIngressBridge(ingress, Dec06BinaryWireEnvelopeCodec()),
                adapterManager = BleAdapterManager(context),
                gattController = gattController,
                coroutineScope = scope,
            ),
            coroutineScope = scope,
            monitorAdapterState = false,
        )

        val gattErrors = mutableListOf<Int>()
        var gattStartedCount = 0
        val listener = object : BleMeshNodeHost.Listener {
            override fun onGattServerStarted() {
                gattStartedCount++
            }

            override fun onGattServerFailed(errorCode: Int) {
                gattErrors.add(errorCode)
            }

            override fun onAdvertisingStarted() = Unit
            override fun onAdvertisingFailed(errorCode: Int) = Unit
            override fun onPeerUpdated(peer: BlePeer) = Unit
            override fun onScanFailed(errorCode: Int) = Unit
            override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
        }

        // Case 1: Service registration fails asynchronously -> no advertising/scanning, failure reported, clean state
        val start1 = host.start(listener, sdkInt = 35)
        assertTrue(start1.awaitingGattServiceRegistration)
        assertTrue(host.isStarting())

        gattController.callback!!.onStartFailed(BluetoothGatt.GATT_FAILURE)

        assertEquals(listOf(BluetoothGatt.GATT_FAILURE), gattErrors)
        assertEquals(0, gattStartedCount)
        assertTrue(advController.callbacks.isEmpty())
        assertTrue(scanController.callbacks.isEmpty())
        assertFalse(host.isStarting())
        assertFalse(host.isRunning())
        assertFalse(host.gattIncomingReceiver.isRunning())
        assertFalse(host.gattIncomingReceiver.isStarting())

        // Case 2: Stopped before onServiceAdded fires -> GATT cleaned up and stale callback is ignored
        val start2 = host.start(listener, sdkInt = 35)
        assertTrue(start2.awaitingGattServiceRegistration)
        assertTrue(host.isStarting())
        val staleCallback = gattController.callback!!
        host.stop()

        assertTrue(gattController.stopped)
        assertFalse(host.isStarting())
        assertFalse(host.isRunning())

        staleCallback.onStarted()
        assertEquals(0, gattStartedCount)
        assertTrue(advController.callbacks.isEmpty())
        assertTrue(scanController.callbacks.isEmpty())
    }

    @Test
    fun bleMeshNodeHostPausesScanningDuringActiveGattTransferAndResumesAfterward() = runBlocking {
        prepareReadyBleDevice()
        val events = java.util.Collections.synchronizedList(mutableListOf<String>())
        val queue = DtnQueueManager(senderDb)
        val gattController = FakeGattServerController()
        val advController = FakeAdvertiseController()
        val scanController = object : BleScanController {
            val callbacks = mutableListOf<BleScanController.Callback>()
            override fun start(serviceUuid: UUID, scanMode: Int, callback: BleScanController.Callback) {
                callbacks.add(callback)
                events.add("scan_start")
            }

            override fun stop(callback: BleScanController.Callback) {
                events.add("scan_stop")
            }
        }

        var capturedRequestedMtu = -1
        var isRunningDuringTransfer = false
        lateinit var hostRef: BleMeshNodeHost

        val outgoingSender = BleGattOutgoingSender(
            serviceUuid = serviceUuid,
            incomingCharacteristicUuid = charUuid,
            dtnTransportBridge = queue,
            adapterManager = BleAdapterManager(context),
            clientController = object : BleGattClientController {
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
                    capturedRequestedMtu = requestedMtu
                    events.add("open_session")
                    isRunningDuringTransfer = hostRef.isRunning()
                    return object : BleGattClientSession {
                        override val negotiatedMtu: Int = 517

                        override suspend fun sendFrames(
                            frames: List<ByteArray>,
                            transferTimeoutMillis: Long,
                            maxChunkRetries: Int,
                        ): BleGattFrameSendStatus {
                            events.add("send_frames:${frames.size}")
                            assertTrue(frames.all { it.size <= 512 })
                            return BleGattFrameSendStatus.SENT
                        }

                        override fun close() {
                            events.add("close_session")
                        }
                    }
                }
            },
        )
        val ingress = SecureDtnIngress(
            database = receiverDb,
            securityPort = CoordinatorMeshIncomingSecurityPort(
                SecurityVerificationCoordinator(
                    signatureVerifier = TinkEd25519SignatureVerifier(),
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(
                        FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(receiverDb, receiverDb.dedupDao())),
                    ),
                ),
            ),
        )
        hostRef = BleMeshNodeHost(
            config = MeshProtocolConfig.defaultBleEndpointConfig(),
            advertiser = BleAdvertiser(serviceUuid, BleAdapterManager(context), advController),
            scanner = BleScanner(context, serviceUuid, BleAdapterManager(context), scanController),
            gattIncomingReceiver = BleGattIncomingReceiver(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                ingressBridge = MeshToDtnIngressBridge(ingress, Dec06BinaryWireEnvelopeCodec()),
                adapterManager = BleAdapterManager(context),
                gattController = gattController,
                coroutineScope = scope,
            ),
            gattOutgoingSender = outgoingSender,
            coroutineScope = scope,
            autoSyncDiscoveredPeers = true,
            monitorAdapterState = false,
            peerSyncCooldownMillis = 0L,
        )

        val transferDone = CompletableDeferred<OutboundMeshTransferResult>()
        hostRef.start(
            object : BleMeshNodeHost.Listener {
                override fun onGattServerStarted() = Unit
                override fun onGattServerFailed(errorCode: Int) = Unit
                override fun onAdvertisingStarted() = Unit
                override fun onAdvertisingFailed(errorCode: Int) = Unit
                override fun onPeerUpdated(peer: BlePeer) = Unit
                override fun onScanFailed(errorCode: Int) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
                override fun onOutboundTransferCompleted(peer: BlePeer, result: OutboundMeshTransferResult) {
                    if (!transferDone.isCompleted) {
                        transferDone.complete(result)
                    }
                }
            },
            sdkInt = 35,
        )
        gattController.callback!!.onStarted()
        advController.callbacks.last().onStarted()
        assertEquals(listOf("scan_start"), events)

        // Empty queue: scanning is NOT needlessly stopped/restarted when peer is spotted
        val remote = remoteDevice("AA:BB:CC:DD:EE:99")
        scanController.callbacks.last().onDeviceFound(remote, -55, 100L)
        withTimeout(2_000L) { transferDone.await() }
        assertEquals(listOf("scan_start"), events)

        // Enqueue an envelope and re-flush -> must request MTU 517, pause scan before openSession, and resume after
        queue.enqueueOutboundEnvelope(
            sampleDtnEnvelope("scan-pause-1", com.resqnet.app.dtn.model.DtnPriority.CRITICAL),
        )
        val res = hostRef.flushQueuedToPeer(BlePeer("peer-pause", -55, 200L, remote), sdkInt = 35)
        assertTrue(res is OutboundMeshTransferResult.Completed && res.succeededCount == 1)
        assertEquals(517, capturedRequestedMtu)
        assertTrue(isRunningDuringTransfer)
        assertTrue(hostRef.scanner.isScanning())
        assertEquals(
            listOf("scan_start", "scan_stop", "open_session", "send_frames:1", "close_session", "scan_start"),
            events,
        )

        hostRef.stop()
    }

    @Test
    fun outgoingSenderGuardsConcurrentTransferAndCancelActiveTransfersRollsBackDtn() = runBlocking {
        val queue = DtnQueueManager(senderDb)
        queue.enqueueOutboundEnvelope(sampleDtnEnvelope("cancel-active-1", com.resqnet.app.dtn.model.DtnPriority.CRITICAL))

        val senderBeforeReady = BleGattOutgoingSender(
            serviceUuid = serviceUuid,
            incomingCharacteristicUuid = charUuid,
            dtnTransportBridge = queue,
            adapterManager = BleAdapterManager(context),
            clientController = SessionFakeGattClientController(517) { BleGattFrameSendStatus.SENT },
        )
        assertEquals(
            OutboundMeshTransferResult.Unsupported,
            senderBeforeReady.flushPendingToPeer(BlePeer("p", -50, 1L, remoteDevice("AA:BB:CC:DD:EE:01")), sdkInt = 35),
        )

        prepareReadyBleDevice()
        val enteredSend = CompletableDeferred<Unit>()
        var closedCount = 0
        val sender = BleGattOutgoingSender(
            serviceUuid = serviceUuid,
            incomingCharacteristicUuid = charUuid,
            dtnTransportBridge = queue,
            adapterManager = BleAdapterManager(context),
            clientController = object : BleGattClientController {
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
                ): BleGattClientSession = object : BleGattClientSession {
                    override val negotiatedMtu: Int = 517
                    override suspend fun sendFrames(
                        frames: List<ByteArray>,
                        transferTimeoutMillis: Long,
                        maxChunkRetries: Int,
                    ): BleGattFrameSendStatus {
                        enteredSend.complete(Unit)
                        kotlinx.coroutines.awaitCancellation()
                    }

                    override fun close() {
                        closedCount++
                    }
                }
            },
        )

        val peer = BlePeer("p-lock", -50, 1L, remoteDevice("AA:BB:CC:DD:EE:02"))
        val activeJob = launch(Dispatchers.IO) {
            sender.flushPendingToPeer(peer, sdkInt = 35)
        }
        enteredSend.await()
        assertTrue(sender.isTransferActive())
        assertEquals(OutboundMeshTransferResult.TransferInProgress, sender.flushPendingToPeer(peer, sdkInt = 35))

        sender.cancelActiveTransfers()
        activeJob.join()
        assertFalse(sender.isTransferActive())
        assertTrue(closedCount >= 1)

        val rolledBack = senderDb.envelopeDao().getEnvelopeById("cancel-active-1")!!
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, rolledBack.deliveryState)
        assertEquals(1, rolledBack.retryCount)
    }

    private fun sampleDtnEnvelope(
        messageId: String,
        priority: com.resqnet.app.dtn.model.DtnPriority,
    ): com.resqnet.app.dtn.model.DtnEnvelope = com.resqnet.app.dtn.model.DtnEnvelope(
        messageId = messageId,
        senderIdentity = "b".repeat(64),
        creationTime = 1_000L,
        ttlExpiry = System.currentTimeMillis() + 600_000L,
        priority = priority,
        coarseCategory = 0,
        locationFlag = 0,
        nonceIv = ByteArray(12) { 1 },
        authTag = ByteArray(16) { 2 },
        signature = ByteArray(64) { 3 },
        encryptedPayload = ByteArray(40) { 4 },
        rawEnvelopeBytes = ByteArray(180) { 5 },
    )

    private class SessionFakeGattClientController(
        private val negotiatedMtu: Int,
        private val onFrame: (ByteArray) -> BleGattFrameSendStatus,
    ) : BleGattClientController {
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
        ): BleGattClientSession = object : BleGattClientSession {
            override val negotiatedMtu: Int = this@SessionFakeGattClientController.negotiatedMtu
            override suspend fun sendFrames(
                frames: List<ByteArray>,
                transferTimeoutMillis: Long,
                maxChunkRetries: Int,
            ): BleGattFrameSendStatus {
                for (frame in frames) {
                    val status = onFrame(frame)
                    if (status != BleGattFrameSendStatus.SENT) return status
                }
                return BleGattFrameSendStatus.SENT
            }

            override fun close() = Unit
        }
    }

    @Suppress("DEPRECATION")
    private fun prepareReadyBleDevice() {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(context as Application).grantPermissions(
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.BLUETOOTH_SCAN,
        )
        val adapter = context.getSystemService(BluetoothManager::class.java).adapter
        shadowOf(adapter).setState(BluetoothAdapter.STATE_ON)
        shadowOf(adapter).setIsMultipleAdvertisementSupported(true)
    }

    private fun remoteDevice(address: String): BluetoothDevice {
        val adapter = context.getSystemService(BluetoothManager::class.java).adapter
        return adapter.getRemoteDevice(address)
    }

    private class FakeGattServerController : BleGattServerController {
        var callback: BleGattServerController.Callback? = null
        var stopped = false

        override fun start(serviceUuid: UUID, incomingCharacteristicUuid: UUID, callback: BleGattServerController.Callback) {
            this.callback = callback
        }

        override fun sendResponse(device: BluetoothDevice, requestId: Int, status: Int, offset: Int, value: ByteArray?) = Unit

        override fun stop(callback: BleGattServerController.Callback) {
            stopped = true
        }
    }

    private class FakeAdvertiseController(
        private val autoConfirm: Boolean = true,
    ) : BleAdvertiseController {
        var stopped = false
        val callbacks = mutableListOf<BleAdvertiseController.Callback>()
        override fun start(serviceUuid: UUID, callback: BleAdvertiseController.Callback) {
            callbacks.add(callback)
            if (autoConfirm) {
                callback.onStarted()
            }
        }

        override fun stop(callback: BleAdvertiseController.Callback) {
            stopped = true
        }
    }

    private class FakeScanController : BleScanController {
        val callbacks = mutableListOf<BleScanController.Callback>()
        override fun start(serviceUuid: UUID, scanMode: Int, callback: BleScanController.Callback) {
            callbacks.add(callback)
        }

        override fun stop(callback: BleScanController.Callback) = Unit
    }

    private class InMemoryAesProtectionProvider : KeyProtectionProvider {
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
