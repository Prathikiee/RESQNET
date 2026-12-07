package com.resqnet.app.dtn

import android.Manifest
import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.config.MeshProtocolConfig
import com.resqnet.app.mesh.config.WifiDirectEndpointConfig
import com.resqnet.app.mesh.gatt.BleGattClientController
import com.resqnet.app.mesh.gatt.BleGattClientSession
import com.resqnet.app.mesh.gatt.BleGattFrameSendStatus
import com.resqnet.app.mesh.gatt.BleGattIncomingReceiver
import com.resqnet.app.mesh.gatt.BleGattOutgoingSender
import com.resqnet.app.mesh.gatt.BleGattServerController
import com.resqnet.app.mesh.gatt.OutboundMeshTransferResult
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.InboundEnvelopeValidator
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.ingress.TransportFrameReassembler
import com.resqnet.app.mesh.scanner.BlePeer
import com.resqnet.app.mesh.wifidirect.WifiDirectSocketReceiver
import com.resqnet.app.mesh.wifidirect.WifiDirectSocketSender
import com.resqnet.app.mesh.wifidirect.WifiDirectTransferResult
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.DtnSecureSosSubmissionGateway
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.integration.OutboundSosSecuritySealer
import com.resqnet.app.security.integration.ProvisionedRecipientEncryptionKeyProvider
import com.resqnet.app.security.key.EncryptionPublicKey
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
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.async
import kotlinx.coroutines.cancel
import kotlinx.coroutines.delay
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.net.InetAddress
import java.security.SecureRandom
import java.util.UUID
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.atomic.AtomicInteger
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class DtnCrossTransportCoordinationTest {

    private lateinit var context: Context
    private lateinit var senderDb: DtnDatabase
    private lateinit var bleReceiverDb: DtnDatabase
    private lateinit var wfdReceiverDb: DtnDatabase
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        senderDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        bleReceiverDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        wfdReceiverDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
        prepareReadyBleDevice()
    }

    @After
    fun tearDown() {
        scope.cancel()
        senderDb.close()
        bleReceiverDb.close()
        wfdReceiverDb.close()
    }

    @Test
    fun concurrentBleAndWifiDirectFlushSameDtnQueueWithAtomicClaimsAndZeroDuplicates() = runBlocking {
        val now = System.currentTimeMillis()
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        val messageIds = listOf("cross-1", "cross-2", "cross-3", "cross-4")
        messageIds.forEachIndexed { idx, id ->
            senderQueue.enqueueOutboundEnvelope(
                createSignedWireDtnEnvelope(
                    messageId = id,
                    nowMillis = now + idx,
                    priority = if (idx < 2) DtnPriority.CRITICAL else DtnPriority.URGENT,
                ),
            )
        }

        val serverCtrl = RecordingGattServerController()
        val bleIngestDone = AtomicInteger(0)
        val bleReceiver = BleGattIncomingReceiver(
            serviceUuid = MeshProtocolConfig.BLE_SERVICE_UUID,
            incomingCharacteristicUuid = MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID,
            ingressBridge = createIngressBridge(bleReceiverDb),
            adapterManager = BleAdapterManager(context),
            gattController = serverCtrl,
            coroutineScope = scope,
        )
        bleReceiver.start(
            object : BleGattIncomingReceiver.Listener {
                override fun onGattServerStarted() = Unit
                override fun onGattServerFailed(errorCode: Int) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) {
                    if (outcome is MeshIngressOutcome.Enqueued) bleIngestDone.incrementAndGet()
                }
            },
            sdkInt = 35,
        )
        serverCtrl.callback!!.onStarted()

        val bleSender = BleGattOutgoingSender(
            serviceUuid = MeshProtocolConfig.BLE_SERVICE_UUID,
            incomingCharacteristicUuid = MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID,
            dtnTransportBridge = senderQueue,
            adapterManager = BleAdapterManager(context),
            clientController = BridgingGattClientController(
                negotiatedMtu = 247,
                delayPerFrameMillis = 8L,
                onFrame = { frame ->
                    serverCtrl.callback!!.onCharacteristicWriteReceived(
                        device = remoteDevice("AA:BB:CC:DD:EE:01"),
                        requestId = 1,
                        characteristicUuid = MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID,
                        preparedWrite = false,
                        responseNeeded = true,
                        offset = 0,
                        value = frame,
                    )
                    BleGattFrameSendStatus.SENT
                },
            ),
        )

        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 512)
        val wfdReceiver = WifiDirectSocketReceiver(
            ingressBridge = createIngressBridge(wfdReceiverDb),
            coroutineScope = scope,
            config = wfdConfig,
            bindAddress = InetAddress.getLoopbackAddress(),
        )
        val started = wfdReceiver.start(
            object : WifiDirectSocketReceiver.Listener {
                override fun onReceiverStarted(boundPort: Int) = Unit
                override fun onReceiverFailed(cause: Exception) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            },
        ) as WifiDirectSocketReceiver.StartResult.Started
        val wfdSender = WifiDirectSocketSender(senderQueue, wfdConfig)

        try {
            val bleDeferred = async(Dispatchers.IO) {
                bleSender.flushPendingToPeer(
                    peer = BlePeer("ble-peer", -50, 1L, remoteDevice("AA:BB:CC:DD:EE:01")),
                    maxBatchCount = 2,
                    sdkInt = 35,
                ) as OutboundMeshTransferResult.Completed
            }
            val wfdDeferred = async(Dispatchers.IO) {
                wfdSender.flushPendingToEndpoint(
                    host = InetAddress.getLoopbackAddress(),
                    port = started.boundPort,
                    maxBatchCount = 4,
                ) as WifiDirectTransferResult.Completed
            }

            val bleRes = bleDeferred.await()
            val wfdRes = wfdDeferred.await()

            assertEquals(4, bleRes.succeededCount + wfdRes.succeededCount)
            assertEquals(0, bleRes.failedCount)
            assertEquals(0, wfdRes.failedCount)

            val wfdIds = messageIds.filter { wfdReceiverDb.envelopeDao().getEnvelopeById(it) != null }.toSet()
            var bleIds: Set<String> = emptySet()
            withTimeout(3_000L) {
                while (true) {
                    bleIds = messageIds.filter { bleReceiverDb.envelopeDao().getEnvelopeById(it) != null }.toSet()
                    if (bleIds.size == bleRes.succeededCount) break
                    delay(10L)
                }
            }
            assertEquals(messageIds.toSet(), bleIds + wfdIds)
            assertTrue(bleIds.intersect(wfdIds).isEmpty())

            messageIds.forEach { id ->
                assertEquals(
                    DtnDeliveryState.FORWARDED_TO_PEER.name,
                    senderDb.envelopeDao().getEnvelopeById(id)?.deliveryState,
                )
            }
        } finally {
            bleReceiver.stop()
            wfdReceiver.stop()
        }
    }

    @Test
    fun partialTransportFailureRollsBackToRetryScheduledAndSucceedsViaAlternateTransport() = runBlocking {
        var now = System.currentTimeMillis()
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        senderQueue.enqueueOutboundEnvelope(createSignedWireDtnEnvelope("fail-then-wfd", now, DtnPriority.CRITICAL))

        val failingBleSender = BleGattOutgoingSender(
            serviceUuid = MeshProtocolConfig.BLE_SERVICE_UUID,
            incomingCharacteristicUuid = MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID,
            dtnTransportBridge = senderQueue,
            adapterManager = BleAdapterManager(context),
            clientController = BridgingGattClientController(
                negotiatedMtu = 247,
                delayPerFrameMillis = 0L,
                onFrame = { BleGattFrameSendStatus.CONNECTION_LOST },
            ),
        )

        val failedRes = failingBleSender.flushPendingToPeer(
            peer = BlePeer("ble-drop", -70, 1L, remoteDevice("AA:BB:CC:DD:EE:09")),
            sdkInt = 35,
        ) as OutboundMeshTransferResult.Completed
        assertEquals(0, failedRes.succeededCount)
        assertEquals(1, failedRes.failedCount)
        assertTrue(failedRes.abortedDueToLinkLoss)

        val rolledBack = senderDb.envelopeDao().getEnvelopeById("fail-then-wfd")!!
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, rolledBack.deliveryState)
        assertEquals(1, rolledBack.retryCount)
        assertTrue((rolledBack.nextRetryTime ?: 0L) > now)
        assertTrue(senderQueue.getPendingEnvelopesForTransmission(limit = 20).isEmpty())

        // Advance past backoff -> Wi-Fi Direct picks it up and delivers cleanly
        now = rolledBack.nextRetryTime!! + 1L
        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 512)
        val wfdReceiver = WifiDirectSocketReceiver(
            ingressBridge = createIngressBridge(wfdReceiverDb, currentTimeMillis = { now }),
            coroutineScope = scope,
            config = wfdConfig,
            bindAddress = InetAddress.getLoopbackAddress(),
        )
        val started = wfdReceiver.start(
            object : WifiDirectSocketReceiver.Listener {
                override fun onReceiverStarted(boundPort: Int) = Unit
                override fun onReceiverFailed(cause: Exception) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            },
        ) as WifiDirectSocketReceiver.StartResult.Started
        val wfdSender = WifiDirectSocketSender(senderQueue, wfdConfig)

        try {
            val recoveredRes = wfdSender.flushPendingToEndpoint(
                host = InetAddress.getLoopbackAddress(),
                port = started.boundPort,
                reachedGateway = true,
            ) as WifiDirectTransferResult.Completed
            assertEquals(1, recoveredRes.succeededCount)
            assertEquals(
                DtnDeliveryState.DELIVERED_TO_GATEWAY.name,
                senderDb.envelopeDao().getEnvelopeById("fail-then-wfd")?.deliveryState,
            )
            assertEquals(1, wfdReceiverDb.envelopeDao().countEnvelopes())
        } finally {
            wfdReceiver.stop()
        }
    }

    @Test
    fun startupRecoveryRequeuesOrphanedTransmittingEnvelopes() = runBlocking {
        val now = System.currentTimeMillis()
        val queue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        queue.enqueueOutboundEnvelope(createSignedWireDtnEnvelope("orphan-msg", now, DtnPriority.URGENT))
        assertTrue(queue.onTransmissionStarted("orphan-msg"))
        assertEquals(
            DtnDeliveryState.TRANSMITTING.name,
            senderDb.envelopeDao().getEnvelopeById("orphan-msg")?.deliveryState,
        )

        queue.initializeOnStartup()
        assertEquals(
            DtnDeliveryState.QUEUED_OFFLINE.name,
            senderDb.envelopeDao().getEnvelopeById("orphan-msg")?.deliveryState,
        )
        assertEquals(listOf("orphan-msg"), queue.getPendingEnvelopesForTransmission(limit = 20).map { it.messageId })
    }

    private fun createIngressBridge(
        db: DtnDatabase,
        currentTimeMillis: () -> Long = { System.currentTimeMillis() },
    ): MeshToDtnIngressBridge {
        val store = FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(db, db.dedupDao()))
        val coordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(store, currentTimeMillis = currentTimeMillis),
        )
        return MeshToDtnIngressBridge(
            secureDtnIngress = SecureDtnIngress(db, CoordinatorMeshIncomingSecurityPort(coordinator)),
            wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(),
            frameReassembler = TransportFrameReassembler(),
            validator = InboundEnvelopeValidator(),
        )
    }

    private fun createSignedWireDtnEnvelope(
        messageId: String,
        nowMillis: Long,
        priority: DtnPriority,
    ): DtnEnvelope {
        val tempDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val gwKeys = TinkHpkeSupport.generateRecipientKeyPair()
            val keyProtection = InMemoryAesProtectionProvider()
            val signingProvider = HybridEd25519SigningProvider(
                keyProtectionProvider = keyProtection,
                recordStore = InMemorySigningKeyRecordStore(),
                apiLevelProvider = { 30 },
                keystoreBackendProvider = { null },
            )
            val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
            val gateway = DtnSecureSosSubmissionGateway(
                sealer = OutboundSosSecuritySealer(
                    signingKeyManager = signingProvider,
                    messageSigner = signingProvider,
                    encryptionKeyProvider = ProvisionedRecipientEncryptionKeyProvider(
                        listOf(RecipientEncryptionKeyDescriptor(KeyId("gw-cross"), EncryptionPublicKey(gwKeys.rawPublicKeyBytes))),
                    ),
                    dekGenerator = SecureRandomDekGenerator(),
                    payloadCipher = TinkAesGcmPayloadCipher(),
                    hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
                ),
                dtnQueueManager = DtnQueueManager(tempDb, currentTimeMillis = { nowMillis }),
                wireCodec = Dec06BinaryWireEnvelopeCodec(),
                ioDispatcher = Dispatchers.Unconfined,
            )
            runBlocking {
                val res = gateway.submit(
                    SosDraft(
                        messageId = messageId,
                        category = when (priority) {
                            DtnPriority.CRITICAL -> EmergencyCategory.MEDICAL
                            DtnPriority.URGENT -> EmergencyCategory.FLOOD
                            DtnPriority.ROUTINE -> EmergencyCategory.OTHER
                        },
                        description = "Cross-transport SOS $messageId",
                        creationTimeMillis = nowMillis,
                    ),
                )
                assertTrue(res is SosSubmissionResult.QueuedOffline)
            }
            return runBlocking { DtnEnvelope.fromEntity(tempDb.envelopeDao().getEnvelopeById(messageId)!!) }
        } finally {
            tempDb.close()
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

    private class RecordingGattServerController : BleGattServerController {
        var callback: BleGattServerController.Callback? = null
        override fun start(serviceUuid: UUID, incomingCharacteristicUuid: UUID, callback: BleGattServerController.Callback) {
            this.callback = callback
        }
        override fun sendResponse(device: BluetoothDevice, requestId: Int, status: Int, offset: Int, value: ByteArray?) = Unit
        override fun stop(callback: BleGattServerController.Callback) = Unit
    }

    private class BridgingGattClientController(
        private val negotiatedMtu: Int,
        private val delayPerFrameMillis: Long,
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
            override val negotiatedMtu: Int = this@BridgingGattClientController.negotiatedMtu
            override suspend fun sendFrames(
                frames: List<ByteArray>,
                transferTimeoutMillis: Long,
                maxChunkRetries: Int,
            ): BleGattFrameSendStatus {
                for (frame in frames) {
                    if (delayPerFrameMillis > 0L) delay(delayPerFrameMillis)
                    val status = onFrame(frame)
                    if (status != BleGattFrameSendStatus.SENT) return status
                }
                return BleGattFrameSendStatus.SENT
            }
            override fun close() = Unit
        }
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
