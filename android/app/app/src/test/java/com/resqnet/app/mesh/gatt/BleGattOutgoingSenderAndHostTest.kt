package com.resqnet.app.mesh.gatt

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
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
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

        val report = host.start(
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

        assertFalse(report.allAccepted)
        assertFalse(host.gattIncomingReceiver.isRunning())
        assertFalse(host.advertiser.isAdvertising())
        assertTrue(advController.stopped)
        assertTrue(gattController.stopped)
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

    private class FakeAdvertiseController : BleAdvertiseController {
        var stopped = false
        override fun start(serviceUuid: UUID, callback: BleAdvertiseController.Callback) {
            callback.onStarted()
        }

        override fun stop(callback: BleAdvertiseController.Callback) {
            stopped = true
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
