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
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.ingress.InboundEnvelopeValidator
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshIngressStage
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.ingress.ParsedWireEnvelope
import com.resqnet.app.mesh.ingress.TransportFrameHeader
import com.resqnet.app.mesh.ingress.TransportFrameReassembler
import com.resqnet.app.mesh.ingress.WireEnvelopeParseResult
import com.resqnet.app.mesh.ingress.WireEnvelopeParser
import com.resqnet.app.mesh.ingress.WireParseFailureCode
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.asCoroutineDispatcher
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import java.util.concurrent.Executors
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BleGattIncomingReceiverTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private val serviceUuid = UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88282a")
    private val charUuid = UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88282b")

    private lateinit var database: DtnDatabase
    private lateinit var scope: CoroutineScope
    private val keyPair = TinkEd25519Support.generateRawKeyPair()

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)
    }

    @After
    fun tearDown() {
        scope.cancel()
        database.close()
        keyPair.privateSeedBytes.fill(0)
    }

    @Test
    fun enforcesBlePermissionsAndHardwareChecksBeforeStarting() {
        val controller = FakeGattController()
        val receiver = createReceiver(controller)
        val listener = RecordingListener()

        assertEquals(BleGattIncomingReceiver.StartResult.Unsupported, receiver.start(listener))

        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE, true)
        val permRequired = receiver.start(listener, sdkInt = 35)
        assertTrue(permRequired is BleGattIncomingReceiver.StartResult.PermissionRequired)

        shadowOf(context as Application).grantPermissions(Manifest.permission.BLUETOOTH_CONNECT)
        assertEquals(BleGattIncomingReceiver.StartResult.BluetoothDisabled, receiver.start(listener, sdkInt = 35))
        assertEquals(0, controller.startCalls)
    }

    @Test
    fun forwardsVerifiedGattWritesAndClearsIncompleteFragmentsOnDisconnectAndStop() {
        prepareReadyDevice()
        val controller = FakeGattController()
        val reassembler = TransportFrameReassembler()
        val receiver = createReceiver(controller, reassembler = reassembler)
        val listener = RecordingListener()

        assertEquals(BleGattIncomingReceiver.StartResult.Starting, receiver.start(listener, sdkInt = 35))
        assertTrue(receiver.isStarting())
        controller.callbacks.single().onStarted()
        assertTrue(receiver.isRunning())
        assertEquals(1, listener.startedCount)

        val remote = remoteDevice("AA:BB:CC:DD:EE:01")
        val msgBytes = buildSignedWireBytes("gatt-msg-1")
        val split = msgBytes.size / 2
        val part0 = TransportFrameHeader.encodeFrame(msgBytes.size, 0, 2, msgBytes.copyOfRange(0, split))
        val part1 = TransportFrameHeader.encodeFrame(msgBytes.size, 1, 2, msgBytes.copyOfRange(split, msgBytes.size))

        controller.callbacks.single().onCharacteristicWriteReceived(
            device = remote,
            requestId = 10,
            characteristicUuid = charUuid,
            preparedWrite = false,
            responseNeeded = true,
            offset = 0,
            value = part0,
        )
        runBlocking { listener.awaitCount(1) }
        assertEquals(BluetoothGatt.GATT_SUCCESS, controller.responses.last().status)
        assertTrue(listener.outcomes.last() is MeshIngressOutcome.AwaitingMoreChunks)
        assertEquals(1, reassembler.activeSessionCount())

        // Disconnecting clears incomplete fragment session
        controller.callbacks.single().onPeerDisconnected(remote)
        assertEquals(0, reassembler.activeSessionCount())

        // Full reassembly after reconnect persists verified packet into Room DTN DB
        controller.callbacks.single().onPeerConnected(remote)
        controller.callbacks.single().onCharacteristicWriteReceived(remote, 11, charUuid, false, true, 0, part0)
        runBlocking { listener.awaitCount(2) }
        controller.callbacks.single().onCharacteristicWriteReceived(remote, 12, charUuid, false, true, 0, part1)
        runBlocking { listener.awaitCount(3) }
        assertTrue(listener.outcomes.last() is MeshIngressOutcome.Enqueued)
        assertEquals(BluetoothGatt.GATT_SUCCESS, controller.responses.last().status)

        // Duplicate replay packet returns GATT_FAILURE and is rejected at SECURITY_VERIFICATION
        controller.callbacks.single().onCharacteristicWriteReceived(remote, 13, charUuid, false, true, 0, part0)
        runBlocking { listener.awaitCount(4) }
        controller.callbacks.single().onCharacteristicWriteReceived(remote, 14, charUuid, false, true, 0, part1)
        runBlocking { listener.awaitCount(5) }
        val dupOutcome = listener.outcomes.last() as MeshIngressOutcome.Rejected
        assertEquals(MeshIngressStage.SECURITY_VERIFICATION, dupOutcome.stage)
        assertEquals(BluetoothGatt.GATT_FAILURE, controller.responses.last().status)

        // Unsupported characteristic or prepared write offset or oversized write rejected at GATT layer
        controller.callbacks.single().onCharacteristicWriteReceived(remote, 15, UUID.randomUUID(), false, true, 0, part0)
        assertEquals(BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, controller.responses.last().status)
        controller.callbacks.single().onCharacteristicWriteReceived(remote, 16, charUuid, true, true, 4, part0)
        assertEquals(BluetoothGatt.GATT_INVALID_OFFSET, controller.responses.last().status)
        controller.callbacks.single().onCharacteristicWriteReceived(remote, 17, charUuid, false, true, 0, ByteArray(513) { 1 })
        assertEquals(BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH, controller.responses.last().status)

        assertTrue(receiver.stop())
        assertFalse(receiver.isRunning())
    }

    @Test
    fun startFailureAllowsCleanRestartAndMtuChangeUpdatesSafely() {
        prepareReadyDevice()
        val controller = FakeGattController()
        val reassembler = TransportFrameReassembler()
        val receiver = createReceiver(controller, reassembler = reassembler)
        val listener = RecordingListener()

        assertEquals(BleGattIncomingReceiver.StartResult.Starting, receiver.start(listener, sdkInt = 35))
        controller.callbacks[0].onStartFailed(BluetoothGatt.GATT_FAILURE)
        assertEquals(listOf(BluetoothGatt.GATT_FAILURE), listener.failedCodes)
        assertFalse(receiver.isRunning())
        assertFalse(receiver.isStarting())

        // Restarting after async start failure must succeed cleanly
        assertEquals(BleGattIncomingReceiver.StartResult.Starting, receiver.start(listener, sdkInt = 35))
        controller.callbacks[1].onStarted()
        assertTrue(receiver.isRunning())

        val remote = remoteDevice("AA:BB:CC:DD:EE:09")
        controller.callbacks[1].onPeerConnected(remote)
        controller.callbacks[1].onPeerMtuChanged(remote, 247)
        assertEquals(1, receiver.activePeerCount())

        controller.callbacks[1].onPeerDisconnected(remote)
        assertEquals(0, receiver.activePeerCount())
        assertTrue(receiver.stop())
    }

    @Test
    fun staleWriteAfterDisconnectIsRejectedWithoutOrphaningReassemblySession() = runBlocking {
        prepareReadyDevice()
        val controller = FakeGattController()
        val reassembler = TransportFrameReassembler()
        val executor = Executors.newSingleThreadExecutor()
        val delayedDispatcher = executor.asCoroutineDispatcher()
        try {
            val store = FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(database, database.dedupDao()))
            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = TinkEd25519SignatureVerifier(),
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(store, currentTimeMillis = { 20_000L }),
            )
            val ingress = SecureDtnIngress(database, CoordinatorMeshIncomingSecurityPort(coordinator))
            val bridge = MeshToDtnIngressBridge(
                secureDtnIngress = ingress,
                wireEnvelopeParser = SimpleGattTestParser(),
                frameReassembler = reassembler,
                validator = InboundEnvelopeValidator(),
                ioDispatcher = Dispatchers.Unconfined,
            )
            val delayedScope = CoroutineScope(SupervisorJob() + delayedDispatcher)
            val receiver = BleGattIncomingReceiver(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = charUuid,
                ingressBridge = bridge,
                adapterManager = BleAdapterManager(context),
                gattController = controller,
                coroutineScope = delayedScope,
            )
            val listener = RecordingListener()
            receiver.start(listener, sdkInt = 35)
            controller.callbacks.single().onStarted()

            val remote = remoteDevice("AA:BB:CC:DD:EE:77")
            val msgBytes = buildSignedWireBytes("stale-after-disc")
            val part0 = TransportFrameHeader.encodeFrame(msgBytes.size, 0, 2, msgBytes.copyOfRange(0, msgBytes.size / 2))

            // Hold delayedScope busy while write and immediate disconnect happen
            val gate = kotlinx.coroutines.CompletableDeferred<Unit>()
            delayedScope.launch { gate.await() }
            controller.callbacks.single().onCharacteristicWriteReceived(remote, 99, charUuid, false, true, 0, part0)
            controller.callbacks.single().onPeerDisconnected(remote)
            gate.complete(Unit)

            withTimeout(3_000L) {
                while (controller.responses.none { it.requestId == 99 }) {
                    kotlinx.coroutines.delay(10L)
                }
            }
            assertEquals(BluetoothGatt.GATT_FAILURE, controller.responses.first { it.requestId == 99 }.status)
            assertEquals(0, reassembler.activeSessionCount())
            receiver.stop()
            delayedScope.cancel()
        } finally {
            delayedDispatcher.close()
            executor.shutdownNow()
        }
    }

    private fun prepareReadyDevice() {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(context as Application).grantPermissions(Manifest.permission.BLUETOOTH_CONNECT)
        val adapter = context.getSystemService(BluetoothManager::class.java).adapter
        shadowOf(adapter).setState(BluetoothAdapter.STATE_ON)
    }

    private fun remoteDevice(address: String): BluetoothDevice =
        context.getSystemService(BluetoothManager::class.java).adapter.getRemoteDevice(address)

    private fun createReceiver(
        controller: FakeGattController,
        reassembler: TransportFrameReassembler = TransportFrameReassembler(),
    ): BleGattIncomingReceiver {
        val store = FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(database, database.dedupDao()))
        val coordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(store, currentTimeMillis = { 20_000L }),
        )
        val ingress = SecureDtnIngress(database, CoordinatorMeshIncomingSecurityPort(coordinator))
        val bridge = MeshToDtnIngressBridge(
            secureDtnIngress = ingress,
            wireEnvelopeParser = SimpleGattTestParser(),
            frameReassembler = reassembler,
            validator = InboundEnvelopeValidator(),
            ioDispatcher = Dispatchers.Unconfined,
        )
        return BleGattIncomingReceiver(
            serviceUuid = serviceUuid,
            incomingCharacteristicUuid = charUuid,
            ingressBridge = bridge,
            adapterManager = BleAdapterManager(context),
            gattController = controller,
            coroutineScope = scope,
        )
    }

    private fun buildSignedWireBytes(messageId: String): ByteArray {
        val header = CanonicalHeaderMetadata(
            protocolVersion = 1,
            messageId = messageId,
            senderPublicKey = keyPair.rawPublicKeyBytes,
            creationTimeMillis = 19_000L,
            ttlExpiryMillis = 60_000L,
            priority = 2,
            coarseCategory = 0,
            locationFlag = 0,
            recipientKeyId = null,
        )
        val nonce = ByteArray(12) { 1 }
        val tag = ByteArray(16) { 2 }
        val ciphertext = "ENCRYPTED".encodeToByteArray()
        val canonical = (
            Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                CanonicalSignedEnvelopeInput(header, null, nonce, tag, ciphertext),
            ) as SecurityOutcome.Success
            ).value
        val sig = TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, canonical)
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            d.writeUTF(messageId)
            d.writeInt(keyPair.rawPublicKeyBytes.size); d.write(keyPair.rawPublicKeyBytes)
            d.writeInt(sig.size); d.write(sig)
            d.writeInt(canonical.size); d.write(canonical)
        }
        return out.toByteArray()
    }

    private class SimpleGattTestParser : WireEnvelopeParser {
        override fun parse(rawEnvelopeBytes: ByteArray): WireEnvelopeParseResult {
            return try {
                DataInputStream(ByteArrayInputStream(rawEnvelopeBytes)).use { d ->
                    val msgId = d.readUTF()
                    val pub = ByteArray(d.readInt()).also { d.readFully(it) }
                    val sig = ByteArray(d.readInt()).also { d.readFully(it) }
                    val canonical = ByteArray(d.readInt()).also { d.readFully(it) }
                    WireEnvelopeParseResult.Parsed(
                        ParsedWireEnvelope(
                            protocolVersion = 1,
                            messageId = msgId,
                            senderPublicKeyBytes = pub,
                            creationTimeMillis = 19_000L,
                            ttlExpiryMillis = 60_000L,
                            priorityRaw = 2,
                            coarseCategory = 0,
                            locationFlag = 0,
                            nonceIv = ByteArray(12) { 1 },
                            authTag = ByteArray(16) { 2 },
                            signature = sig,
                            encryptedPayload = "ENCRYPTED".encodeToByteArray(),
                            canonicalSignedBytes = canonical,
                        ),
                    )
                }
            } catch (_: Exception) {
                WireEnvelopeParseResult.Malformed(WireParseFailureCode.MALFORMED_WIRE_FORMAT, "Bad GATT test packet")
            }
        }
    }

    private data class RecordedResponse(val requestId: Int, val status: Int)

    private class FakeGattController : BleGattServerController {
        var startCalls = 0
        val callbacks = mutableListOf<BleGattServerController.Callback>()
        val responses = mutableListOf<RecordedResponse>()

        override fun start(serviceUuid: UUID, incomingCharacteristicUuid: UUID, callback: BleGattServerController.Callback) {
            startCalls++
            callbacks.add(callback)
        }

        override fun sendResponse(device: BluetoothDevice, requestId: Int, status: Int, offset: Int, value: ByteArray?) {
            responses.add(RecordedResponse(requestId, status))
        }

        override fun stop(callback: BleGattServerController.Callback) {}
    }

    private class RecordingListener : BleGattIncomingReceiver.Listener {
        var startedCount = 0
        val failedCodes = mutableListOf<Int>()
        val outcomes = java.util.Collections.synchronizedList(mutableListOf<MeshIngressOutcome>())

        override fun onGattServerStarted() {
            startedCount++
        }

        override fun onGattServerFailed(errorCode: Int) {
            failedCodes.add(errorCode)
        }

        override fun onEnvelopeIngested(outcome: MeshIngressOutcome) {
            outcomes.add(outcome)
        }

        suspend fun awaitCount(expectedCount: Int) {
            withTimeout(5_000L) {
                while (outcomes.size < expectedCount) {
                    kotlinx.coroutines.delay(10L)
                }
            }
        }
    }
}
