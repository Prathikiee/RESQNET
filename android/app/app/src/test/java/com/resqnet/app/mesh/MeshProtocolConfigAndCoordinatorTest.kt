package com.resqnet.app.mesh

import android.Manifest
import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.DtnResqnetApplication
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.advertiser.BleAdvertiseController
import com.resqnet.app.mesh.advertiser.BleAdvertiser
import com.resqnet.app.mesh.config.MeshProtocolConfig
import com.resqnet.app.mesh.config.WifiDirectEndpointConfig
import com.resqnet.app.mesh.gatt.BleGattIncomingReceiver
import com.resqnet.app.mesh.gatt.BleGattServerController
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.FrameReassemblyConfig
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.scanner.BleScanController
import com.resqnet.app.mesh.scanner.BleScanner
import com.resqnet.app.mesh.wifidirect.WifiDirectAdapterManager
import com.resqnet.app.mesh.wifidirect.WifiDirectConnectionManager
import com.resqnet.app.mesh.wifidirect.WifiDirectConnectionRole
import com.resqnet.app.mesh.wifidirect.WifiDirectDiscoveryManager
import com.resqnet.app.mesh.wifidirect.WifiDirectNodeHost
import com.resqnet.app.mesh.wifidirect.WifiDirectSocketReceiver
import com.resqnet.app.mesh.wifidirect.WifiP2pConnectionController
import com.resqnet.app.mesh.wifidirect.WifiP2pDiscoveryController
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.net.InetAddress
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = DtnResqnetApplication::class)
class MeshProtocolConfigAndCoordinatorTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private lateinit var database: DtnDatabase
    private lateinit var scope: CoroutineScope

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
    }

    @Test
    fun protocolConfigPreservesSharedServiceUuidAndProvisionalCharacteristicUuid() {
        assertEquals(
            UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88282a"),
            MeshProtocolConfig.BLE_SERVICE_UUID,
        )
        assertEquals(
            UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88282b"),
            MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID,
        )
        assertNotEquals(
            MeshProtocolConfig.BLE_SERVICE_UUID,
            MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID,
        )

        val bleConfig = MeshProtocolConfig.defaultBleEndpointConfig()
        assertEquals(MeshProtocolConfig.BLE_SERVICE_UUID, bleConfig.serviceUuid)
        assertEquals(MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID, bleConfig.incomingCharacteristicUuid)
        assertEquals(512, bleConfig.maxWriteChunkBytes)
        assertEquals(16 * 1024, bleConfig.frameReassemblyConfig.maxEnvelopeBytes)

        val wfdConfig = MeshProtocolConfig.defaultWifiDirectConfig()
        assertEquals("_resqnet._tcp", wfdConfig.serviceType)
        assertEquals(1400, wfdConfig.maxFrameBytes)
    }

    @Test
    fun applicationFactoryMethodsProvideDefaultHostsAndCoordinator() {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        assertNotNull(app.meshTransportCoordinator)

        val bleHost = app.createBleMeshNodeHost()
        assertNotNull(bleHost)
        assertEquals(MeshProtocolConfig.BLE_SERVICE_UUID, bleHost!!.config.serviceUuid)
        assertEquals(MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID, bleHost.config.incomingCharacteristicUuid)

        val wfdHost = app.createWifiDirectNodeHost()
        assertNotNull(wfdHost)
        assertEquals(MeshProtocolConfig.WIFI_DIRECT_SERVICE_TYPE, wfdHost!!.config.serviceType)

        val customBle = app.createBleMeshNodeHost(
            MeshProtocolConfig.defaultBleEndpointConfig(
                frameReassemblyConfig = FrameReassemblyConfig(maxEnvelopeBytes = 4096),
            ),
        )
        assertNotNull(customBle)
        assertEquals(4096, customBle!!.config.frameReassemblyConfig.maxEnvelopeBytes)
    }

    @Test
    fun coordinatorStartsTransportsIndependentlyAndAwaitsRecoveryBeforeSync() = runBlocking {
        // Enable Wi-Fi Direct only; leave BLE disabled/unsupported
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_WIFI_DIRECT, true)
        shadowOf(context as Application).grantPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        @Suppress("DEPRECATION")
        wifiManager.setWifiEnabled(true)

        val bridge = createBridge()
        val bleHost = BleMeshNodeHost(
            config = MeshProtocolConfig.defaultBleEndpointConfig(),
            advertiser = BleAdvertiser(
                MeshProtocolConfig.BLE_SERVICE_UUID,
                BleAdapterManager(context),
                FakeAdvertiseController(),
            ),
            scanner = BleScanner(
                context,
                MeshProtocolConfig.BLE_SERVICE_UUID,
                BleAdapterManager(context),
                FakeScanController(),
            ),
            gattIncomingReceiver = BleGattIncomingReceiver(
                serviceUuid = MeshProtocolConfig.BLE_SERVICE_UUID,
                incomingCharacteristicUuid = MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID,
                ingressBridge = bridge,
                adapterManager = BleAdapterManager(context),
                gattController = FakeGattServerController(),
                coroutineScope = scope,
            ),
            coroutineScope = scope,
        )

        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0)
        val wfdHost = WifiDirectNodeHost(
            config = wfdConfig,
            adapterManager = WifiDirectAdapterManager(context),
            socketReceiver = WifiDirectSocketReceiver(
                ingressBridge = bridge,
                coroutineScope = scope,
                config = wfdConfig,
                bindAddress = InetAddress.getLoopbackAddress(),
            ),
            discoveryManager = WifiDirectDiscoveryManager(
                serviceInstanceName = wfdConfig.serviceInstanceName,
                serviceType = wfdConfig.serviceType,
                adapterManager = WifiDirectAdapterManager(context),
                discoveryController = FakeWfdDiscoveryController(),
            ),
            connectionManager = WifiDirectConnectionManager(
                adapterManager = WifiDirectAdapterManager(context),
                controller = FakeWfdConnectionController(),
            ),
            coroutineScope = scope,
        )

        val recoveryGate = CompletableDeferred<Unit>()
        var recoveryAwaited = false
        val coordinator = MeshTransportCoordinator(
            bleHost = bleHost,
            wifiDirectHost = wfdHost,
            coroutineScope = scope,
            awaitStartupRecovery = {
                recoveryGate.await()
                recoveryAwaited = true
            },
        )

        val report = coordinator.start()
        assertFalse(report.bleReport.allAccepted)
        assertTrue(report.wifiDirectReport.allAccepted)
        assertTrue(report.anyTransportAccepted)
        assertTrue(wfdHost.isRunning())
        assertFalse(bleHost.isRunning())
        assertTrue((coordinator.statusSnapshot().wifiDirectListeningPort ?: 0) > 0)

        coordinator.triggerOutboundSync()
        assertFalse(recoveryAwaited)
        recoveryGate.complete(Unit)
        assertTrue(recoveryAwaited)

        coordinator.stop()
        assertFalse(wfdHost.isRunning())
        assertFalse(bleHost.isRunning())
    }

    private fun createBridge(): MeshToDtnIngressBridge {
        val store = FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(database, database.dedupDao()))
        val coordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(store),
        )
        return MeshToDtnIngressBridge(
            secureDtnIngress = SecureDtnIngress(database, CoordinatorMeshIncomingSecurityPort(coordinator)),
            wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(),
        )
    }

    private class FakeAdvertiseController : BleAdvertiseController {
        override fun start(serviceUuid: UUID, callback: BleAdvertiseController.Callback) {
            callback.onStarted()
        }

        override fun stop(callback: BleAdvertiseController.Callback) = Unit
    }

    private class FakeScanController : BleScanController {
        override fun start(serviceUuid: UUID, scanMode: Int, callback: BleScanController.Callback) = Unit
        override fun stop(callback: BleScanController.Callback) = Unit
    }

    private class FakeGattServerController : BleGattServerController {
        override fun start(serviceUuid: UUID, incomingCharacteristicUuid: UUID, callback: BleGattServerController.Callback) {
            callback.onStarted()
        }

        override fun sendResponse(device: BluetoothDevice, requestId: Int, status: Int, offset: Int, value: ByteArray?) = Unit
        override fun stop(callback: BleGattServerController.Callback) = Unit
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
}
