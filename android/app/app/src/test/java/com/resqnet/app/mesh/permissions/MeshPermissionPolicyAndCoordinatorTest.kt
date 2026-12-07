package com.resqnet.app.mesh.permissions

import android.Manifest
import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.os.Build
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.DtnResqnetApplication
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.mesh.BleMeshNodeHost
import com.resqnet.app.mesh.MeshTransportCoordinator
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.advertiser.BleAdvertiseController
import com.resqnet.app.mesh.advertiser.BleAdvertiser
import com.resqnet.app.mesh.config.MeshProtocolConfig
import com.resqnet.app.mesh.config.WifiDirectEndpointConfig
import com.resqnet.app.mesh.gatt.BleGattIncomingReceiver
import com.resqnet.app.mesh.gatt.BleGattServerController
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.scanner.BleScanController
import com.resqnet.app.mesh.scanner.BleScanner
import com.resqnet.app.mesh.wifidirect.WifiDirectAdapterManager
import com.resqnet.app.mesh.wifidirect.WifiDirectConnectionManager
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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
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
import java.net.InetAddress
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = DtnResqnetApplication::class)
class MeshPermissionPolicyAndCoordinatorTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private lateinit var database: DtnDatabase
    private lateinit var scope: CoroutineScope
    private var coordinator: MeshTransportCoordinator? = null

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined)

        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE, true)
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_WIFI_DIRECT, true)
        val btAdapter = context.getSystemService(BluetoothManager::class.java).adapter
        shadowOf(btAdapter).setState(BluetoothAdapter.STATE_ON)
        val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        @Suppress("DEPRECATION")
        wifiManager.setWifiEnabled(true)
    }

    @After
    fun tearDown() {
        coordinator?.stop()
        scope.cancel()
        database.close()
    }

    @Test
    fun api31PlusAnd33Plus_requiredPermissionsMatchEnabledTransports() {
        val policy = MeshPermissionPolicy(context)

        assertEquals(
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE,
            ),
            policy.requiredPermissions(
                enabledTransports = EnabledTransports(bleEnabled = true, wifiDirectEnabled = false),
                sdkInt = Build.VERSION_CODES.UPSIDE_DOWN_CAKE,
            ),
        )
        assertEquals(
            listOf(Manifest.permission.NEARBY_WIFI_DEVICES),
            policy.requiredPermissions(
                enabledTransports = EnabledTransports(bleEnabled = false, wifiDirectEnabled = true),
                sdkInt = Build.VERSION_CODES.TIRAMISU,
            ),
        )
        assertEquals(
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.NEARBY_WIFI_DEVICES,
            ),
            policy.requiredPermissions(
                enabledTransports = EnabledTransports(bleEnabled = true, wifiDirectEnabled = true),
                sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM,
            ),
        )
        assertEquals(
            emptyList<String>(),
            policy.requiredPermissions(
                enabledTransports = EnabledTransports(bleEnabled = false, wifiDirectEnabled = false),
                sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM,
            ),
        )
    }

    @Test
    fun api31AndApi30_respectApiLevelLocationDifferences() {
        val policy = MeshPermissionPolicy(context)

        // Android 12/12L (API 31-32): BLE uses BLUETOOTH_* while Wi-Fi Direct still requires ACCESS_FINE_LOCATION.
        assertEquals(
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.ACCESS_FINE_LOCATION,
            ),
            policy.requiredPermissions(
                enabledTransports = EnabledTransports(bleEnabled = true, wifiDirectEnabled = true),
                sdkInt = Build.VERSION_CODES.S_V2,
            ),
        )

        // Android 11 and below (API 26-30): Both BLE scan and Wi-Fi Direct map cleanly to a deduplicated ACCESS_FINE_LOCATION.
        assertEquals(
            listOf(Manifest.permission.ACCESS_FINE_LOCATION),
            policy.requiredPermissions(
                enabledTransports = EnabledTransports(bleEnabled = true, wifiDirectEnabled = true),
                sdkInt = Build.VERSION_CODES.R,
            ),
        )

        // Optional API 33+ Wi-Fi Direct discovery fine location requirement when enabled by discovery behavior.
        val locationDiscoveryPolicy = MeshPermissionPolicy(
            context = context,
            wifiDirectRequiresLocationForDiscoveryOnApi33Plus = true,
        )
        assertEquals(
            listOf(
                Manifest.permission.NEARBY_WIFI_DEVICES,
                Manifest.permission.ACCESS_FINE_LOCATION,
            ),
            locationDiscoveryPolicy.requiredWifiDirectPermissions(sdkInt = Build.VERSION_CODES.TIRAMISU),
        )
    }

    @Test
    fun coordinatorDoesNotStartTransportsBeforeRequiredPermissionsAreGranted() {
        val activeCoordinator = buildCoordinator()
        coordinator = activeCoordinator

        val report = activeCoordinator.start(sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM)

        assertFalse(activeCoordinator.isSessionActive())
        assertFalse(activeCoordinator.bleHost.isRunning())
        assertFalse(activeCoordinator.wifiDirectHost.isRunning())
        assertFalse(report.anyTransportAccepted)
        assertTrue(report.bleBlockedByPermission)
        assertTrue(report.wifiDirectBlockedByPermission)
    }

    @Test
    fun coordinatorRejectsPartialBleGrantAndStartsPermittedTransportOnly() {
        val app = context as Application
        val granted = mutableSetOf(
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            // BLUETOOTH_SCAN intentionally omitted to simulate partial grant
        )
        shadowOf(app).grantPermissions(*granted.toTypedArray())

        val policy = MeshPermissionPolicy(context)
        val snapshot = policy.evaluate(
            enabledTransports = EnabledTransports(bleEnabled = true, wifiDirectEnabled = true),
            sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM,
            hasRequestedPermissions = setOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE,
                Manifest.permission.NEARBY_WIFI_DEVICES,
            ),
            shouldShowRationale = { it == Manifest.permission.BLUETOOTH_SCAN },
        )
        assertEquals(TransportPermissionState.PARTIALLY_GRANTED, snapshot.ble.state)
        assertTrue(snapshot.ble.isPartiallyGranted)
        assertEquals(listOf(Manifest.permission.BLUETOOTH_SCAN), snapshot.ble.missingPermissions)
        assertEquals(TransportPermissionState.PERMANENTLY_DENIED, snapshot.wifiDirect.state)

        val activeCoordinator = buildCoordinator()
        coordinator = activeCoordinator
        val initialReport = activeCoordinator.start(sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM)
        assertFalse(activeCoordinator.bleHost.isRunning())
        assertFalse(activeCoordinator.wifiDirectHost.isRunning())
        assertFalse(initialReport.anyTransportAccepted)

        // Now complete BLE grant while leaving NEARBY_WIFI_DEVICES denied
        shadowOf(app).grantPermissions(Manifest.permission.BLUETOOTH_SCAN)
        val partialReport = activeCoordinator.start(sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM)
        assertTrue(activeCoordinator.isSessionActive())
        assertTrue(partialReport.bleReport.allAccepted)
        assertFalse(partialReport.wifiDirectReport.allAccepted)
        assertTrue(activeCoordinator.bleHost.isRunning())
        assertFalse(activeCoordinator.wifiDirectHost.isRunning())
    }

    @Test
    fun coordinatorSuspendsAffectedTransportOnPermissionRevocationWhileKeepingOtherRunning() {
        val app = context as Application
        shadowOf(app).grantPermissions(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.NEARBY_WIFI_DEVICES,
        )
        val suspendedTransports = mutableListOf<Pair<String, List<String>>>()
        val activeCoordinator = buildCoordinator()
        coordinator = activeCoordinator

        val startReport = activeCoordinator.start(
            listener = object : MeshTransportCoordinator.Listener {
                override fun onTransportSuspended(transport: String, missingPermissions: List<String>) {
                    suspendedTransports += transport to missingPermissions
                }
            },
            sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM,
        )
        assertTrue(startReport.bleReport.allAccepted)
        assertTrue(startReport.wifiDirectReport.allAccepted)
        assertTrue(activeCoordinator.bleHost.isRunning())
        assertTrue(activeCoordinator.wifiDirectHost.isRunning())

        // Revoke BLE scan permission at runtime -> BLE must stop immediately while Wi-Fi Direct continues
        shadowOf(app).denyPermissions(Manifest.permission.BLUETOOTH_SCAN)
        activeCoordinator.reconcilePermissions(sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM)

        assertFalse(activeCoordinator.bleHost.isRunning())
        assertTrue(activeCoordinator.wifiDirectHost.isRunning())
        assertTrue(activeCoordinator.isSessionActive())
        assertEquals(
            listOf("BLE" to listOf(Manifest.permission.BLUETOOTH_SCAN)),
            suspendedTransports,
        )

        // Revoke remaining Wi-Fi Direct permission -> both stopped and coordinator session ends cleanly
        shadowOf(app).denyPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        activeCoordinator.reconcilePermissions(sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM)

        assertFalse(activeCoordinator.bleHost.isRunning())
        assertFalse(activeCoordinator.wifiDirectHost.isRunning())
        assertFalse(activeCoordinator.isSessionActive())
        assertEquals(
            listOf(
                "BLE" to listOf(Manifest.permission.BLUETOOTH_SCAN),
                "WIFI_DIRECT" to listOf(Manifest.permission.NEARBY_WIFI_DEVICES),
            ),
            suspendedTransports,
        )
    }

    @Test
    fun reconcilePermissionsDoesNotDuplicateBleStartWhileGattServiceRegistrationPending() {
        val app = context as Application
        shadowOf(app).grantPermissions(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.NEARBY_WIFI_DEVICES,
        )

        var gattStartCalls = 0
        var gattStopCalls = 0
        var advStartCalls = 0
        var scanStartCalls = 0
        var gattCallback: BleGattServerController.Callback? = null

        val activeCoordinator = buildCoordinator(
            gattController = object : BleGattServerController {
                override fun start(serviceUuid: UUID, incomingCharacteristicUuid: UUID, callback: BleGattServerController.Callback) {
                    gattStartCalls++
                    gattCallback = callback
                }

                override fun sendResponse(device: BluetoothDevice, requestId: Int, status: Int, offset: Int, value: ByteArray?) = Unit
                override fun stop(callback: BleGattServerController.Callback) {
                    gattStopCalls++
                }
            },
            advertiseController = object : BleAdvertiseController {
                override fun start(serviceUuid: UUID, callback: BleAdvertiseController.Callback) {
                    advStartCalls++
                    callback.onStarted()
                }

                override fun stop(callback: BleAdvertiseController.Callback) = Unit
            },
            scanController = object : BleScanController {
                override fun start(serviceUuid: UUID, scanMode: Int, callback: BleScanController.Callback) {
                    scanStartCalls++
                }

                override fun stop(callback: BleScanController.Callback) = Unit
            },
        )
        coordinator = activeCoordinator

        val startReport = activeCoordinator.start(sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM)
        assertTrue(startReport.bleReport.allAccepted)
        assertTrue(startReport.bleReport.awaitingGattServiceRegistration)
        assertTrue(activeCoordinator.bleHost.isStarting())
        assertFalse(activeCoordinator.bleHost.isRunning())
        assertTrue(activeCoordinator.statusSnapshot().bleStarting)
        assertFalse(activeCoordinator.statusSnapshot().bleRunning)
        assertEquals(1, gattStartCalls)
        assertEquals(0, advStartCalls)
        assertEquals(0, scanStartCalls)

        // Simulate MainActivity.onResume permission reconciliation while GATT registration is still pending
        val reconcileReport = activeCoordinator.reconcilePermissions(
            sdkInt = Build.VERSION_CODES.VANILLA_ICE_CREAM,
        )
        assertEquals(true, reconcileReport?.bleReport?.allAccepted)
        assertEquals(true, reconcileReport?.bleReport?.awaitingGattServiceRegistration)
        assertEquals(1, gattStartCalls)
        assertEquals(0, advStartCalls)
        assertEquals(0, scanStartCalls)
        assertEquals(0, gattStopCalls)

        // Complete GATT registration -> advertising and scanning launch strictly after GATT_SUCCESS
        gattCallback!!.onStarted()
        assertEquals(1, advStartCalls)
        assertEquals(1, scanStartCalls)
        assertFalse(activeCoordinator.bleHost.isStarting())
        assertTrue(activeCoordinator.bleHost.isRunning())
        assertTrue(activeCoordinator.statusSnapshot().bleRunning)
        assertFalse(activeCoordinator.statusSnapshot().bleStarting)
    }

    private fun buildCoordinator(
        gattController: BleGattServerController = FakeGattServerController(),
        advertiseController: BleAdvertiseController = FakeAdvertiseController(),
        scanController: BleScanController = FakeScanController(),
    ): MeshTransportCoordinator {
        val store = FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(database, database.dedupDao()))
        val verificationCoordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(store),
        )
        val bridge = MeshToDtnIngressBridge(
            secureDtnIngress = SecureDtnIngress(database, CoordinatorMeshIncomingSecurityPort(verificationCoordinator)),
            wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(),
        )
        val bleAdapterManager = BleAdapterManager(context)
        val bleHost = BleMeshNodeHost(
            config = MeshProtocolConfig.defaultBleEndpointConfig(),
            advertiser = BleAdvertiser(
                serviceUuid = MeshProtocolConfig.BLE_SERVICE_UUID,
                adapterManager = bleAdapterManager,
                advertiseController = advertiseController,
            ),
            scanner = BleScanner(
                context = context,
                serviceUuid = MeshProtocolConfig.BLE_SERVICE_UUID,
                adapterManager = bleAdapterManager,
                scanController = scanController,
            ),
            gattIncomingReceiver = BleGattIncomingReceiver(
                serviceUuid = MeshProtocolConfig.BLE_SERVICE_UUID,
                incomingCharacteristicUuid = MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID,
                ingressBridge = bridge,
                adapterManager = bleAdapterManager,
                gattController = gattController,
                coroutineScope = scope,
            ),
            coroutineScope = scope,
        )
        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0)
        val wfdAdapterManager = WifiDirectAdapterManager(context)
        val wfdHost = WifiDirectNodeHost(
            config = wfdConfig,
            adapterManager = wfdAdapterManager,
            socketReceiver = WifiDirectSocketReceiver(
                ingressBridge = bridge,
                coroutineScope = scope,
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
            coroutineScope = scope,
        )
        return MeshTransportCoordinator(
            bleHost = bleHost,
            wifiDirectHost = wfdHost,
            coroutineScope = scope,
            permissionPolicy = MeshPermissionPolicy(context),
        )
    }

    private class FakeAdvertiseController : BleAdvertiseController {
        override fun start(serviceUuid: UUID, callback: BleAdvertiseController.Callback) = callback.onStarted()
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
        ) = callback.onStarted()

        override fun stop(callback: WifiP2pDiscoveryController.Callback) = Unit
    }

    private class FakeWfdConnectionController : WifiP2pConnectionController {
        override fun startMonitoring(callback: WifiP2pConnectionController.Callback) = Unit
        override fun connect(deviceAddress: String, callback: WifiP2pConnectionController.Callback) = Unit
        override fun disconnect(callback: WifiP2pConnectionController.Callback) = Unit
        override fun stopMonitoring(callback: WifiP2pConnectionController.Callback) = Unit
    }
}
