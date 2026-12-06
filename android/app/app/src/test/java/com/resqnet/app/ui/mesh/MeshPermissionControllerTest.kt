package com.resqnet.app.ui.mesh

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
import com.resqnet.app.mesh.permissions.MeshPermissionPolicy
import com.resqnet.app.mesh.permissions.TransportPermissionState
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
import org.junit.Assert.assertNull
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
class MeshPermissionControllerTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private lateinit var database: DtnDatabase
    private lateinit var scope: CoroutineScope
    private lateinit var coordinator: MeshTransportCoordinator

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

        coordinator = buildCoordinator()
    }

    @After
    fun tearDown() {
        coordinator.stop()
        scope.cancel()
        database.close()
    }

    @Test
    fun lifecycleStartWithoutPermissionsLeavesCoordinatorStoppedAndDoesNotShowSettingsYet() {
        val controller = MeshPermissionController(
            context = context,
            coordinator = coordinator,
            sdkIntProvider = { Build.VERSION_CODES.VANILLA_ICE_CREAM },
        )

        controller.onLifecycleStart()

        val state = controller.uiState.value
        assertFalse(coordinator.isSessionActive())
        assertFalse(state.coordinatorSessionActive)
        assertFalse(state.bleRunning)
        assertFalse(state.wifiDirectRunning)
        assertEquals(TransportPermissionState.NOT_REQUESTED, state.blePermissionState)
        assertEquals(TransportPermissionState.NOT_REQUESTED, state.wifiDirectPermissionState)
        assertTrue(state.canRequestViaDialog)
        assertFalse(state.shouldShowOpenSettings)
    }

    @Test
    fun userInitiatedRequestRequestsOnlyEnabledTransportsAndStartsGrantedOnes() {
        val app = context as Application
        val controller = MeshPermissionController(
            context = context,
            coordinator = coordinator,
            sdkIntProvider = { Build.VERSION_CODES.VANILLA_ICE_CREAM },
        )
        controller.onLifecycleStart()

        // Disable Wi-Fi Direct before requesting: must request BLE permissions only
        controller.setWifiDirectEnabled(false)
        val requested = controller.prepareUserInitiatedPermissionRequest()
        assertEquals(
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE,
            ),
            requested,
        )

        // Simulate user granting all BLE permissions
        shadowOf(app).grantPermissions(*requested.toTypedArray())
        controller.onPermissionsResult(requested.associateWith { true })

        val state = controller.uiState.value
        assertEquals(TransportPermissionState.GRANTED, state.blePermissionState)
        assertEquals(TransportPermissionState.DISABLED, state.wifiDirectPermissionState)
        assertTrue(state.bleRunning)
        assertFalse(state.wifiDirectRunning)
        assertTrue(coordinator.isSessionActive())
    }

    @Test
    fun denialAndPermanentDenialAreHandledSafelyWithoutCrashing() {
        val controller = MeshPermissionController(
            context = context,
            coordinator = coordinator,
            sdkIntProvider = { Build.VERSION_CODES.VANILLA_ICE_CREAM },
        )
        controller.onLifecycleStart()

        // Step 1: First-time denial -> rationale true -> re-requestable via dialog
        val initialRequest = controller.prepareUserInitiatedPermissionRequest()
        assertEquals(4, initialRequest.size)

        controller.onPermissionsResult(
            grantResults = initialRequest.associateWith { false },
            shouldShowRationale = { true },
        )
        val temporaryDenialState = controller.uiState.value
        assertEquals(TransportPermissionState.DENIED, temporaryDenialState.blePermissionState)
        assertEquals(TransportPermissionState.DENIED, temporaryDenialState.wifiDirectPermissionState)
        assertTrue(temporaryDenialState.canRequestViaDialog)
        assertFalse(temporaryDenialState.shouldShowOpenSettings)
        assertFalse(coordinator.isSessionActive())

        // Step 2: Second denial ("Don't ask again" / shouldShowRationale = false) -> permanently denied
        val retryRequest = controller.prepareUserInitiatedPermissionRequest { true }
        assertEquals(initialRequest, retryRequest)
        controller.onPermissionsResult(
            grantResults = retryRequest.associateWith { false },
            shouldShowRationale = { false },
        )

        val permanentDenialState = controller.uiState.value
        assertEquals(TransportPermissionState.PERMANENTLY_DENIED, permanentDenialState.blePermissionState)
        assertEquals(TransportPermissionState.PERMANENTLY_DENIED, permanentDenialState.wifiDirectPermissionState)
        assertFalse(permanentDenialState.canRequestViaDialog)
        assertTrue(permanentDenialState.shouldShowOpenSettings)
        assertTrue(controller.prepareUserInitiatedPermissionRequest { false }.isEmpty())
        assertFalse(coordinator.isSessionActive())
    }

    @Test
    fun partialGrantStartsOnlyPermittedTransportAndKeepsDialogAvailableForDeniedTransport() {
        val app = context as Application
        val controller = MeshPermissionController(
            context = context,
            coordinator = coordinator,
            sdkIntProvider = { Build.VERSION_CODES.VANILLA_ICE_CREAM },
        )
        controller.onLifecycleStart()

        val requested = controller.prepareUserInitiatedPermissionRequest()
        val bleOnly = setOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
        )
        shadowOf(app).grantPermissions(*bleOnly.toTypedArray())

        controller.onPermissionsResult(
            grantResults = requested.associateWith { it in bleOnly },
            shouldShowRationale = { it == Manifest.permission.NEARBY_WIFI_DEVICES },
        )

        val state = controller.uiState.value
        assertEquals(TransportPermissionState.GRANTED, state.blePermissionState)
        assertEquals(TransportPermissionState.DENIED, state.wifiDirectPermissionState)
        assertTrue(state.bleRunning)
        assertFalse(state.wifiDirectRunning)
        assertEquals(listOf(Manifest.permission.NEARBY_WIFI_DEVICES), state.missingPermissionsToRequest)
        assertTrue(state.canRequestViaDialog)
    }

    @Test
    fun resumeSyncSuspendsRevokedTransportAndRestartsCleanlyWhenRegrantedInSettings() {
        val app = context as Application
        val allApi35Permissions = arrayOf(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
            Manifest.permission.NEARBY_WIFI_DEVICES,
        )
        shadowOf(app).grantPermissions(*allApi35Permissions)

        val controller = MeshPermissionController(
            context = context,
            coordinator = coordinator,
            sdkIntProvider = { Build.VERSION_CODES.VANILLA_ICE_CREAM },
        )
        controller.onLifecycleStart()

        assertTrue(controller.uiState.value.bleRunning)
        assertTrue(controller.uiState.value.wifiDirectRunning)
        assertNull(controller.uiState.value.lastSuspendedTransport)

        // Revoke Wi-Fi Direct permission out-of-band in OS Settings
        shadowOf(app).denyPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        controller.syncPermissionsOnResume()

        val revokedState = controller.uiState.value
        assertTrue(revokedState.bleRunning)
        assertFalse(revokedState.wifiDirectRunning)
        assertEquals("WIFI_DIRECT", revokedState.lastSuspendedTransport)
        assertEquals(listOf(Manifest.permission.NEARBY_WIFI_DEVICES), revokedState.lastSuspensionMissingPermissions)
        assertEquals(TransportPermissionState.DENIED, revokedState.wifiDirectPermissionState)

        // User re-grants NEARBY_WIFI_DEVICES in Settings and returns to app
        shadowOf(app).grantPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        controller.syncPermissionsOnResume()

        val restoredState = controller.uiState.value
        assertTrue(restoredState.bleRunning)
        assertTrue(restoredState.wifiDirectRunning)
        assertEquals(TransportPermissionState.GRANTED, restoredState.wifiDirectPermissionState)
        assertNull(restoredState.lastSuspendedTransport)

        controller.onLifecycleStop()
        assertFalse(controller.uiState.value.bleRunning)
        assertFalse(controller.uiState.value.wifiDirectRunning)
        assertFalse(coordinator.isSessionActive())
    }

    @Test
    fun partialBleGrantKeepsBleStoppedAndRequestsOnlyRemainingBlePermission() {
        val app = context as Application
        val controller = MeshPermissionController(
            context = context,
            coordinator = coordinator,
            sdkIntProvider = { Build.VERSION_CODES.VANILLA_ICE_CREAM },
        )
        controller.onLifecycleStart()
        controller.setWifiDirectEnabled(false)

        val requested = controller.prepareUserInitiatedPermissionRequest()
        shadowOf(app).grantPermissions(
            Manifest.permission.BLUETOOTH_CONNECT,
            Manifest.permission.BLUETOOTH_ADVERTISE,
        )
        controller.onPermissionsResult(
            grantResults = mapOf(
                Manifest.permission.BLUETOOTH_CONNECT to true,
                Manifest.permission.BLUETOOTH_ADVERTISE to true,
                Manifest.permission.BLUETOOTH_SCAN to false,
            ),
            shouldShowRationale = { it == Manifest.permission.BLUETOOTH_SCAN },
        )

        val state = controller.uiState.value
        assertEquals(TransportPermissionState.PARTIALLY_GRANTED, state.blePermissionState)
        assertEquals(listOf(Manifest.permission.BLUETOOTH_SCAN), state.missingPermissionsToRequest)
        assertFalse(state.bleRunning)
        assertFalse(coordinator.isSessionActive())
        assertEquals(listOf(Manifest.permission.BLUETOOTH_SCAN), requested.filterNot {
            it == Manifest.permission.BLUETOOTH_CONNECT || it == Manifest.permission.BLUETOOTH_ADVERTISE
        })
    }

    private fun buildCoordinator(): MeshTransportCoordinator {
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
                advertiseController = FakeAdvertiseController(),
            ),
            scanner = BleScanner(
                context = context,
                serviceUuid = MeshProtocolConfig.BLE_SERVICE_UUID,
                adapterManager = bleAdapterManager,
                scanController = FakeScanController(),
            ),
            gattIncomingReceiver = BleGattIncomingReceiver(
                serviceUuid = MeshProtocolConfig.BLE_SERVICE_UUID,
                incomingCharacteristicUuid = MeshProtocolConfig.BLE_INCOMING_CHARACTERISTIC_UUID,
                ingressBridge = bridge,
                adapterManager = bleAdapterManager,
                gattController = FakeGattServerController(),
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
