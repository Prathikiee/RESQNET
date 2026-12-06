
package com.resqnet.app.mesh.scanner

import android.Manifest
import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.bluetooth.le.ScanSettings
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.mesh.adapter.BleAdapterManager
import org.junit.Assert.*
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.util.UUID

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BleScannerTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private val serviceUuid =
        UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88282a")

    private class FakeController : BleScanController {

        val callbacks = mutableListOf<BleScanController.Callback>()

        var startCalls = 0
        var stopCalls = 0

        override fun start(
            serviceUuid: UUID,
            scanMode: Int,
            callback: BleScanController.Callback,
        ) {
            startCalls++
            callbacks.add(callback)
        }

        override fun stop(callback: BleScanController.Callback) {
            stopCalls++
        }

        fun emit(
            callbackIndex: Int,
            device: BluetoothDevice,
            rssi: Int,
            timestamp: Long,
        ) {
            callbacks[callbackIndex].onDeviceFound(
                device,
                rssi,
                timestamp,
            )
        }
    }

    private class RecordingListener : BleScanner.Listener {

        val peers = mutableListOf<BlePeer>()
        val errors = mutableListOf<Int>()

        override fun onPeerUpdated(peer: BlePeer) {
            peers.add(peer)
        }

        override fun onScanFailed(errorCode: Int) {
            errors.add(errorCode)
        }
    }

    private fun enableBleHardware() {
        shadowOf(context.packageManager).setSystemFeature(
            PackageManager.FEATURE_BLUETOOTH_LE,
            true,
        )
    }

    private fun grantBlePermissions() {
        shadowOf(context as Application).grantPermissions(
            Manifest.permission.BLUETOOTH_SCAN,
            Manifest.permission.BLUETOOTH_CONNECT,
        )
    }

    private fun enableBluetooth() {
        val adapter =
            context.getSystemService(BluetoothManager::class.java).adapter

        shadowOf(adapter).setState(BluetoothAdapter.STATE_ON)
    }

    private fun prepareReadyDevice() {
        enableBleHardware()
        grantBlePermissions()
        enableBluetooth()
    }

    private fun scanner(
        controller: FakeController,
    ) = BleScanner(
        context = context,
        serviceUuid = serviceUuid,
        adapterManager = BleAdapterManager(context),
        scanController = controller,
    )

    private fun device(address: String): BluetoothDevice {
        return context
            .getSystemService(BluetoothManager::class.java)
            .adapter
            .getRemoteDevice(address)
    }

    @Test
    fun start_withoutBleHardware_returnsUnsupported() {
        val controller = FakeController()
        val scanner = scanner(controller)

        val result = scanner.start(RecordingListener())

        assertEquals(BleScanner.StartResult.Unsupported, result)
        assertEquals(0, controller.startCalls)
    }

    @Test
    fun start_withoutPermissions_returnsPermissionRequired() {
        enableBleHardware()

        val controller = FakeController()
        val scanner = scanner(controller)

        val result = scanner.start(RecordingListener())

        assertTrue(
            result is BleScanner.StartResult.PermissionRequired
        )
        assertEquals(0, controller.startCalls)
    }

    @Test
    fun start_whenReady_returnsStarted() {
        prepareReadyDevice()

        val controller = FakeController()
        val scanner = scanner(controller)

        val result = scanner.start(RecordingListener())

        assertEquals(BleScanner.StartResult.Started, result)
        assertTrue(scanner.isScanning())
        assertEquals(1, controller.startCalls)
    }

    @Test
    fun start_twice_doesNotStartSecondScan() {
        prepareReadyDevice()

        val controller = FakeController()
        val scanner = scanner(controller)
        val listener = RecordingListener()

        assertEquals(
            BleScanner.StartResult.Started,
            scanner.start(listener),
        )

        assertEquals(
            BleScanner.StartResult.AlreadyScanning,
            scanner.start(listener),
        )

        assertEquals(1, controller.startCalls)
    }

    @Test
    fun stop_clearsActiveSession() {
        prepareReadyDevice()

        val controller = FakeController()
        val scanner = scanner(controller)

        scanner.start(RecordingListener())

        assertTrue(scanner.stop())
        assertFalse(scanner.isScanning())
        assertEquals(1, controller.stopCalls)
        assertFalse(scanner.stop())
    }

    @Test
    fun repeatedResultsForSameDevice_reusePeerIdAndUpdateRssi() {
        prepareReadyDevice()

        val controller = FakeController()
        val scanner = scanner(controller)
        val listener = RecordingListener()

        scanner.start(listener)

        val phone = device("AA:BB:CC:DD:EE:01")

        controller.emit(0, phone, -70, 100L)
        controller.emit(0, phone, -45, 200L)

        assertEquals(2, listener.peers.size)

        assertEquals(
            listener.peers[0].peerId,
            listener.peers[1].peerId,
        )

        assertEquals(-45, listener.peers[1].rssi)
        assertEquals(200L, listener.peers[1].lastSeenElapsedRealtimeNanos)
    }

    @Test
    fun differentDevices_receiveDifferentPeerIds() {
        prepareReadyDevice()

        val controller = FakeController()
        val scanner = scanner(controller)
        val listener = RecordingListener()

        scanner.start(listener)

        controller.emit(
            0,
            device("AA:BB:CC:DD:EE:01"),
            -60,
            100L,
        )

        controller.emit(
            0,
            device("AA:BB:CC:DD:EE:02"),
            -65,
            200L,
        )

        assertEquals(2, listener.peers.size)

        assertNotEquals(
            listener.peers[0].peerId,
            listener.peers[1].peerId,
        )
    }

    @Test
    fun callbackFromPreviousSession_isIgnored() {
        prepareReadyDevice()

        val controller = FakeController()
        val scanner = scanner(controller)

        val firstListener = RecordingListener()
        val secondListener = RecordingListener()

        scanner.start(firstListener)
        scanner.stop()

        scanner.start(secondListener)

        controller.emit(
            0,
            device("AA:BB:CC:DD:EE:01"),
            -60,
            100L,
        )

        assertTrue(secondListener.peers.isEmpty())

        controller.emit(
            1,
            device("AA:BB:CC:DD:EE:02"),
            -55,
            200L,
        )

        assertEquals(1, secondListener.peers.size)
    }

    @Test
    fun scanFailure_clearsActiveSession() {
        prepareReadyDevice()

        val controller = FakeController()
        val scanner = scanner(controller)
        val listener = RecordingListener()

        scanner.start(listener)

        controller.callbacks[0].onScanFailed(
            android.bluetooth.le.ScanCallback.SCAN_FAILED_INTERNAL_ERROR
        )

        assertFalse(scanner.isScanning())
        assertEquals(1, listener.errors.size)
    }

    @Test
    fun start_withInvalidScanMode_returnsFailed() {
        prepareReadyDevice()

        val controller = FakeController()
        val scanner = scanner(controller)

        val result = scanner.start(
            listener = RecordingListener(),
            scanMode = 999,
        )

        assertTrue(result is BleScanner.StartResult.Failed)
        assertEquals(0, controller.startCalls)
    }

    @Test
    fun start_whenBluetoothDisabled_returnsBluetoothDisabled_andPeerIdNeverExposesMac() {
        enableBleHardware()
        grantBlePermissions()

        val controller = FakeController()
        val scanner = scanner(controller)
        assertEquals(BleScanner.StartResult.BluetoothDisabled, scanner.start(RecordingListener()))

        enableBluetooth()
        val listener = RecordingListener()
        assertEquals(BleScanner.StartResult.Started, scanner.start(listener))
        val mac = "DE:AD:BE:EF:12:34"
        controller.emit(0, device(mac), -50, 123L)
        assertEquals(1, listener.peers.size)
        assertFalse(listener.peers.single().peerId.contains("DE:AD", ignoreCase = true))
        assertFalse(listener.peers.single().peerId.contains("12:34"))
    }
}
