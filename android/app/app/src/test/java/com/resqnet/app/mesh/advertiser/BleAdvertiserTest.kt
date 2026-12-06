
package com.resqnet.app.mesh.advertiser

import android.Manifest
import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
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
class BleAdvertiserTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private val serviceUuid =
        UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88282a")

    private class FakeController : BleAdvertiseController {

        val callbacks = mutableListOf<BleAdvertiseController.Callback>()

        var startCalls = 0
        var stopCalls = 0

        var startException: Exception? = null
        var stopException: Exception? = null

        override fun start(
            serviceUuid: UUID,
            callback: BleAdvertiseController.Callback,
        ) {
            startCalls++

            startException?.let { throw it }

            callbacks.add(callback)
        }

        override fun stop(callback: BleAdvertiseController.Callback) {
            stopCalls++

            stopException?.let {
                stopException = null
                throw it
            }
        }
    }

    private class RecordingListener : BleAdvertiser.Listener {

        var startedCalls = 0
        val errors = mutableListOf<Int>()

        override fun onAdvertisingStarted() {
            startedCalls++
        }

        override fun onAdvertisingFailed(errorCode: Int) {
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
            Manifest.permission.BLUETOOTH_ADVERTISE,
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

    private fun advertiser(
        controller: FakeController,
    ) = BleAdvertiser(
        serviceUuid = serviceUuid,
        adapterManager = BleAdapterManager(context),
        advertiseController = controller,
    )

    @Test
    fun start_withoutBleHardware_returnsUnsupported() {
        val controller = FakeController()
        val advertiser = advertiser(controller)

        val result = advertiser.start(RecordingListener())

        assertEquals(BleAdvertiser.StartResult.Unsupported, result)
        assertEquals(0, controller.startCalls)
    }

    @Test
    fun start_withoutPermissions_returnsPermissionRequired() {
        enableBleHardware()

        val controller = FakeController()
        val advertiser = advertiser(controller)

        val result = advertiser.start(RecordingListener())

        assertTrue(
            result is BleAdvertiser.StartResult.PermissionRequired
        )
        assertEquals(0, controller.startCalls)
    }

    @Test
    fun start_whenReady_returnsStartingAndConfirmsAdvertising() {
        prepareReadyDevice()

        val controller = FakeController()
        val advertiser = advertiser(controller)
        val listener = RecordingListener()

        val result = advertiser.start(listener)

        assertEquals(BleAdvertiser.StartResult.Starting, result)
        assertTrue(advertiser.isStarting())
        assertFalse(advertiser.isAdvertising())

        controller.callbacks[0].onStarted()

        assertFalse(advertiser.isStarting())
        assertTrue(advertiser.isAdvertising())
        assertEquals(1, listener.startedCalls)
    }

    @Test
    fun start_twice_doesNotStartSecondAdvertisement() {
        prepareReadyDevice()

        val controller = FakeController()
        val advertiser = advertiser(controller)
        val listener = RecordingListener()

        assertEquals(
            BleAdvertiser.StartResult.Starting,
            advertiser.start(listener),
        )

        assertEquals(
            BleAdvertiser.StartResult.AlreadyAdvertising,
            advertiser.start(listener),
        )

        assertEquals(1, controller.startCalls)
    }

    @Test
    fun stop_clearsSessionAndAllowsRestart() {
        prepareReadyDevice()

        val controller = FakeController()
        val advertiser = advertiser(controller)

        advertiser.start(RecordingListener())

        controller.callbacks[0].onStarted()

        assertTrue(advertiser.isAdvertising())
        assertTrue(advertiser.stop())
        assertFalse(advertiser.isAdvertising())
        assertFalse(advertiser.isStarting())
        assertEquals(1, controller.stopCalls)

        assertFalse(advertiser.stop())

        assertEquals(
            BleAdvertiser.StartResult.Starting,
            advertiser.start(RecordingListener()),
        )

        assertEquals(2, controller.startCalls)
    }

    @Test
    fun advertisingFailure_clearsSessionAndNotifiesListener() {
        prepareReadyDevice()

        val controller = FakeController()
        val advertiser = advertiser(controller)
        val listener = RecordingListener()

        advertiser.start(listener)

        controller.callbacks[0].onStartFailed(5)

        assertFalse(advertiser.isStarting())
        assertFalse(advertiser.isAdvertising())
        assertEquals(listOf(5), listener.errors)
    }

    @Test
    fun callbackFromPreviousSession_isIgnored() {
        prepareReadyDevice()

        val controller = FakeController()
        val advertiser = advertiser(controller)

        val firstListener = RecordingListener()
        val secondListener = RecordingListener()

        advertiser.start(firstListener)
        advertiser.stop()

        advertiser.start(secondListener)

        // A callback from the previous session must be ignored.
        controller.callbacks[0].onStarted()

        assertEquals(0, firstListener.startedCalls)
        assertEquals(0, secondListener.startedCalls)
        assertFalse(advertiser.isAdvertising())

        // The current session callback should be accepted.
        controller.callbacks[1].onStarted()

        assertEquals(1, secondListener.startedCalls)
        assertTrue(advertiser.isAdvertising())
    }

    @Test
    fun start_whenControllerReportsUnavailable_returnsUnavailable() {
        prepareReadyDevice()

        val controller = FakeController()
        controller.startException = BleAdvertiserUnavailableException()

        val advertiser = advertiser(controller)

        val result = advertiser.start(RecordingListener())

        assertEquals(
            BleAdvertiser.StartResult.AdvertiserUnavailable,
            result,
        )

        assertFalse(advertiser.isStarting())
        assertFalse(advertiser.isAdvertising())
    }

    @Test
    fun start_whenSecurityException_returnsPermissionRequired() {
        prepareReadyDevice()

        val controller = FakeController()
        controller.startException =
            SecurityException("Advertising permission revoked")

        val advertiser = advertiser(controller)

        val result = advertiser.start(RecordingListener())

        assertTrue(
            result is BleAdvertiser.StartResult.PermissionRequired
        )

        assertFalse(advertiser.isStarting())
        assertFalse(advertiser.isAdvertising())
    }

    @Test
    fun stop_whenControllerFails_restoresSessionForRetry() {
        prepareReadyDevice()

        val controller = FakeController()
        val advertiser = advertiser(controller)

        advertiser.start(RecordingListener())
        controller.callbacks[0].onStarted()

        controller.stopException =
            IllegalStateException("Temporary stop failure")

        assertFalse(advertiser.stop())

        // The session should remain available for another stop attempt.
        assertTrue(advertiser.isAdvertising())

        assertTrue(advertiser.stop())
        assertFalse(advertiser.isAdvertising())
        assertEquals(2, controller.stopCalls)
    }

    @Test
    fun start_whenBluetoothDisabled_returnsBluetoothDisabled() {
        enableBleHardware()
        grantBlePermissions()

        val controller = FakeController()
        val advertiser = advertiser(controller)

        val result = advertiser.start(RecordingListener())

        assertEquals(BleAdvertiser.StartResult.BluetoothDisabled, result)
        assertEquals(0, controller.startCalls)
    }
}
