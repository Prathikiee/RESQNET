
package com.resqnet.app.mesh.adapter

import android.Manifest
import android.app.Application
import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.mesh.permissions.BlePermissionManager
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class BleAdapterManagerTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private fun enableBleHardware() {
        shadowOf(context.packageManager).setSystemFeature(
            PackageManager.FEATURE_BLUETOOTH_LE,
            true
        )
    }

    private fun grantConnectPermission() {
        shadowOf(context as Application).grantPermissions(
            Manifest.permission.BLUETOOTH_CONNECT
        )
    }

    private fun manager() = BleAdapterManager(context)

    @Test
    fun getStatus_withoutBleHardware_returnsUnsupported() {
        val status = manager().getStatus(emptySet())

        assertEquals(
            BleAdapterManager.State.UNSUPPORTED,
            status.state
        )
    }

    @Test
    fun getStatus_withoutConnectPermission_returnsPermissionRequired() {
        enableBleHardware()

        val status = manager().getStatus(emptySet())

        assertEquals(
            BleAdapterManager.State.PERMISSION_REQUIRED,
            status.state
        )
        assertTrue(
            status.missingPermissions.contains(
                Manifest.permission.BLUETOOTH_CONNECT
            )
        )
    }

    @Test
    fun getStatus_whenBluetoothDisabled_returnsDisabled() {
        enableBleHardware()
        grantConnectPermission()

        val status = manager().getStatus(emptySet())

        assertEquals(
            BleAdapterManager.State.BLUETOOTH_DISABLED,
            status.state
        )
    }

    @Test
    fun getStatus_whenBluetoothEnabled_returnsReady() {
        enableBleHardware()
        grantConnectPermission()

        val bluetoothManager =
            context.getSystemService(BluetoothManager::class.java)

        val adapter = bluetoothManager.adapter
        shadowOf(adapter).setState(BluetoothAdapter.STATE_ON)

        val status = manager().getStatus(emptySet())

        assertEquals(
            BleAdapterManager.State.READY,
            status.state
        )
    }
}
