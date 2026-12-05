
package com.resqnet.app.mesh.adapter

import android.bluetooth.BluetoothAdapter
import android.bluetooth.BluetoothManager
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import com.resqnet.app.mesh.permissions.BlePermissionManager

/**
 * Reports whether the device is ready for RESQNET BLE operations.
 *
 * This class does not request permissions or enable Bluetooth.
 * Those responsibilities belong to the Android UI layer.
 */
class BleAdapterManager(
    context: Context,
    private val permissionManager: BlePermissionManager =
        BlePermissionManager(context),
) {

    private val appContext = context.applicationContext

    enum class State {
        UNSUPPORTED,
        PERMISSION_REQUIRED,
        BLUETOOTH_DISABLED,
        READY,
    }

    data class Status(
        val state: State,
        val missingPermissions: List<String> = emptyList(),
    )

    /**
     * Checks hardware, permissions and Bluetooth adapter state.
     *
     * CONNECT is included because checking BluetoothAdapter.isEnabled()
     * requires BLUETOOTH_CONNECT on Android 12 and above.
     */
    fun getStatus(
        capabilities: Set<BlePermissionManager.Capability>,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): Status {

        val hasBleHardware = appContext.packageManager
            .hasSystemFeature(PackageManager.FEATURE_BLUETOOTH_LE)

        if (!hasBleHardware) {
            return Status(State.UNSUPPORTED)
        }

        val requiredCapabilities =
            capabilities + BlePermissionManager.Capability.CONNECT

        val missingPermissions =
            permissionManager.missingRuntimePermissions(
                requiredCapabilities,
                sdkInt,
            )

        if (missingPermissions.isNotEmpty()) {
            return Status(
                state = State.PERMISSION_REQUIRED,
                missingPermissions = missingPermissions,
            )
        }

        return try {
            val bluetoothManager =
                appContext.getSystemService(BluetoothManager::class.java)

            val adapter: BluetoothAdapter? = bluetoothManager?.adapter

            if (adapter == null) {
                Status(State.UNSUPPORTED)
            } else if (!adapter.isEnabled) {
                Status(State.BLUETOOTH_DISABLED)
            } else {
                Status(State.READY)
            }
        } catch (_: SecurityException) {
            Status(State.PERMISSION_REQUIRED)
        }
    }

    /**
     * Checks whether BLE advertising is supported and available.
     *
     * This method does not start advertising.
     */
    fun isAdvertisingSupported(): Boolean {
        return try {
            val bluetoothManager =
                appContext.getSystemService(BluetoothManager::class.java)

            val adapter = bluetoothManager?.adapter
                ?: return false

            adapter.isEnabled && adapter.bluetoothLeAdvertiser != null
        } catch (_: SecurityException) {
            false
        }
    }
}
