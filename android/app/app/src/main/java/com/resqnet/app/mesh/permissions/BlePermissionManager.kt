
package com.resqnet.app.mesh.permissions

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

/**
 * BLE runtime permission policy for RESQNET.
 *
 * This class checks permissions only.
 * Activity or Compose code is responsible for requesting them.
 */
class BlePermissionManager(
    context: Context,
) {

    private val appContext = context.applicationContext

    enum class Capability {
        SCAN,
        CONNECT,
        ADVERTISE,
    }

    /**
     * Returns the runtime permissions required for the requested
     * BLE capabilities on the current Android version.
     */
    fun requiredRuntimePermissions(
        capabilities: Set<Capability>,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): List<String> {

        if (sdkInt >= Build.VERSION_CODES.S) {
            return buildList {
                if (Capability.SCAN in capabilities) {
                    add(Manifest.permission.BLUETOOTH_SCAN)
                }

                if (Capability.CONNECT in capabilities) {
                    add(Manifest.permission.BLUETOOTH_CONNECT)
                }

                if (Capability.ADVERTISE in capabilities) {
                    add(Manifest.permission.BLUETOOTH_ADVERTISE)
                }
            }
        }

        // Android 8–11:
        // Legacy Bluetooth permissions are normal manifest permissions.
        // Location permission is required for BLE scanning.
        return if (Capability.SCAN in capabilities) {
            listOf(Manifest.permission.ACCESS_FINE_LOCATION)
        } else {
            emptyList()
        }
    }

    /**
     * Returns the runtime permissions that are not currently granted.
     */
    fun missingRuntimePermissions(
        capabilities: Set<Capability>,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): List<String> {
        return requiredRuntimePermissions(capabilities, sdkInt)
            .filter { permission ->
                ContextCompat.checkSelfPermission(
                    appContext,
                    permission,
                ) != PackageManager.PERMISSION_GRANTED
            }
    }

    /**
     * Checks whether all requested BLE capabilities have
     * their required runtime permissions.
     */
    fun hasRequiredPermissions(
        capabilities: Set<Capability>,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): Boolean {
        return missingRuntimePermissions(capabilities, sdkInt).isEmpty()
    }
}
