package com.resqnet.app.mesh.wifidirect

import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build

/**
 * Reports whether the Android device is ready for RESQNET Wi-Fi Direct operations.
 *
 * Does not prompt for permissions or enable Wi-Fi; UI layers own user prompts.
 */
class WifiDirectAdapterManager(
    context: Context,
    private val permissionManager: WifiDirectPermissionManager = WifiDirectPermissionManager(context),
) {
    private val appContext = context.applicationContext

    enum class State {
        UNSUPPORTED,
        PERMISSION_REQUIRED,
        WIFI_DISABLED,
        READY,
    }

    data class Status(
        val state: State,
        val missingPermissions: List<String> = emptyList(),
    )

    fun getStatus(
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): Status {
        val hasWifiDirect = appContext.packageManager
            .hasSystemFeature(PackageManager.FEATURE_WIFI_DIRECT)
        if (!hasWifiDirect) {
            return Status(State.UNSUPPORTED)
        }

        val p2pManager = appContext.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
            ?: return Status(State.UNSUPPORTED)
        @Suppress("UNUSED_VARIABLE")
        val unusedCheck = p2pManager

        val missingPermissions = permissionManager.missingRuntimePermissions(sdkInt)
        if (missingPermissions.isNotEmpty()) {
            return Status(
                state = State.PERMISSION_REQUIRED,
                missingPermissions = missingPermissions,
            )
        }

        return try {
            val wifiManager = appContext.getSystemService(Context.WIFI_SERVICE) as? WifiManager
            if (wifiManager == null) {
                Status(State.UNSUPPORTED)
            } else if (!wifiManager.isWifiEnabled) {
                Status(State.WIFI_DISABLED)
            } else {
                Status(State.READY)
            }
        } catch (_: SecurityException) {
            Status(State.PERMISSION_REQUIRED)
        }
    }
}
