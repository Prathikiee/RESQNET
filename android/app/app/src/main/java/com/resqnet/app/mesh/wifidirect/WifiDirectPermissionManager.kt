package com.resqnet.app.mesh.wifidirect

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat

/**
 * Runtime permission policy for RESQNET Wi-Fi Direct peer discovery and local socket transfer.
 *
 * - Android 13+ (API 33+): requires [Manifest.permission.NEARBY_WIFI_DEVICES].
 * - Android 8–12 (API 26–32): requires [Manifest.permission.ACCESS_FINE_LOCATION].
 */
class WifiDirectPermissionManager(
    context: Context,
) {
    private val appContext = context.applicationContext

    fun requiredRuntimePermissions(
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): List<String> = if (sdkInt >= Build.VERSION_CODES.TIRAMISU) {
        listOf(Manifest.permission.NEARBY_WIFI_DEVICES)
    } else {
        listOf(Manifest.permission.ACCESS_FINE_LOCATION)
    }

    fun missingRuntimePermissions(
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): List<String> = requiredRuntimePermissions(sdkInt).filter { permission ->
        ContextCompat.checkSelfPermission(
            appContext,
            permission,
        ) != PackageManager.PERMISSION_GRANTED
    }

    fun hasRequiredPermissions(
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): Boolean = missingRuntimePermissions(sdkInt).isEmpty()
}
