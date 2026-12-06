package com.resqnet.app.mesh.wifidirect

import android.Manifest
import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class WifiDirectPermissionAndAdapterTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    @Test
    fun permissionsDifferCleanlyBetweenApi30AndApi35() {
        val manager = WifiDirectPermissionManager(context)
        assertEquals(
            listOf(Manifest.permission.ACCESS_FINE_LOCATION),
            manager.requiredRuntimePermissions(sdkInt = 30),
        )
        assertEquals(
            listOf(Manifest.permission.NEARBY_WIFI_DEVICES),
            manager.requiredRuntimePermissions(sdkInt = 35),
        )
        assertFalse(manager.hasRequiredPermissions(sdkInt = 35))

        shadowOf(context as Application).grantPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        assertTrue(manager.hasRequiredPermissions(sdkInt = 35))
    }

    @Test
    fun adapterManagerEnforcesFeaturePermissionAndWifiEnabledChecks() {
        val adapterManager = WifiDirectAdapterManager(context)
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_WIFI_DIRECT, false)
        assertEquals(WifiDirectAdapterManager.State.UNSUPPORTED, adapterManager.getStatus(sdkInt = 35).state)

        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_WIFI_DIRECT, true)
        val permStatus = adapterManager.getStatus(sdkInt = 35)
        assertEquals(WifiDirectAdapterManager.State.PERMISSION_REQUIRED, permStatus.state)
        assertEquals(listOf(Manifest.permission.NEARBY_WIFI_DEVICES), permStatus.missingPermissions)

        shadowOf(context as Application).grantPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        @Suppress("DEPRECATION")
        wifiManager.setWifiEnabled(false)
        assertEquals(WifiDirectAdapterManager.State.WIFI_DISABLED, adapterManager.getStatus(sdkInt = 35).state)

        @Suppress("DEPRECATION")
        wifiManager.setWifiEnabled(true)
        assertEquals(WifiDirectAdapterManager.State.READY, adapterManager.getStatus(sdkInt = 35).state)
    }
}
