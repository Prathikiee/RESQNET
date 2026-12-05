
package com.resqnet.app.mesh.permissions

import android.Manifest
import android.content.Context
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
@Config(sdk = [30])
class BlePermissionManagerTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private val manager: BlePermissionManager
        get() = BlePermissionManager(context)

    @Test
    fun api30_scanRequiresFineLocation() {
        val permissions = manager.requiredRuntimePermissions(
            setOf(BlePermissionManager.Capability.SCAN)
        )

        assertEquals(
            listOf(Manifest.permission.ACCESS_FINE_LOCATION),
            permissions
        )
    }

    @Test
    fun api30_connectAndAdvertiseRequireNoRuntimePermissions() {
        val permissions = manager.requiredRuntimePermissions(
            setOf(
                BlePermissionManager.Capability.CONNECT,
                BlePermissionManager.Capability.ADVERTISE
            )
        )

        assertTrue(permissions.isEmpty())
    }

    @Test
    fun api30_scanPermissionIsDetectedAsMissingUntilGranted() {
        val missing = manager.missingRuntimePermissions(
            setOf(BlePermissionManager.Capability.SCAN)
        )

        assertEquals(
            listOf(Manifest.permission.ACCESS_FINE_LOCATION),
            missing
        )

        shadowOf(context as android.app.Application).grantPermissions(
            Manifest.permission.ACCESS_FINE_LOCATION
        )

        assertTrue(
            manager.hasRequiredPermissions(
                setOf(BlePermissionManager.Capability.SCAN)
            )
        )
    }

    @Test
    @Config(sdk = [35])
    fun api35_scanConnectAndAdvertiseHaveSeparatePermissions() {
        val permissions = manager.requiredRuntimePermissions(
            setOf(
                BlePermissionManager.Capability.SCAN,
                BlePermissionManager.Capability.CONNECT,
                BlePermissionManager.Capability.ADVERTISE
            )
        )

        assertEquals(
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT,
                Manifest.permission.BLUETOOTH_ADVERTISE
            ),
            permissions
        )
    }

    @Test
    @Config(sdk = [35])
    fun api35_scanOnlyDoesNotRequestConnectOrAdvertise() {
        val permissions = manager.requiredRuntimePermissions(
            setOf(BlePermissionManager.Capability.SCAN)
        )

        assertEquals(
            listOf(Manifest.permission.BLUETOOTH_SCAN),
            permissions
        )
    }

    @Test
    @Config(sdk = [35])
    fun api35_missingPermissionsReportsOnlyMissingPermissions() {
        val capabilities = setOf(
            BlePermissionManager.Capability.SCAN,
            BlePermissionManager.Capability.CONNECT
        )

        assertEquals(
            listOf(
                Manifest.permission.BLUETOOTH_SCAN,
                Manifest.permission.BLUETOOTH_CONNECT
            ),
            manager.missingRuntimePermissions(capabilities)
        )

        shadowOf(context as android.app.Application).grantPermissions(
            Manifest.permission.BLUETOOTH_SCAN
        )

        assertEquals(
            listOf(Manifest.permission.BLUETOOTH_CONNECT),
            manager.missingRuntimePermissions(capabilities)
        )

        shadowOf(context as android.app.Application).grantPermissions(
            Manifest.permission.BLUETOOTH_CONNECT
        )

        assertTrue(manager.hasRequiredPermissions(capabilities))
    }

    @Test
    @Config(sdk = [35])
    fun api35_emptyCapabilitiesRequireNoPermissions() {
        assertTrue(manager.requiredRuntimePermissions(emptySet()).isEmpty())
        assertTrue(manager.hasRequiredPermissions(emptySet()))
        assertFalse(
            manager.missingRuntimePermissions(emptySet()).isNotEmpty()
        )
    }
}
