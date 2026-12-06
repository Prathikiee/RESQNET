package com.resqnet.app.mesh.permissions

import android.Manifest
import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import androidx.core.content.ContextCompat
import com.resqnet.app.mesh.wifidirect.WifiDirectPermissionManager

/**
 * Selects which mesh transports are enabled by policy/user choice so runtime
 * permission requests ask strictly for permissions needed by active transports.
 */
data class EnabledTransports(
    val bleEnabled: Boolean = true,
    val wifiDirectEnabled: Boolean = true,
) {
    val anyEnabled: Boolean
        get() = bleEnabled || wifiDirectEnabled
}

enum class TransportPermissionState {
    NOT_REQUESTED,
    GRANTED,
    PARTIALLY_GRANTED,
    DENIED,
    PERMANENTLY_DENIED,
    DISABLED,
}

data class TransportPermissionReport(
    val state: TransportPermissionState,
    val requiredPermissions: List<String>,
    val grantedPermissions: List<String>,
    val missingPermissions: List<String>,
    val permanentlyDeniedPermissions: List<String>,
) {
    val isGranted: Boolean
        get() = state == TransportPermissionState.GRANTED

    val isPartiallyGranted: Boolean
        get() = grantedPermissions.isNotEmpty() && missingPermissions.isNotEmpty()
}

data class MeshPermissionsSnapshot(
    val enabledTransports: EnabledTransports,
    val sdkInt: Int,
    val ble: TransportPermissionReport,
    val wifiDirect: TransportPermissionReport,
    val requiredPermissionsForEnabledTransports: List<String>,
    val missingPermissionsForEnabledTransports: List<String>,
) {
    val hasAnyPermanentlyDeniedRequiredPermission: Boolean
        get() = ble.state == TransportPermissionState.PERMANENTLY_DENIED ||
            wifiDirect.state == TransportPermissionState.PERMANENTLY_DENIED

    val isAnyTransportPermitted: Boolean
        get() = (enabledTransports.bleEnabled && ble.isGranted) ||
            (enabledTransports.wifiDirectEnabled && wifiDirect.isGranted)

    val areAllEnabledTransportsPermitted: Boolean
        get() = (!enabledTransports.bleEnabled || ble.isGranted) &&
            (!enabledTransports.wifiDirectEnabled || wifiDirect.isGranted)
}

/**
 * Unified runtime permission policy for RESQNET's BLE Mesh and Wi-Fi Direct transports.
 *
 * API-level rules:
 * - BLE:
 *   - API 31+ (`S`): `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`, `BLUETOOTH_ADVERTISE`
 *   - API 26-30: `ACCESS_FINE_LOCATION` (for BLE scanning)
 * - Wi-Fi Direct:
 *   - API 33+ (`TIRAMISU`): `NEARBY_WIFI_DEVICES` (`neverForLocation` declared in manifest), plus
 *     `ACCESS_FINE_LOCATION` only when [wifiDirectRequiresLocationForDiscoveryOnApi33Plus] is true
 *   - API 26-32: `ACCESS_FINE_LOCATION`
 */
class MeshPermissionPolicy(
    context: Context,
    private val blePermissionManager: BlePermissionManager = BlePermissionManager(context),
    private val wifiDirectPermissionManager: WifiDirectPermissionManager = WifiDirectPermissionManager(context),
    private val wifiDirectRequiresLocationForDiscoveryOnApi33Plus: Boolean = false,
) {
    private val appContext = context.applicationContext

    fun requiredBlePermissions(sdkInt: Int = Build.VERSION.SDK_INT): List<String> =
        blePermissionManager.requiredRuntimePermissions(ALL_BLE_CAPABILITIES, sdkInt)

    fun requiredWifiDirectPermissions(sdkInt: Int = Build.VERSION.SDK_INT): List<String> {
        val base = wifiDirectPermissionManager.requiredRuntimePermissions(sdkInt)
        if (sdkInt >= Build.VERSION_CODES.TIRAMISU && wifiDirectRequiresLocationForDiscoveryOnApi33Plus) {
            return (base + Manifest.permission.ACCESS_FINE_LOCATION).distinct()
        }
        return base
    }

    fun requiredPermissions(
        enabledTransports: EnabledTransports = EnabledTransports(),
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): List<String> = buildList {
        if (enabledTransports.bleEnabled) {
            addAll(requiredBlePermissions(sdkInt))
        }
        if (enabledTransports.wifiDirectEnabled) {
            addAll(requiredWifiDirectPermissions(sdkInt))
        }
    }.distinct()

    fun missingPermissions(
        enabledTransports: EnabledTransports = EnabledTransports(),
        sdkInt: Int = Build.VERSION.SDK_INT,
        isPermissionGranted: (String) -> Boolean = ::isManifestPermissionGranted,
    ): List<String> = requiredPermissions(enabledTransports, sdkInt).filterNot(isPermissionGranted)

    fun hasBlePermissions(
        sdkInt: Int = Build.VERSION.SDK_INT,
        isPermissionGranted: (String) -> Boolean = ::isManifestPermissionGranted,
    ): Boolean = requiredBlePermissions(sdkInt).all(isPermissionGranted)

    fun hasWifiDirectPermissions(
        sdkInt: Int = Build.VERSION.SDK_INT,
        isPermissionGranted: (String) -> Boolean = ::isManifestPermissionGranted,
    ): Boolean = requiredWifiDirectPermissions(sdkInt).all(isPermissionGranted)

    fun evaluate(
        enabledTransports: EnabledTransports = EnabledTransports(),
        sdkInt: Int = Build.VERSION.SDK_INT,
        hasRequestedPermissions: Set<String> = emptySet(),
        shouldShowRationale: (String) -> Boolean = { false },
        isPermissionGranted: (String) -> Boolean = ::isManifestPermissionGranted,
    ): MeshPermissionsSnapshot {
        val bleReport = evaluateTransport(
            enabled = enabledTransports.bleEnabled,
            required = requiredBlePermissions(sdkInt),
            hasRequestedPermissions = hasRequestedPermissions,
            shouldShowRationale = shouldShowRationale,
            isPermissionGranted = isPermissionGranted,
        )
        val wifiDirectReport = evaluateTransport(
            enabled = enabledTransports.wifiDirectEnabled,
            required = requiredWifiDirectPermissions(sdkInt),
            hasRequestedPermissions = hasRequestedPermissions,
            shouldShowRationale = shouldShowRationale,
            isPermissionGranted = isPermissionGranted,
        )
        val required = requiredPermissions(enabledTransports, sdkInt)
        val missing = required.filterNot(isPermissionGranted)

        return MeshPermissionsSnapshot(
            enabledTransports = enabledTransports,
            sdkInt = sdkInt,
            ble = bleReport,
            wifiDirect = wifiDirectReport,
            requiredPermissionsForEnabledTransports = required,
            missingPermissionsForEnabledTransports = missing,
        )
    }

    private fun evaluateTransport(
        enabled: Boolean,
        required: List<String>,
        hasRequestedPermissions: Set<String>,
        shouldShowRationale: (String) -> Boolean,
        isPermissionGranted: (String) -> Boolean,
    ): TransportPermissionReport {
        if (!enabled) {
            return TransportPermissionReport(
                state = TransportPermissionState.DISABLED,
                requiredPermissions = emptyList(),
                grantedPermissions = emptyList(),
                missingPermissions = emptyList(),
                permanentlyDeniedPermissions = emptyList(),
            )
        }

        val granted = required.filter(isPermissionGranted)
        val missing = required.filterNot(isPermissionGranted)
        val requestedForTransport = required.any { it in hasRequestedPermissions }
        val permanentlyDenied = if (requestedForTransport) {
            missing.filter { permission ->
                permission in hasRequestedPermissions && !shouldShowRationale(permission)
            }
        } else {
            emptyList()
        }

        val state = when {
            missing.isEmpty() -> TransportPermissionState.GRANTED
            permanentlyDenied.isNotEmpty() -> TransportPermissionState.PERMANENTLY_DENIED
            !requestedForTransport && granted.isEmpty() -> TransportPermissionState.NOT_REQUESTED
            granted.isNotEmpty() -> TransportPermissionState.PARTIALLY_GRANTED
            else -> TransportPermissionState.DENIED
        }

        return TransportPermissionReport(
            state = state,
            requiredPermissions = required,
            grantedPermissions = granted,
            missingPermissions = missing,
            permanentlyDeniedPermissions = permanentlyDenied,
        )
    }

    fun isManifestPermissionGranted(permission: String): Boolean =
        ContextCompat.checkSelfPermission(appContext, permission) == PackageManager.PERMISSION_GRANTED

    companion object {
        val ALL_BLE_CAPABILITIES: Set<BlePermissionManager.Capability> = setOf(
            BlePermissionManager.Capability.SCAN,
            BlePermissionManager.Capability.CONNECT,
            BlePermissionManager.Capability.ADVERTISE,
        )
    }
}
