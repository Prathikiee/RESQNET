package com.resqnet.app.ui.mesh

import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import com.resqnet.app.mesh.MeshTransportCoordinator
import com.resqnet.app.mesh.permissions.EnabledTransports
import com.resqnet.app.mesh.permissions.MeshPermissionPolicy
import com.resqnet.app.mesh.permissions.MeshPermissionsSnapshot
import com.resqnet.app.mesh.permissions.TransportPermissionState
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow

data class MeshPermissionUiState(
    val enabledTransports: EnabledTransports = EnabledTransports(),
    val sdkInt: Int = Build.VERSION.SDK_INT,
    val blePermissionState: TransportPermissionState = TransportPermissionState.NOT_REQUESTED,
    val wifiDirectPermissionState: TransportPermissionState = TransportPermissionState.NOT_REQUESTED,
    val requiredPermissionsForEnabledTransports: List<String> = emptyList(),
    val missingPermissionsToRequest: List<String> = emptyList(),
    val requestablePermissions: List<String> = emptyList(),
    val bleMissingPermissions: List<String> = emptyList(),
    val wifiDirectMissingPermissions: List<String> = emptyList(),
    val permanentlyDeniedPermissions: List<String> = emptyList(),
    val bleRunning: Boolean = false,
    val wifiDirectRunning: Boolean = false,
    val coordinatorSessionActive: Boolean = false,
    val canRequestViaDialog: Boolean = false,
    val shouldShowOpenSettings: Boolean = false,
    val lastSuspendedTransport: String? = null,
    val lastSuspensionMissingPermissions: List<String> = emptyList(),
)

/**
 * Coordinates user-initiated runtime permission requests, permanent denial detection, transport
 * enablement toggles, permission-gated [MeshTransportCoordinator] startup, and runtime
 * permission revocation handling.
 */
class MeshPermissionController(
    context: Context,
    private val coordinatorProvider: () -> MeshTransportCoordinator?,
    private val permissionPolicy: MeshPermissionPolicy = MeshPermissionPolicy(context),
    private val sdkIntProvider: () -> Int = { Build.VERSION.SDK_INT },
    private val isPermissionGrantedOverride: ((String) -> Boolean)? = null,
    private val bleScanMode: Int = ScanSettings.SCAN_MODE_LOW_POWER,
) {
    constructor(
        context: Context,
        coordinator: MeshTransportCoordinator?,
        permissionPolicy: MeshPermissionPolicy = MeshPermissionPolicy(context),
        sdkIntProvider: () -> Int = { Build.VERSION.SDK_INT },
        isPermissionGrantedOverride: ((String) -> Boolean)? = null,
        bleScanMode: Int = ScanSettings.SCAN_MODE_LOW_POWER,
    ) : this(
        context = context,
        coordinatorProvider = { coordinator },
        permissionPolicy = permissionPolicy,
        sdkIntProvider = sdkIntProvider,
        isPermissionGrantedOverride = isPermissionGrantedOverride,
        bleScanMode = bleScanMode,
    )

    private val lock = Any()
    private val requestedPermissions = LinkedHashSet<String>()
    private val revokedPermissions = LinkedHashSet<String>()
    private var previouslyGrantedPermissions = emptySet<String>()
    private var enabledTransports = EnabledTransports()
    private var lifecycleActive = false
    private var lastSuspendedTransport: String? = null
    private var lastSuspensionMissing: List<String> = emptyList()

    private val coordinatorListener = object : MeshTransportCoordinator.Listener {
        override fun onTransportSuspended(transport: String, missingPermissions: List<String>) {
            synchronized(lock) {
                lastSuspendedTransport = transport
                lastSuspensionMissing = missingPermissions
            }
            refreshUiState(shouldShowRationale = { false })
        }

        override fun onStatusChanged(snapshot: MeshTransportCoordinator.StatusSnapshot) {
            refreshUiState(shouldShowRationale = { false })
        }
    }

    private val _uiState = MutableStateFlow(buildUiState(shouldShowRationale = { false }))
    val uiState: StateFlow<MeshPermissionUiState> = _uiState.asStateFlow()

    fun setBleEnabled(
        enabled: Boolean,
        shouldShowRationale: (String) -> Boolean = { false },
    ) {
        updateEnabledTransports(
            updated = synchronized(lock) { enabledTransports.copy(bleEnabled = enabled) },
            shouldShowRationale = shouldShowRationale,
        )
    }

    fun setWifiDirectEnabled(
        enabled: Boolean,
        shouldShowRationale: (String) -> Boolean = { false },
    ) {
        updateEnabledTransports(
            updated = synchronized(lock) { enabledTransports.copy(wifiDirectEnabled = enabled) },
            shouldShowRationale = shouldShowRationale,
        )
    }

    fun updateEnabledTransports(
        updated: EnabledTransports,
        shouldShowRationale: (String) -> Boolean = { false },
    ) {
        synchronized(lock) {
            enabledTransports = updated
        }
        val snapshot = evaluateSnapshot(shouldShowRationale)
        reconcileCoordinatorWithPermissions(snapshot)
        refreshUiState(shouldShowRationale, snapshot)
    }

    /**
     * Returns only missing, still-requestable runtime permissions required by currently enabled
     * transports for a user-initiated OS permission prompt. Returns empty when permissions are
     * already granted or require Settings navigation.
     */
    fun prepareUserInitiatedPermissionRequest(
        shouldShowRationale: (String) -> Boolean = { false },
    ): List<String> {
        val currentSnapshot = evaluateSnapshot(shouldShowRationale)
        val permanentlyDenied = (currentSnapshot.ble.permanentlyDeniedPermissions +
            currentSnapshot.wifiDirect.permanentlyDeniedPermissions).toSet()
        val toRequest = currentSnapshot.missingPermissionsForEnabledTransports
            .filterNot { it in permanentlyDenied }
        if (toRequest.isNotEmpty()) {
            synchronized(lock) {
                requestedPermissions.addAll(toRequest)
            }
        }
        refreshUiState(shouldShowRationale)
        return toRequest
    }

    /**
     * Handles the callback from `ActivityResultContracts.RequestMultiplePermissions`.
     * Evaluates grants, partial grants, denials, and permanent denials (`!shouldShowRationale`),
     * then starts or reconciles permitted transports without crashing on partial/denied outcomes.
     */
    fun onPermissionsResult(
        grantResults: Map<String, Boolean>,
        shouldShowRationale: (String) -> Boolean = { false },
    ) {
        synchronized(lock) {
            grantResults.forEach { (permission, granted) ->
                if (granted) {
                    requestedPermissions.remove(permission)
                    revokedPermissions.remove(permission)
                } else {
                    requestedPermissions.add(permission)
                }
            }
        }
        val snapshot = evaluateSnapshot(shouldShowRationale)
        clearSuspensionIfResolved(snapshot)
        reconcileCoordinatorWithPermissions(snapshot)
        refreshUiState(shouldShowRationale)
    }

    /**
     * Evaluates runtime permission state during lifecycle startup (`onStart`).
     * Starts [MeshTransportCoordinator] ONLY if at least one enabled transport already has all
     * required permissions granted. Never triggers permission dialogs automatically.
     */
    fun onLifecycleStart(shouldShowRationale: (String) -> Boolean = { false }) {
        synchronized(lock) {
            lifecycleActive = true
        }
        syncWithCurrentPermissions(shouldShowRationale)
    }

    /**
     * Reconciles permissions on `onResume` so both out-of-band grants and runtime permission
     * revocations (from System Settings or one-time permissions) take immediate effect.
     */
    fun syncPermissionsOnResume(shouldShowRationale: (String) -> Boolean = { false }) {
        syncWithCurrentPermissions(shouldShowRationale)
    }

    fun onLifecycleStop() {
        synchronized(lock) {
            lifecycleActive = false
        }
        coordinatorProvider()?.stop()
        refreshUiState(shouldShowRationale = { false })
    }

    private fun syncWithCurrentPermissions(shouldShowRationale: (String) -> Boolean) {
        val sdkInt = sdkIntProvider()
        val isGranted = isPermissionGrantedOverride ?: { perm -> permissionPolicy.isManifestPermissionGranted(perm) }
        val currentGranted = permissionPolicy.requiredPermissions(
            enabledTransports = EnabledTransports(bleEnabled = true, wifiDirectEnabled = true),
            sdkInt = sdkInt,
        ).filter(isGranted).toSet()

        synchronized(lock) {
            val newlyRevoked = previouslyGrantedPermissions - currentGranted
            if (newlyRevoked.isNotEmpty()) {
                // Allow re-prompting once after an out-of-band Settings revocation rather than
                // treating revocation itself as permanent "Don't ask again" before dialog retry.
                requestedPermissions.removeAll(newlyRevoked)
                revokedPermissions.addAll(newlyRevoked)
            }
            revokedPermissions.removeAll(currentGranted)
            previouslyGrantedPermissions = currentGranted
        }

        val snapshot = evaluateSnapshot(shouldShowRationale)
        clearSuspensionIfResolved(snapshot)
        reconcileCoordinatorWithPermissions(snapshot)
        refreshUiState(shouldShowRationale)
    }

    private fun clearSuspensionIfResolved(snapshot: MeshPermissionsSnapshot) {
        synchronized(lock) {
            val resolved = when (lastSuspendedTransport) {
                "BLE" -> !snapshot.enabledTransports.bleEnabled || snapshot.ble.isGranted
                "WIFI_DIRECT" -> !snapshot.enabledTransports.wifiDirectEnabled || snapshot.wifiDirect.isGranted
                else -> false
            }
            if (resolved) {
                lastSuspendedTransport = null
                lastSuspensionMissing = emptyList()
            }
        }
    }

    private fun reconcileCoordinatorWithPermissions(snapshot: MeshPermissionsSnapshot) {
        val coordinator = coordinatorProvider() ?: return
        val sdkInt = snapshot.sdkInt
        val isGranted = isPermissionGrantedOverride ?: { perm -> permissionPolicy.isManifestPermissionGranted(perm) }
        val isActiveLifecycle = synchronized(lock) { lifecycleActive }

        if (isActiveLifecycle && snapshot.isAnyTransportPermitted) {
            if (!coordinator.isSessionActive()) {
                coordinator.start(
                    listener = coordinatorListener,
                    bleScanMode = bleScanMode,
                    sdkInt = sdkInt,
                    enabledTransports = snapshot.enabledTransports,
                    isPermissionGranted = isGranted,
                )
            } else {
                coordinator.reconcilePermissions(
                    enabledTransports = snapshot.enabledTransports,
                    sdkInt = sdkInt,
                    isPermissionGranted = isGranted,
                )
            }
        } else if (coordinator.isSessionActive() || coordinator.statusSnapshot().let { it.bleRunning || it.wifiDirectRunning }) {
            coordinator.reconcilePermissions(
                enabledTransports = snapshot.enabledTransports,
                sdkInt = sdkInt,
                isPermissionGranted = isGranted,
            )
            if (!snapshot.isAnyTransportPermitted) {
                coordinator.stop()
            }
        }
    }

    private fun evaluateSnapshot(shouldShowRationale: (String) -> Boolean): MeshPermissionsSnapshot {
        val sdkInt = sdkIntProvider()
        val (enabled, requestedSnapshot) = synchronized(lock) {
            enabledTransports to requestedPermissions.toSet()
        }
        val isGranted = isPermissionGrantedOverride ?: { perm -> permissionPolicy.isManifestPermissionGranted(perm) }
        return permissionPolicy.evaluate(
            enabledTransports = enabled,
            sdkInt = sdkInt,
            hasRequestedPermissions = requestedSnapshot,
            shouldShowRationale = shouldShowRationale,
            isPermissionGranted = isGranted,
        )
    }

    private fun refreshUiState(
        shouldShowRationale: (String) -> Boolean,
        snapshot: MeshPermissionsSnapshot = evaluateSnapshot(shouldShowRationale),
    ) {
        _uiState.value = buildUiState(shouldShowRationale, snapshot)
    }

    private fun buildUiState(
        shouldShowRationale: (String) -> Boolean,
        snapshot: MeshPermissionsSnapshot = evaluateSnapshot(shouldShowRationale),
    ): MeshPermissionUiState {
        val coordinatorSnapshot = coordinatorProvider()?.statusSnapshot()
        val permanentlyDenied = (snapshot.ble.permanentlyDeniedPermissions +
            snapshot.wifiDirect.permanentlyDeniedPermissions).distinct()
        val missing = snapshot.missingPermissionsForEnabledTransports
        val requestable = missing.filterNot { it in permanentlyDenied }
        val suspendedTransport = synchronized(lock) { lastSuspendedTransport }
        val suspendedMissing = synchronized(lock) { lastSuspensionMissing }

        val effectiveBleState = if (
            snapshot.enabledTransports.bleEnabled &&
            !snapshot.ble.isGranted &&
            synchronized(lock) { revokedPermissions.any { it in snapshot.ble.requiredPermissions } } &&
            snapshot.ble.state == TransportPermissionState.NOT_REQUESTED
        ) {
            TransportPermissionState.DENIED
        } else {
            snapshot.ble.state
        }

        val effectiveWifiDirectState = if (
            snapshot.enabledTransports.wifiDirectEnabled &&
            !snapshot.wifiDirect.isGranted &&
            synchronized(lock) { revokedPermissions.any { it in snapshot.wifiDirect.requiredPermissions } } &&
            snapshot.wifiDirect.state == TransportPermissionState.NOT_REQUESTED
        ) {
            TransportPermissionState.DENIED
        } else {
            snapshot.wifiDirect.state
        }

        return MeshPermissionUiState(
            enabledTransports = snapshot.enabledTransports,
            sdkInt = snapshot.sdkInt,
            blePermissionState = effectiveBleState,
            wifiDirectPermissionState = effectiveWifiDirectState,
            requiredPermissionsForEnabledTransports = snapshot.requiredPermissionsForEnabledTransports,
            missingPermissionsToRequest = missing,
            requestablePermissions = requestable,
            bleMissingPermissions = snapshot.ble.missingPermissions,
            wifiDirectMissingPermissions = snapshot.wifiDirect.missingPermissions,
            permanentlyDeniedPermissions = permanentlyDenied,
            bleRunning = coordinatorSnapshot?.bleRunning == true,
            wifiDirectRunning = coordinatorSnapshot?.wifiDirectRunning == true,
            coordinatorSessionActive = coordinatorSnapshot?.sessionActive == true,
            canRequestViaDialog = requestable.isNotEmpty(),
            shouldShowOpenSettings = permanentlyDenied.isNotEmpty(),
            lastSuspendedTransport = suspendedTransport,
            lastSuspensionMissingPermissions = suspendedMissing,
        )
    }
}
