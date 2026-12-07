package com.resqnet.app.mesh

import android.bluetooth.le.ScanSettings
import android.os.Build
import com.resqnet.app.mesh.advertiser.BleAdvertiser
import com.resqnet.app.mesh.gatt.BleGattIncomingReceiver
import com.resqnet.app.mesh.gatt.OutboundMeshTransferResult
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.permissions.EnabledTransports
import com.resqnet.app.mesh.permissions.MeshPermissionPolicy
import com.resqnet.app.mesh.scanner.BlePeer
import com.resqnet.app.mesh.scanner.BleScanner
import com.resqnet.app.mesh.wifidirect.WifiDirectConnectionInfo
import com.resqnet.app.mesh.wifidirect.WifiDirectConnectionManager
import com.resqnet.app.mesh.wifidirect.WifiDirectDiscoveryManager
import com.resqnet.app.mesh.wifidirect.WifiDirectNodeHost
import com.resqnet.app.mesh.wifidirect.WifiDirectPeer
import com.resqnet.app.mesh.wifidirect.WifiDirectSocketReceiver
import com.resqnet.app.mesh.wifidirect.WifiDirectTransferResult
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch

/**
 * Coordinates both RESQNET mesh transports ([BleMeshNodeHost] and [WifiDirectNodeHost]) against
 * the shared DTN engine lifecycle.
 *
 * Ensures startup recovery (`TRANSMITTING` -> `QUEUED_OFFLINE`) finishes before outbound flushes,
 * enforces enabled-transport runtime permission gating before starting each transport, suspends
 * transports whose permissions are revoked, and cross-triggers forwarding when newly queued SOS
 * bundles or verified relay packets arrive.
 */
class MeshTransportCoordinator(
    val bleHost: BleMeshNodeHost,
    val wifiDirectHost: WifiDirectNodeHost,
    private val coroutineScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    private val awaitStartupRecovery: suspend () -> Unit = {},
    private val safeLogger: (String) -> Unit = {},
    val permissionPolicy: MeshPermissionPolicy? = null,
) {
    data class StartReport(
        val bleReport: BleMeshNodeHost.StartReport,
        val wifiDirectReport: WifiDirectNodeHost.StartReport,
        val enabledTransports: EnabledTransports = EnabledTransports(),
        val bleBlockedByPermission: Boolean = bleReport.gattResult is BleGattIncomingReceiver.StartResult.PermissionRequired ||
            bleReport.advertiserResult is BleAdvertiser.StartResult.PermissionRequired ||
            bleReport.scannerResult is BleScanner.StartResult.PermissionRequired,
        val wifiDirectBlockedByPermission: Boolean =
            wifiDirectReport.connectionMonitorResult is WifiDirectConnectionManager.StartResult.PermissionRequired ||
                wifiDirectReport.discoveryResult is WifiDirectDiscoveryManager.StartResult.PermissionRequired,
    ) {
        val anyTransportAccepted: Boolean
            get() = bleReport.allAccepted || wifiDirectReport.allAccepted
    }

    data class StatusSnapshot(
        val bleRunning: Boolean,
        val wifiDirectRunning: Boolean,
        val bleActivePeerCount: Int,
        val wifiDirectActivePeerCount: Int,
        val wifiDirectListeningPort: Int?,
        val wifiDirectConnectionState: WifiDirectConnectionManager.ConnectionState,
        val enabledTransports: EnabledTransports = EnabledTransports(),
        val sessionActive: Boolean = false,
        val bleStarting: Boolean = false,
    )

    interface Listener {
        fun onEnvelopeIngested(transport: String, outcome: MeshIngressOutcome) {}
        fun onBleTransferCompleted(peer: BlePeer, result: OutboundMeshTransferResult) {}
        fun onWifiDirectTransferCompleted(result: WifiDirectTransferResult) {}
        fun onTransportSuspended(transport: String, missingPermissions: List<String>) {}
        fun onStatusChanged(snapshot: StatusSnapshot) {}
    }

    private val lock = Any()
    private var activeListener: Listener? = null
    private var isSessionActive: Boolean = false
    private var activeBleScanMode: Int = ScanSettings.SCAN_MODE_LOW_LATENCY
    private var activeSdkInt: Int = Build.VERSION.SDK_INT
    private var desiredEnabledTransports: EnabledTransports = EnabledTransports()

    fun currentEnabledTransports(): EnabledTransports = synchronized(lock) {
        desiredEnabledTransports
    }

    fun isSessionActive(): Boolean = synchronized(lock) {
        isSessionActive
    }

    fun start(
        listener: Listener? = null,
        bleScanMode: Int = ScanSettings.SCAN_MODE_LOW_LATENCY,
        sdkInt: Int = Build.VERSION.SDK_INT,
        enabledTransports: EnabledTransports? = null,
        isPermissionGranted: ((String) -> Boolean)? = null,
    ): StartReport {
        val effectiveEnabled: EnabledTransports
        synchronized(lock) {
            effectiveEnabled = enabledTransports ?: desiredEnabledTransports
            desiredEnabledTransports = effectiveEnabled
            activeBleScanMode = bleScanMode
            activeSdkInt = sdkInt
            activeListener = listener
        }

        val bleMissing = if (effectiveEnabled.bleEnabled) missingBlePermissions(sdkInt, isPermissionGranted) else emptyList()
        val wfdMissing = if (effectiveEnabled.wifiDirectEnabled) missingWifiDirectPermissions(sdkInt, isPermissionGranted) else emptyList()
        val anyEnabledAndPermitted = (effectiveEnabled.bleEnabled && bleMissing.isEmpty()) ||
            (effectiveEnabled.wifiDirectEnabled && wfdMissing.isEmpty())

        synchronized(lock) {
            isSessionActive = anyEnabledAndPermitted
        }

        val bleReport = startOrStopBleLockedSession(
            enabled = effectiveEnabled.bleEnabled,
            bleScanMode = bleScanMode,
            sdkInt = sdkInt,
            isPermissionGranted = isPermissionGranted,
            keepRunningIfAlreadyRunning = false,
        )
        val wifiDirectReport = startOrStopWifiDirectLockedSession(
            enabled = effectiveEnabled.wifiDirectEnabled,
            sdkInt = sdkInt,
            isPermissionGranted = isPermissionGranted,
            keepRunningIfAlreadyRunning = false,
        )

        val report = StartReport(
            bleReport = bleReport,
            wifiDirectReport = wifiDirectReport,
            enabledTransports = effectiveEnabled,
        )
        notifyStatusChanged()
        return report
    }

    /**
     * Re-evaluates permission and enable-state for both transports:
     * - Immediately stops any transport that has been disabled or had required permissions revoked.
     * - Starts any enabled and newly permitted transport if this coordinator session is active.
     * - Suspends the active coordinator session if zero enabled transports retain required permissions.
     * - Leaves already-running, still-permitted transports uninterrupted.
     */
    fun reconcilePermissions(
        enabledTransports: EnabledTransports = currentEnabledTransports(),
        sdkInt: Int = Build.VERSION.SDK_INT,
        isPermissionGranted: ((String) -> Boolean)? = null,
    ): StartReport? {
        val sessionRunning: Boolean
        val scanMode: Int
        synchronized(lock) {
            desiredEnabledTransports = enabledTransports
            activeSdkInt = sdkInt
            sessionRunning = isSessionActive
            scanMode = activeBleScanMode
        }

        if (!sessionRunning) {
            val missingBle = missingBlePermissions(sdkInt, isPermissionGranted)
            val missingWfd = missingWifiDirectPermissions(sdkInt, isPermissionGranted)
            if (!enabledTransports.bleEnabled || missingBle.isNotEmpty()) {
                suspendBleIfRunning(missingBle)
            }
            if (!enabledTransports.wifiDirectEnabled || missingWfd.isNotEmpty()) {
                suspendWifiDirectIfRunning(missingWfd)
            }
            notifyStatusChanged()
            return null
        }

        val bleReport = startOrStopBleLockedSession(
            enabled = enabledTransports.bleEnabled,
            bleScanMode = scanMode,
            sdkInt = sdkInt,
            isPermissionGranted = isPermissionGranted,
            keepRunningIfAlreadyRunning = true,
        )
        val wifiDirectReport = startOrStopWifiDirectLockedSession(
            enabled = enabledTransports.wifiDirectEnabled,
            sdkInt = sdkInt,
            isPermissionGranted = isPermissionGranted,
            keepRunningIfAlreadyRunning = true,
        )

        val bleMissing = if (enabledTransports.bleEnabled) missingBlePermissions(sdkInt, isPermissionGranted) else emptyList()
        val wfdMissing = if (enabledTransports.wifiDirectEnabled) missingWifiDirectPermissions(sdkInt, isPermissionGranted) else emptyList()
        val anyEnabledAndPermitted = (enabledTransports.bleEnabled && bleMissing.isEmpty()) ||
            (enabledTransports.wifiDirectEnabled && wfdMissing.isEmpty())
        if (!anyEnabledAndPermitted) {
            synchronized(lock) {
                isSessionActive = false
            }
        }

        val report = StartReport(
            bleReport = bleReport,
            wifiDirectReport = wifiDirectReport,
            enabledTransports = enabledTransports,
        )
        notifyStatusChanged()
        return report
    }

    fun setEnabledTransports(
        enabledTransports: EnabledTransports,
        sdkInt: Int = synchronized(lock) { activeSdkInt },
        isPermissionGranted: ((String) -> Boolean)? = null,
    ): StartReport? = reconcilePermissions(
        enabledTransports = enabledTransports,
        sdkInt = sdkInt,
        isPermissionGranted = isPermissionGranted,
    )

    private fun startOrStopBleLockedSession(
        enabled: Boolean,
        bleScanMode: Int,
        sdkInt: Int,
        isPermissionGranted: ((String) -> Boolean)?,
        keepRunningIfAlreadyRunning: Boolean,
    ): BleMeshNodeHost.StartReport {
        val missing = missingBlePermissions(sdkInt, isPermissionGranted)
        if (!enabled || missing.isNotEmpty()) {
            suspendBleIfRunning(missing)
            if (missing.isNotEmpty()) {
                safeLogger("event=BLE_PERMISSION_REQUIRED missing=${missing.joinToString(",")}")
            } else {
                safeLogger("event=BLE_DISABLED_BY_CONFIG")
            }
            return BleMeshNodeHost.StartReport(
                gattResult = BleGattIncomingReceiver.StartResult.PermissionRequired(missing),
                advertiserResult = null,
                scannerResult = null,
            )
        }
        if (keepRunningIfAlreadyRunning && (bleHost.isRunning() || bleHost.isStarting())) {
            val isStarting = bleHost.isStarting()
            return BleMeshNodeHost.StartReport(
                gattResult = if (bleHost.isRunning()) {
                    BleGattIncomingReceiver.StartResult.AlreadyRunning
                } else {
                    BleGattIncomingReceiver.StartResult.Starting
                },
                advertiserResult = when {
                    bleHost.advertiser.isAdvertising() -> BleAdvertiser.StartResult.AlreadyAdvertising
                    bleHost.advertiser.isStarting() -> BleAdvertiser.StartResult.Starting
                    else -> null
                },
                scannerResult = if (bleHost.scanner.isScanning()) {
                    BleScanner.StartResult.AlreadyScanning
                } else {
                    null
                },
                awaitingGattServiceRegistration = isStarting,
            )
        }
        return bleHost.start(
            listener = createBleListener(),
            scanMode = bleScanMode,
            sdkInt = sdkInt,
        )
    }

    private fun startOrStopWifiDirectLockedSession(
        enabled: Boolean,
        sdkInt: Int,
        isPermissionGranted: ((String) -> Boolean)?,
        keepRunningIfAlreadyRunning: Boolean,
    ): WifiDirectNodeHost.StartReport {
        val missing = missingWifiDirectPermissions(sdkInt, isPermissionGranted)
        if (!enabled || missing.isNotEmpty()) {
            suspendWifiDirectIfRunning(missing)
            if (missing.isNotEmpty()) {
                safeLogger("event=WFD_PERMISSION_REQUIRED missing=${missing.joinToString(",")}")
            } else {
                safeLogger("event=WFD_DISABLED_BY_CONFIG")
            }
            return WifiDirectNodeHost.StartReport(
                receiverResult = null,
                connectionMonitorResult = WifiDirectConnectionManager.StartResult.PermissionRequired(missing),
                discoveryResult = WifiDirectDiscoveryManager.StartResult.PermissionRequired(missing),
            )
        }
        if (keepRunningIfAlreadyRunning && wifiDirectHost.isRunning()) {
            return WifiDirectNodeHost.StartReport(
                receiverResult = WifiDirectSocketReceiver.StartResult.AlreadyRunning,
                connectionMonitorResult = WifiDirectConnectionManager.StartResult.AlreadyRunning,
                discoveryResult = WifiDirectDiscoveryManager.StartResult.AlreadyDiscovering,
            )
        }
        return wifiDirectHost.start(
            listener = createWifiDirectListener(),
            sdkInt = sdkInt,
        )
    }

    private fun missingBlePermissions(
        sdkInt: Int,
        isPermissionGranted: ((String) -> Boolean)?,
    ): List<String> {
        val policy = permissionPolicy ?: return emptyList()
        return policy.requiredBlePermissions(sdkInt).filterNot { permission ->
            isPermissionGranted?.invoke(permission) ?: policy.isManifestPermissionGranted(permission)
        }
    }

    private fun missingWifiDirectPermissions(
        sdkInt: Int,
        isPermissionGranted: ((String) -> Boolean)?,
    ): List<String> {
        val policy = permissionPolicy ?: return emptyList()
        return policy.requiredWifiDirectPermissions(sdkInt).filterNot { permission ->
            isPermissionGranted?.invoke(permission) ?: policy.isManifestPermissionGranted(permission)
        }
    }

    private fun suspendBleIfRunning(missingPermissions: List<String>) {
        val wasRunning = bleHost.isRunning() || bleHost.isStarting()
        bleHost.stop()
        if (wasRunning) {
            safeLogger("event=BLE_SUSPENDED missing=${missingPermissions.joinToString(",")}")
            activeListener?.onTransportSuspended("BLE", missingPermissions)
        }
    }

    private fun suspendWifiDirectIfRunning(missingPermissions: List<String>) {
        val wasRunning = wifiDirectHost.isRunning()
        wifiDirectHost.stop()
        if (wasRunning) {
            safeLogger("event=WFD_SUSPENDED missing=${missingPermissions.joinToString(",")}")
            activeListener?.onTransportSuspended("WIFI_DIRECT", missingPermissions)
        }
    }

    private fun createBleListener(): BleMeshNodeHost.Listener = object : BleMeshNodeHost.Listener {
        override fun onGattServerStarted() {
            safeLogger("event=BLE_GATT_SERVER_STARTED")
            notifyStatusChanged()
        }

        override fun onGattServerFailed(errorCode: Int) {
            safeLogger("event=BLE_GATT_SERVER_FAILED code=$errorCode")
            notifyStatusChanged()
        }

        override fun onAdvertisingStarted() {
            safeLogger("event=BLE_ADVERTISING_STARTED")
            notifyStatusChanged()
        }

        override fun onAdvertisingFailed(errorCode: Int) {
            safeLogger("event=BLE_ADVERTISING_FAILED code=$errorCode")
            notifyStatusChanged()
        }

        override fun onPeerUpdated(peer: BlePeer) {
            notifyStatusChanged()
        }

        override fun onScanFailed(errorCode: Int) {
            safeLogger("event=BLE_SCAN_FAILED code=$errorCode")
            notifyStatusChanged()
        }

        override fun onEnvelopeIngested(outcome: MeshIngressOutcome) {
            activeListener?.onEnvelopeIngested("BLE", outcome)
            if (outcome is MeshIngressOutcome.Enqueued) {
                triggerOutboundSync(forceResetCooldown = false)
            }
        }

        override fun onOutboundTransferCompleted(
            peer: BlePeer,
            result: OutboundMeshTransferResult,
        ) {
            activeListener?.onBleTransferCompleted(peer, result)
        }

        override fun onAdapterStateChanged(bluetoothEnabled: Boolean) {
            safeLogger("event=BLE_ADAPTER_STATE enabled=$bluetoothEnabled")
            notifyStatusChanged()
        }
    }

    private fun createWifiDirectListener(): WifiDirectNodeHost.Listener = object : WifiDirectNodeHost.Listener {
        override fun onReceiverStarted(boundPort: Int) {
            safeLogger("event=WFD_RECEIVER_STARTED port=$boundPort")
            notifyStatusChanged()
        }

        override fun onReceiverFailed(cause: Exception) {
            safeLogger("event=WFD_RECEIVER_FAILED error=${cause.javaClass.simpleName}")
            notifyStatusChanged()
        }

        override fun onDiscoveryStarted() {
            safeLogger("event=WFD_DISCOVERY_STARTED")
            notifyStatusChanged()
        }

        override fun onDiscoveryFailed(reasonCode: Int) {
            safeLogger("event=WFD_DISCOVERY_FAILED code=$reasonCode")
            notifyStatusChanged()
        }

        override fun onPeerUpdated(peer: WifiDirectPeer) {
            notifyStatusChanged()
        }

        override fun onConnected(connectionInfo: WifiDirectConnectionInfo) {
            safeLogger("event=WFD_CONNECTED role=${connectionInfo.role}")
            notifyStatusChanged()
        }

        override fun onConnectionFailed(reasonCode: Int) {
            safeLogger("event=WFD_CONNECTION_FAILED code=$reasonCode")
            notifyStatusChanged()
        }

        override fun onDisconnected() {
            safeLogger("event=WFD_DISCONNECTED")
            notifyStatusChanged()
        }

        override fun onEnvelopeIngested(outcome: MeshIngressOutcome) {
            activeListener?.onEnvelopeIngested("WIFI_DIRECT", outcome)
            if (outcome is MeshIngressOutcome.Enqueued) {
                triggerOutboundSync(forceResetCooldown = false)
            }
        }

        override fun onOutboundTransferCompleted(result: WifiDirectTransferResult) {
            activeListener?.onWifiDirectTransferCompleted(result)
        }

        override fun onP2pStateChanged(enabled: Boolean) {
            safeLogger("event=WFD_STATE_CHANGED enabled=$enabled")
            notifyStatusChanged()
        }
    }

    fun triggerOutboundSync(forceResetCooldown: Boolean = true) {
        coroutineScope.launch {
            try {
                awaitStartupRecovery()
                bleHost.triggerOutboundSync(forceResetCooldown = forceResetCooldown)
                wifiDirectHost.triggerOutboundSync()
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: Exception) {
            }
        }
    }

    fun statusSnapshot(): StatusSnapshot = StatusSnapshot(
        bleRunning = bleHost.isRunning(),
        wifiDirectRunning = wifiDirectHost.isRunning(),
        bleActivePeerCount = bleHost.activePeersSnapshot().size,
        wifiDirectActivePeerCount = wifiDirectHost.activePeersSnapshot().size,
        wifiDirectListeningPort = wifiDirectHost.socketReceiver.boundPort(),
        wifiDirectConnectionState = wifiDirectHost.connectionManager.connectionState(),
        enabledTransports = currentEnabledTransports(),
        sessionActive = isSessionActive(),
        bleStarting = bleHost.isStarting(),
    )

    fun stop() {
        synchronized(lock) {
            isSessionActive = false
            activeListener = null
        }
        bleHost.stop()
        wifiDirectHost.stop()
    }

    private fun notifyStatusChanged() {
        activeListener?.onStatusChanged(statusSnapshot())
    }
}
