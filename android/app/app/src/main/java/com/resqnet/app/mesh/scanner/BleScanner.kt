
package com.resqnet.app.mesh.scanner

import android.util.Log
import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothManager
import android.bluetooth.le.BluetoothLeScanner
import android.bluetooth.le.ScanCallback
import android.bluetooth.le.ScanFilter
import android.bluetooth.le.ScanResult
import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import android.os.SystemClock
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.permissions.BlePermissionManager
import java.util.UUID

/**
 * Represents a discovered RESQNET peer.
 *
 * peerId is a temporary identifier generated locally.
 * Bluetooth MAC addresses are never exposed through this model.
 */
class BlePeer internal constructor(
    val peerId: String,
    val rssi: Int,
    val lastSeenElapsedRealtimeNanos: Long,
    internal val bluetoothDevice: BluetoothDevice,
)

/**
 * Abstraction around Android BLE scanning.
 * Allows scanner lifecycle behavior to be tested independently.
 */
internal interface BleScanController {

    interface Callback {
        fun onDeviceFound(
            device: BluetoothDevice,
            rssi: Int,
            timestampNanos: Long,
        )

        fun onScanFailed(errorCode: Int)
    }

    fun start(
        serviceUuid: UUID,
        scanMode: Int,
        callback: Callback,
    )

    fun stop(callback: Callback)
}

internal class BleScannerUnavailableException :
    Exception("Bluetooth LE scanner is unavailable")

/**
 * Android implementation of the BLE scan controller.
 */
internal class AndroidBleScanController(
    context: Context,
) : BleScanController {

    private val appContext = context.applicationContext
    private val lock = Any()

    private data class ActiveScan(
        val scanner: BluetoothLeScanner,
        val platformCallback: ScanCallback,
        val callback: BleScanController.Callback,
    )

    private var activeScan: ActiveScan? = null

    override fun start(
        serviceUuid: UUID,
        scanMode: Int,
        callback: BleScanController.Callback,
    ) {
        val bluetoothManager =
            appContext.getSystemService(BluetoothManager::class.java)

        val scanner = bluetoothManager?.adapter?.bluetoothLeScanner
            ?: throw BleScannerUnavailableException()

        val filter = ScanFilter.Builder()
            .setServiceUuid(ParcelUuid(serviceUuid))
            .build()

        val settings = ScanSettings.Builder()
            .setScanMode(scanMode)
            .setReportDelay(0)
            .build()

        val platformCallback = object : ScanCallback() {

            override fun onScanResult(
                callbackType: Int,
                result: ScanResult,
            ) {
                callback.onDeviceFound(
                    result.device,
                    result.rssi,
                    result.timestampNanos,
                )
            }

            override fun onBatchScanResults(
                results: MutableList<ScanResult>,
            ) {
                results.forEach { result ->
                    callback.onDeviceFound(
                        result.device,
                        result.rssi,
                        result.timestampNanos,
                    )
                }
            }

            override fun onScanFailed(errorCode: Int) {
                synchronized(lock) {
                    if (activeScan?.callback === callback) {
                        activeScan = null
                    }
                }

                callback.onScanFailed(errorCode)
            }
        }

        synchronized(lock) {
            check(activeScan == null) {
                "A BLE scan is already active"
            }

            activeScan = ActiveScan(
                scanner = scanner,
                platformCallback = platformCallback,
                callback = callback,
            )

            try {
                scanner.startScan(
                    listOf(filter),
                    settings,
                    platformCallback,
                )
            } catch (exception: Exception) {
                activeScan = null
                throw exception
            }
        }
    }

    override fun stop(callback: BleScanController.Callback) {
        val scan = synchronized(lock) {
            val current = activeScan

            if (current?.callback !== callback) {
                null
            } else {
                activeScan = null
                current
            }
        } ?: return

        scan.scanner.stopScan(scan.platformCallback)
    }
}

/**
 * BLE discovery component.
 *
 * Responsibilities:
 * - Discover devices advertising the RESQNET service UUID.
 * - Track multiple peers.
 * - Deduplicate peers within a scanning session.
 * - Report RSSI updates.
 * - Manage scanning lifecycle.
 *
 * GATT connections are deliberately outside this class.
 */
class BleScanner internal constructor(
    context: Context,
    private val serviceUuid: UUID,
    private val adapterManager: BleAdapterManager,
    private val scanController: BleScanController,
) {

    constructor(
        context: Context,
        serviceUuid: UUID,
        adapterManager: BleAdapterManager = BleAdapterManager(context),
    ) : this(
        context,
        serviceUuid,
        adapterManager,
        AndroidBleScanController(context),
    )

    interface Listener {
        fun onPeerUpdated(peer: BlePeer)
        fun onScanFailed(errorCode: Int)
    }

    sealed class StartResult {
        object Started : StartResult()
        object AlreadyScanning : StartResult()
        object Unsupported : StartResult()
        object BluetoothDisabled : StartResult()
        object ScannerUnavailable : StartResult()

        data class PermissionRequired(
            val missingPermissions: List<String>,
        ) : StartResult()

        data class Failed(
            val cause: Exception,
        ) : StartResult()
    }

    private data class ScanSession(
        val id: Long,
        val listener: Listener,
        val callback: BleScanController.Callback,
        val peerIdsByAddress: MutableMap<String, String> = mutableMapOf(),
    )

    private val lock = Any()
    private val operationLock = Any()

    private var nextSessionId = 1L
    private var activeSession: ScanSession? = null
    private val pausedPeerIdsByAddress: MutableMap<String, String> = mutableMapOf()

    fun isScanning(): Boolean =
        synchronized(lock) {
            activeSession != null
        }

    fun checkStartReadiness(
        scanMode: Int = ScanSettings.SCAN_MODE_BALANCED,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartResult? {
        if (
            scanMode != ScanSettings.SCAN_MODE_LOW_POWER &&
            scanMode != ScanSettings.SCAN_MODE_BALANCED &&
            scanMode != ScanSettings.SCAN_MODE_LOW_LATENCY
        ) {
            return StartResult.Failed(
                IllegalArgumentException("Unsupported BLE scan mode")
            )
        }

        val status = adapterManager.getStatus(
            setOf(BlePermissionManager.Capability.SCAN),
            sdkInt = sdkInt,
        )

        return when (status.state) {
            BleAdapterManager.State.UNSUPPORTED -> StartResult.Unsupported
            BleAdapterManager.State.PERMISSION_REQUIRED ->
                StartResult.PermissionRequired(status.missingPermissions)
            BleAdapterManager.State.BLUETOOTH_DISABLED -> StartResult.BluetoothDisabled
            BleAdapterManager.State.READY -> null
        }
    }

    /**
     * Starts scanning using balanced power mode by default.
     */
    fun start(
        listener: Listener,
        scanMode: Int = ScanSettings.SCAN_MODE_BALANCED,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartResult = startInternal(
        listener = listener,
        scanMode = scanMode,
        sdkInt = sdkInt,
        preservePausedPeerIds = false,
    )

    internal fun resumeAfterTransfer(
        listener: Listener,
        scanMode: Int = ScanSettings.SCAN_MODE_BALANCED,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartResult = startInternal(
        listener = listener,
        scanMode = scanMode,
        sdkInt = sdkInt,
        preservePausedPeerIds = true,
    )

    private fun startInternal(
        listener: Listener,
        scanMode: Int,
        sdkInt: Int,
        preservePausedPeerIds: Boolean,
    ): StartResult = synchronized(operationLock) {

        if (isScanning()) {
            return@synchronized StartResult.AlreadyScanning
        }

        checkStartReadiness(scanMode = scanMode, sdkInt = sdkInt)?.let { return@synchronized it }

        lateinit var session: ScanSession

        val callback = object : BleScanController.Callback {

            override fun onDeviceFound(
                device: BluetoothDevice,
                rssi: Int,
                timestampNanos: Long,
            ) {
                Log.i("RESQNET_BLE", "PEER_FOUND rssi=$rssi")
                processResult(
                    sessionId = session.id,
                    device = device,
                    rssi = rssi,
                    timestampNanos = timestampNanos,
                )
            }

            override fun onScanFailed(errorCode: Int) {
                Log.e("RESQNET_BLE", "SCAN_FAILED code=$errorCode")
                handleScanFailure(session.id, errorCode)
            }
        }

        session = synchronized(lock) {
            val initialPeerIds = if (preservePausedPeerIds) {
                HashMap(pausedPeerIdsByAddress).also { pausedPeerIdsByAddress.clear() }
            } else {
                pausedPeerIdsByAddress.clear()
                mutableMapOf()
            }
            val newSession = ScanSession(
                id = nextSessionId++,
                listener = listener,
                callback = callback,
                peerIdsByAddress = initialPeerIds,
            )

            activeSession = newSession
            newSession
        }

        try {
            scanController.start(
                serviceUuid = serviceUuid,
                scanMode = scanMode,
                callback = callback,
            )

            Log.i("RESQNET_BLE", "SCAN_STARTED uuid=$serviceUuid")

            StartResult.Started

        } catch (_: SecurityException) {
            clearSession(session.id)
            StartResult.PermissionRequired(emptyList())

        } catch (_: BleScannerUnavailableException) {
            clearSession(session.id)
            StartResult.ScannerUnavailable

        } catch (exception: Exception) {
            clearSession(session.id)
            StartResult.Failed(exception)
        }
    }

    /**
     * Temporarily pauses scanning while keeping ephemeral peer-ID mappings intact for seamless
     * transfer backoff and cooldown continuity on [resumeAfterTransfer].
     */
    internal fun pauseForTransfer(): Boolean = synchronized(operationLock) {
        val session = synchronized(lock) {
            val current = activeSession ?: return@synchronized null
            pausedPeerIdsByAddress.clear()
            pausedPeerIdsByAddress.putAll(current.peerIdsByAddress)
            activeSession = null
            current
        } ?: return@synchronized false

        return@synchronized try {
            scanController.stop(session.callback)
            true
        } catch (_: SecurityException) {
            false
        } catch (_: IllegalStateException) {
            false
        }
    }

    /**
     * Stops the active BLE scan.
     */
    fun stop(): Boolean = synchronized(operationLock) {

        val session = synchronized(lock) {
            pausedPeerIdsByAddress.clear()
            val current = activeSession
            activeSession = null
            current
        } ?: return@synchronized false

        return@synchronized try {
            scanController.stop(session.callback)
            true
        } catch (_: SecurityException) {
            false
        } catch (_: IllegalStateException) {
            false
        }
    }

    private fun processResult(
        sessionId: Long,
        device: BluetoothDevice,
        rssi: Int,
        timestampNanos: Long,
    ) {
        val peer = try {
            synchronized(lock) {
                val session = activeSession

                if (session == null || session.id != sessionId) {
                    return
                }

                // The device address is used internally only.
                val address = device.address

                val peerId = session.peerIdsByAddress.getOrPut(address) {
                    UUID.randomUUID().toString()
                }

                BlePeer(
                    peerId = peerId,
                    rssi = rssi,
                    lastSeenElapsedRealtimeNanos =
                        if (timestampNanos > 0L) {
                            timestampNanos
                        } else {
                            SystemClock.elapsedRealtimeNanos()
                        },
                    bluetoothDevice = device,
                )
            }
        } catch (_: SecurityException) {
            handleScanFailure(
                sessionId,
                ScanCallback.SCAN_FAILED_INTERNAL_ERROR,
            )
            return
        }

        val listener = synchronized(lock) {
            activeSession
                ?.takeIf { it.id == sessionId }
                ?.listener
        } ?: return

        listener.onPeerUpdated(peer)
    }

    private fun handleScanFailure(
        sessionId: Long,
        errorCode: Int,
    ) {
        val listener = synchronized(lock) {
            val session = activeSession

            if (session == null || session.id != sessionId) {
                null
            } else {
                activeSession = null
                session.listener
            }
        } ?: return

        listener.onScanFailed(errorCode)
    }

    private fun clearSession(sessionId: Long) {
        synchronized(lock) {
            if (activeSession?.id == sessionId) {
                activeSession = null
            }
        }
    }
}
