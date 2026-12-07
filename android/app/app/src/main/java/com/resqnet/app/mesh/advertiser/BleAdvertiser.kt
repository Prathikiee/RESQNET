
package com.resqnet.app.mesh.advertiser

import android.bluetooth.BluetoothManager
import android.bluetooth.le.AdvertiseCallback
import android.bluetooth.le.AdvertiseData
import android.bluetooth.le.AdvertiseSettings
import android.bluetooth.le.BluetoothLeAdvertiser
import android.content.Context
import android.os.Build
import android.os.ParcelUuid
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.permissions.BlePermissionManager
import java.util.UUID

/**
 * Abstraction around Android BLE advertising.
 * Allows lifecycle behavior to be tested independently.
 */
internal interface BleAdvertiseController {

    interface Callback {
        fun onStarted()
        fun onStartFailed(errorCode: Int)
    }

    fun start(
        serviceUuid: UUID,
        callback: Callback,
    )

    fun stop(callback: Callback)
}

internal class BleAdvertiserUnavailableException :
    Exception("Bluetooth LE advertiser is unavailable")

/**
 * Android implementation of the BLE advertising controller.
 */
internal class AndroidBleAdvertiseController(
    context: Context,
) : BleAdvertiseController {

    private val appContext = context.applicationContext
    private val lock = Any()

    private data class ActiveAdvertisement(
        val advertiser: BluetoothLeAdvertiser,
        val platformCallback: AdvertiseCallback,
        val callback: BleAdvertiseController.Callback,
    )

    private var activeAdvertisement: ActiveAdvertisement? = null

    override fun start(
        serviceUuid: UUID,
        callback: BleAdvertiseController.Callback,
    ) {
        val bluetoothManager =
            appContext.getSystemService(BluetoothManager::class.java)

        val advertiser =
            bluetoothManager?.adapter?.bluetoothLeAdvertiser
                ?: throw BleAdvertiserUnavailableException()

        val settings = AdvertiseSettings.Builder()
            .setAdvertiseMode(AdvertiseSettings.ADVERTISE_MODE_LOW_POWER)
            .setTxPowerLevel(AdvertiseSettings.ADVERTISE_TX_POWER_MEDIUM)
            .setConnectable(true)
            .setTimeout(0)
            .build()

        // Only the RESQNET service UUID is advertised.
        // No device name, TX power or manufacturer data is included.
        val data = AdvertiseData.Builder()
            .setIncludeDeviceName(false)
            .setIncludeTxPowerLevel(false)
            .addServiceUuid(ParcelUuid(serviceUuid))
            .build()

        val platformCallback = object : AdvertiseCallback() {

            override fun onStartSuccess(
                settingsInEffect: AdvertiseSettings,
            ) {
                callback.onStarted()
            }

            override fun onStartFailure(errorCode: Int) {
                synchronized(lock) {
                    if (activeAdvertisement?.callback === callback) {
                        activeAdvertisement = null
                    }
                }

                callback.onStartFailed(errorCode)
            }
        }

        synchronized(lock) {
            check(activeAdvertisement == null) {
                "A BLE advertisement is already active"
            }

            activeAdvertisement = ActiveAdvertisement(
                advertiser = advertiser,
                platformCallback = platformCallback,
                callback = callback,
            )

            try {
                advertiser.startAdvertising(
                    settings,
                    data,
                    platformCallback,
                )
            } catch (exception: Exception) {
                if (activeAdvertisement?.callback === callback) {
                    activeAdvertisement = null
                }
                throw exception
            }
        }
    }

    override fun stop(callback: BleAdvertiseController.Callback) {
        val active = synchronized(lock) {
            val current = activeAdvertisement

            if (current?.callback !== callback) {
                null
            } else {
                activeAdvertisement = null
                current
            }
        } ?: return

        try {
            active.advertiser.stopAdvertising(active.platformCallback)
        } catch (exception: Exception) {
            // Restore the session so the caller can retry stopping it.
            synchronized(lock) {
                if (activeAdvertisement == null) {
                    activeAdvertisement = active
                }
            }
            throw exception
        }
    }
}

/**
 * RESQNET BLE advertiser.
 *
 * Responsibilities:
 * - Advertise the RESQNET service UUID.
 * - Manage advertising lifecycle.
 * - Prevent duplicate advertising sessions.
 * - Report platform advertising failures.
 *
 * No personal or SOS information is included in advertisements.
 */
class BleAdvertiser internal constructor(
    private val serviceUuid: UUID,
    private val adapterManager: BleAdapterManager,
    private val advertiseController: BleAdvertiseController,
) {

    constructor(
        context: Context,
        serviceUuid: UUID,
        adapterManager: BleAdapterManager = BleAdapterManager(context),
    ) : this(
        serviceUuid = serviceUuid,
        adapterManager = adapterManager,
        advertiseController = AndroidBleAdvertiseController(context),
    )

    interface Listener {
        fun onAdvertisingStarted()
        fun onAdvertisingFailed(errorCode: Int)
    }

    sealed class StartResult {
        /**
         * Android accepted the start request.
         * Actual advertising is confirmed by onAdvertisingStarted().
         */
        object Starting : StartResult()

        object AlreadyAdvertising : StartResult()
        object Unsupported : StartResult()
        object BluetoothDisabled : StartResult()
        object AdvertiserUnavailable : StartResult()

        data class PermissionRequired(
            val missingPermissions: List<String>,
        ) : StartResult()

        data class Failed(
            val cause: Exception,
        ) : StartResult()
    }

    private enum class State {
        STOPPED,
        STARTING,
        ADVERTISING,
    }

    private data class AdvertisementSession(
        val id: Long,
        val listener: Listener,
        val callback: BleAdvertiseController.Callback,
    )

    private val lock = Any()
    private val operationLock = Any()

    private var nextSessionId = 1L
    private var activeSession: AdvertisementSession? = null
    private var state = State.STOPPED

    /**
     * True only after Android confirms advertising has started.
     */
    fun isAdvertising(): Boolean =
        synchronized(lock) {
            state == State.ADVERTISING
        }

    /**
     * True while Android is processing the start request.
     */
    fun isStarting(): Boolean =
        synchronized(lock) {
            state == State.STARTING
        }

    fun checkStartReadiness(sdkInt: Int = Build.VERSION.SDK_INT): StartResult? {
        val status = adapterManager.getStatus(
            capabilities = setOf(BlePermissionManager.Capability.ADVERTISE),
            sdkInt = sdkInt,
        )

        when (status.state) {
            BleAdapterManager.State.UNSUPPORTED -> return StartResult.Unsupported
            BleAdapterManager.State.PERMISSION_REQUIRED ->
                return StartResult.PermissionRequired(status.missingPermissions)
            BleAdapterManager.State.BLUETOOTH_DISABLED -> return StartResult.BluetoothDisabled
            BleAdapterManager.State.READY -> Unit
        }

        if (!adapterManager.isAdvertisingSupported()) {
            return StartResult.AdvertiserUnavailable
        }
        return null
    }

    fun start(
        listener: Listener,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartResult =
        synchronized(operationLock) {

            if (synchronized(lock) { state != State.STOPPED }) {
                return@synchronized StartResult.AlreadyAdvertising
            }

            checkStartReadiness(sdkInt)?.let { return@synchronized it }

            lateinit var session: AdvertisementSession

            val callback = object : BleAdvertiseController.Callback {

                override fun onStarted() {
                    val activeListener = synchronized(lock) {
                        val current = activeSession

                        if (
                            current == null ||
                            current.id != session.id ||
                            state != State.STARTING
                        ) {
                            null
                        } else {
                            state = State.ADVERTISING
                            current.listener
                        }
                    } ?: return

                    activeListener.onAdvertisingStarted()
                }

                override fun onStartFailed(errorCode: Int) {
                    handleStartFailure(session.id, errorCode)
                }
            }

            session = synchronized(lock) {
                val newSession = AdvertisementSession(
                    id = nextSessionId++,
                    listener = listener,
                    callback = callback,
                )

                activeSession = newSession
                state = State.STARTING
                newSession
            }

            try {
                advertiseController.start(serviceUuid, callback)
                StartResult.Starting

            } catch (_: SecurityException) {
                clearSession(session.id)
                StartResult.PermissionRequired(emptyList())

            } catch (_: BleAdvertiserUnavailableException) {
                clearSession(session.id)
                StartResult.AdvertiserUnavailable

            } catch (exception: Exception) {
                clearSession(session.id)
                StartResult.Failed(exception)
            }
        }

    /**
     * Stops an active or pending advertising session.
     *
     * If the platform stop operation fails, the session is restored
     * so the caller can retry.
     */
    fun stop(): Boolean = synchronized(operationLock) {

    val sessionAndState = synchronized(lock) {
        val current = activeSession

        if (current == null) {
            null
        } else {
            val previousState = state

            activeSession = null
            state = State.STOPPED

            current to previousState
        }
    } ?: return@synchronized false

    val (session, previousState) = sessionAndState

    try {
        advertiseController.stop(session.callback)
        true
    } catch (_: SecurityException) {
        restoreSession(session, previousState)
        false
    } catch (_: IllegalStateException) {
        restoreSession(session, previousState)
        false
    }
}

    private fun handleStartFailure(
        sessionId: Long,
        errorCode: Int,
    ) {
        val listener = synchronized(lock) {
            val session = activeSession

            if (session == null || session.id != sessionId) {
                null
            } else {
                activeSession = null
                state = State.STOPPED
                session.listener
            }
        } ?: return

        listener.onAdvertisingFailed(errorCode)
    }

    private fun clearSession(sessionId: Long) {
        synchronized(lock) {
            if (activeSession?.id == sessionId) {
                activeSession = null
                state = State.STOPPED
            }
        }
    }

    private fun restoreSession(
        session: AdvertisementSession,
        previousState: State,
    ) {
        synchronized(lock) {
            if (activeSession == null) {
                activeSession = session
                state = previousState
            }
        }
    }
}
