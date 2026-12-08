package com.resqnet.app.mesh.gatt

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothGattServer
import android.bluetooth.BluetoothGattServerCallback
import android.bluetooth.BluetoothGattService
import android.bluetooth.BluetoothManager
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Build
import android.util.Log
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.permissions.BlePermissionManager
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

internal class BleGattUnavailableException :
    Exception("Bluetooth LE GATT server is unavailable")

/**
 * Abstraction around Android [BluetoothGattServer] lifecycle and characteristic write callbacks
 * so GATT receive orchestration can be tested without hardware radios.
 */
internal interface BleGattServerController {

    interface Callback {
        fun onStarted()
        fun onStartFailed(errorCode: Int)
        fun onPeerConnected(device: BluetoothDevice)
        fun onPeerDisconnected(device: BluetoothDevice)
        fun onPeerMtuChanged(device: BluetoothDevice, mtu: Int) {}
        fun onCharacteristicWriteReceived(
            device: BluetoothDevice,
            requestId: Int,
            characteristicUuid: UUID,
            preparedWrite: Boolean,
            responseNeeded: Boolean,
            offset: Int,
            value: ByteArray,
        )
    }

    fun start(
        serviceUuid: UUID,
        incomingCharacteristicUuid: UUID,
        callback: Callback,
    )

    fun sendResponse(
        device: BluetoothDevice,
        requestId: Int,
        status: Int,
        offset: Int,
        value: ByteArray?,
    )

    fun stop(callback: Callback)
}

internal class AndroidBleGattServerController(
    context: Context,
    private val safeLogger: (String) -> Unit = { msg -> Log.i(BLE_LOG_TAG, msg) },
) : BleGattServerController {

    private val appContext = context.applicationContext
    private val lock = Any()

    private data class ActiveServer(
        val gattServer: BluetoothGattServer,
        val callback: BleGattServerController.Callback,
    )

    private var activeServer: ActiveServer? = null

    override fun start(
        serviceUuid: UUID,
        incomingCharacteristicUuid: UUID,
        callback: BleGattServerController.Callback,
    ) {
        val bluetoothManager = appContext.getSystemService(BluetoothManager::class.java)
            ?: throw BleGattUnavailableException()

        val gattCallback = object : BluetoothGattServerCallback() {
            override fun onServiceAdded(status: Int, service: BluetoothGattService) {
                if (status == BluetoothGatt.GATT_SUCCESS) {
                    callback.onStarted()
                } else {
                    val failedServer = synchronized(lock) {
                        val current = activeServer
                        if (current?.callback === callback) {
                            activeServer = null
                            current.gattServer
                        } else {
                            null
                        }
                    }
                    try {
                        failedServer?.clearServices()
                    } catch (_: SecurityException) {
                    }
                    try {
                        failedServer?.close()
                    } catch (_: SecurityException) {
                    }
                    callback.onStartFailed(status)
                }
            }

            override fun onConnectionStateChange(
                device: BluetoothDevice,
                status: Int,
                newState: Int,
            ) {
                when {
                    newState == BluetoothProfile.STATE_CONNECTED &&
                        status == BluetoothGatt.GATT_SUCCESS -> {
                        safeLogger("GATT_SERVER_PEER_CONNECTED status=$status")
                        callback.onPeerConnected(device)
                    }

                    newState == BluetoothProfile.STATE_DISCONNECTED ||
                        status != BluetoothGatt.GATT_SUCCESS -> {
                        safeLogger("GATT_SERVER_PEER_DISCONNECTED status=$status newState=$newState")
                        callback.onPeerDisconnected(device)
                    }
                }
            }

            override fun onMtuChanged(device: BluetoothDevice, mtu: Int) {
                safeLogger("GATT_SERVER_MTU_CHANGED mtu=$mtu")
                callback.onPeerMtuChanged(device, mtu)
            }

            override fun onCharacteristicWriteRequest(
                device: BluetoothDevice,
                requestId: Int,
                characteristic: BluetoothGattCharacteristic,
                preparedWrite: Boolean,
                responseNeeded: Boolean,
                offset: Int,
                value: ByteArray?,
            ) {
                val targetServiceUuid = characteristic.service?.uuid
                if (targetServiceUuid != null && targetServiceUuid != serviceUuid) {
                    if (responseNeeded) {
                        sendResponse(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, offset, null)
                    }
                    return
                }
                callback.onCharacteristicWriteReceived(
                    device = device,
                    requestId = requestId,
                    characteristicUuid = characteristic.uuid,
                    preparedWrite = preparedWrite,
                    responseNeeded = responseNeeded,
                    offset = offset,
                    value = value?.copyOf() ?: ByteArray(0),
                )
            }
        }

        synchronized(lock) {
            check(activeServer == null) {
                "A BLE GATT incoming server is already active"
            }

            val gattServer = bluetoothManager.openGattServer(appContext, gattCallback)
                ?: throw BleGattUnavailableException()

            val service = BluetoothGattService(
                serviceUuid,
                BluetoothGattService.SERVICE_TYPE_PRIMARY,
            ).apply {
                addCharacteristic(
                    BluetoothGattCharacteristic(
                        incomingCharacteristicUuid,
                        BluetoothGattCharacteristic.PROPERTY_WRITE,
                        BluetoothGattCharacteristic.PERMISSION_WRITE,
                    ),
                )
            }

            activeServer = ActiveServer(gattServer = gattServer, callback = callback)
            val added = try {
                gattServer.addService(service)
            } catch (exception: Exception) {
                activeServer = null
                try {
                    gattServer.close()
                } catch (_: SecurityException) {
                }
                throw exception
            }
            if (!added) {
                activeServer = null
                try {
                    gattServer.close()
                } catch (_: SecurityException) {
                }
                throw BleGattUnavailableException()
            }
        }
    }

    override fun sendResponse(
        device: BluetoothDevice,
        requestId: Int,
        status: Int,
        offset: Int,
        value: ByteArray?,
    ) {
        val server = synchronized(lock) { activeServer?.gattServer } ?: return
        try {
            server.sendResponse(device, requestId, status, offset, value)
        } catch (_: SecurityException) {
        } catch (_: IllegalStateException) {
        }
    }

    override fun stop(callback: BleGattServerController.Callback) {
        val current = synchronized(lock) {
            val active = activeServer
            if (active?.callback !== callback) {
                null
            } else {
                activeServer = null
                active
            }
        } ?: return

        try {
            current.gattServer.clearServices()
        } catch (_: SecurityException) {
        }
        try {
            current.gattServer.close()
        } catch (_: SecurityException) {
        }
    }

    private companion object {
        const val BLE_LOG_TAG: String = "RESQNET_BLE"
    }
}

/**
 * BLE GATT receive host forwarding incoming characteristic writes into [MeshToDtnIngressBridge]
 * off the main/Binder thread.
 *
 * Note: `serviceUuid` and `incomingCharacteristicUuid` must be passed explicitly once the team
 * approves GATT UUIDs and packet limits (`DEC-06`, `DEC-07`). Static MAC addresses are mapped
 * strictly internally to ephemeral per-connection session keys and are never exposed or treated as
 * sender authentication.
 */
class BleGattIncomingReceiver internal constructor(
    private val serviceUuid: UUID,
    private val incomingCharacteristicUuid: UUID,
    private val ingressBridge: MeshToDtnIngressBridge,
    private val adapterManager: BleAdapterManager,
    private val gattController: BleGattServerController,
    private val coroutineScope: CoroutineScope,
    private val maxWriteChunkBytes: Int = DEFAULT_MAX_WRITE_CHUNK_BYTES,
    private val safeLogger: (String) -> Unit = { msg -> Log.i(BLE_LOG_TAG, msg) },
) {
    constructor(
        context: Context,
        serviceUuid: UUID,
        incomingCharacteristicUuid: UUID,
        ingressBridge: MeshToDtnIngressBridge,
        coroutineScope: CoroutineScope,
        adapterManager: BleAdapterManager = BleAdapterManager(context),
        maxWriteChunkBytes: Int = DEFAULT_MAX_WRITE_CHUNK_BYTES,
    ) : this(
        serviceUuid = serviceUuid,
        incomingCharacteristicUuid = incomingCharacteristicUuid,
        ingressBridge = ingressBridge,
        adapterManager = adapterManager,
        gattController = AndroidBleGattServerController(context),
        coroutineScope = coroutineScope,
        maxWriteChunkBytes = maxWriteChunkBytes,
    )

    init {
        require(serviceUuid != incomingCharacteristicUuid) {
            "GATT serviceUuid and incomingCharacteristicUuid must differ"
        }
        require(maxWriteChunkBytes > 0) { "maxWriteChunkBytes must be > 0" }
    }

    sealed class StartResult {
        object Starting : StartResult()
        object AlreadyRunning : StartResult()
        object Unsupported : StartResult()
        object BluetoothDisabled : StartResult()
        object GattUnavailable : StartResult()

        data class PermissionRequired(
            val missingPermissions: List<String>,
        ) : StartResult()

        data class Failed(
            val cause: Exception,
        ) : StartResult()
    }

    interface Listener {
        fun onGattServerStarted()
        fun onGattServerFailed(errorCode: Int)
        fun onEnvelopeIngested(outcome: MeshIngressOutcome)
    }

    private enum class State {
        STOPPED,
        STARTING,
        RUNNING,
    }

    private class PeerSessionState(
        val sessionKey: String,
        val writeMutex: Mutex = Mutex(),
        val active: AtomicBoolean = AtomicBoolean(true),
        @Volatile var negotiatedMtu: Int? = null,
    )

    private data class ServerSession(
        val id: Long,
        val listener: Listener,
        val callback: BleGattServerController.Callback,
        val ephemeralSessionsByAddress: MutableMap<String, PeerSessionState> = HashMap(),
    )

    private val lock = Any()
    private val operationLock = Any()

    private var nextSessionId = 1L
    private var activeSession: ServerSession? = null
    private var state = State.STOPPED

    fun isRunning(): Boolean = synchronized(lock) { state == State.RUNNING }

    fun isStarting(): Boolean = synchronized(lock) { state == State.STARTING }

    fun activePeerCount(): Int = synchronized(lock) {
        activeSession?.ephemeralSessionsByAddress?.size ?: 0
    }

    fun checkStartReadiness(sdkInt: Int = Build.VERSION.SDK_INT): StartResult? {
        val status = adapterManager.getStatus(
            capabilities = setOf(BlePermissionManager.Capability.CONNECT),
            sdkInt = sdkInt,
        )
        return when (status.state) {
            BleAdapterManager.State.UNSUPPORTED -> StartResult.Unsupported
            BleAdapterManager.State.PERMISSION_REQUIRED -> StartResult.PermissionRequired(
                status.missingPermissions,
            )
            BleAdapterManager.State.BLUETOOTH_DISABLED -> StartResult.BluetoothDisabled
            BleAdapterManager.State.READY -> null
        }
    }

    fun start(
        listener: Listener,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartResult = synchronized(operationLock) {
        if (synchronized(lock) { state != State.STOPPED }) {
            return@synchronized StartResult.AlreadyRunning
        }

        checkStartReadiness(sdkInt)?.let { return@synchronized it }

        lateinit var session: ServerSession
        val callback = object : BleGattServerController.Callback {
            override fun onStarted() {
                val activeListener = synchronized(lock) {
                    val current = activeSession
                    if (current == null || current.id != session.id || state != State.STARTING) {
                        null
                    } else {
                        state = State.RUNNING
                        current.listener
                    }
                } ?: return
                activeListener.onGattServerStarted()
            }

            override fun onStartFailed(errorCode: Int) {
                val activeListener = synchronized(lock) {
                    val current = activeSession
                    if (current == null || current.id != session.id) {
                        null
                    } else {
                        activeSession = null
                        state = State.STOPPED
                        current.listener
                    }
                } ?: return
                activeListener.onGattServerFailed(errorCode)
            }

            override fun onPeerConnected(device: BluetoothDevice) {
                getOrCreateEphemeralPeerSession(session.id, device)
            }

            override fun onPeerDisconnected(device: BluetoothDevice) {
                val disconnected = removeEphemeralPeerSession(session.id, device) ?: return
                disconnected.active.set(false)
                ingressBridge.onPeerDisconnected(disconnected.sessionKey)
            }

            override fun onPeerMtuChanged(device: BluetoothDevice, mtu: Int) {
                if (mtu > 0) {
                    getOrCreateEphemeralPeerSession(session.id, device)?.negotiatedMtu = mtu
                }
            }

            override fun onCharacteristicWriteReceived(
                device: BluetoothDevice,
                requestId: Int,
                characteristicUuid: UUID,
                preparedWrite: Boolean,
                responseNeeded: Boolean,
                offset: Int,
                value: ByteArray,
            ) {
                handleIncomingWrite(
                    sessionId = session.id,
                    device = device,
                    requestId = requestId,
                    characteristicUuid = characteristicUuid,
                    preparedWrite = preparedWrite,
                    responseNeeded = responseNeeded,
                    offset = offset,
                    value = value,
                )
            }
        }

        session = synchronized(lock) {
            val newSession = ServerSession(
                id = nextSessionId++,
                listener = listener,
                callback = callback,
            )
            activeSession = newSession
            state = State.STARTING
            newSession
        }

        return@synchronized try {
            gattController.start(
                serviceUuid = serviceUuid,
                incomingCharacteristicUuid = incomingCharacteristicUuid,
                callback = callback,
            )
            StartResult.Starting
        } catch (_: SecurityException) {
            clearSession(session.id)
            StartResult.PermissionRequired(emptyList())
        } catch (_: BleGattUnavailableException) {
            clearSession(session.id)
            StartResult.GattUnavailable
        } catch (exception: Exception) {
            clearSession(session.id)
            StartResult.Failed(exception)
        }
    }

    fun stop(): Boolean = synchronized(operationLock) {
        val disconnectedSessions: List<PeerSessionState>
        val session = synchronized(lock) {
            val current = activeSession
            if (current == null) {
                disconnectedSessions = emptyList()
                null
            } else {
                disconnectedSessions = current.ephemeralSessionsByAddress.values.toList()
                disconnectedSessions.forEach { it.active.set(false) }
                current.ephemeralSessionsByAddress.clear()
                activeSession = null
                state = State.STOPPED
                current
            }
        } ?: return@synchronized false

        disconnectedSessions.forEach { peerSession ->
            ingressBridge.onPeerDisconnected(peerSession.sessionKey)
        }

        return@synchronized try {
            gattController.stop(session.callback)
            true
        } catch (_: SecurityException) {
            false
        } catch (_: IllegalStateException) {
            false
        }
    }

    private fun handleIncomingWrite(
        sessionId: Long,
        device: BluetoothDevice,
        requestId: Int,
        characteristicUuid: UUID,
        preparedWrite: Boolean,
        responseNeeded: Boolean,
        offset: Int,
        value: ByteArray,
    ) {
        val currentSession = synchronized(lock) {
            activeSession?.takeIf { it.id == sessionId }
        }
        if (currentSession == null) {
            safeLogger("GATT_SERVER_WRITE_REJECTED reason=NO_ACTIVE_SESSION bytes=${value.size}")
            if (responseNeeded) {
                gattController.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
            }
            return
        }

        if (characteristicUuid != incomingCharacteristicUuid) {
            safeLogger("GATT_SERVER_WRITE_REJECTED reason=UNSUPPORTED_CHAR bytes=${value.size}")
            if (responseNeeded) {
                gattController.sendResponse(device, requestId, BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED, offset, null)
            }
            return
        }
        if (preparedWrite || offset != 0) {
            safeLogger("GATT_SERVER_WRITE_REJECTED reason=INVALID_OFFSET prepared=$preparedWrite offset=$offset")
            if (responseNeeded) {
                gattController.sendResponse(device, requestId, BluetoothGatt.GATT_INVALID_OFFSET, offset, null)
            }
            return
        }
        if (value.isEmpty() || value.size > maxWriteChunkBytes) {
            safeLogger("GATT_SERVER_WRITE_REJECTED reason=INVALID_LENGTH bytes=${value.size} max=$maxWriteChunkBytes")
            if (responseNeeded) {
                gattController.sendResponse(device, requestId, BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH, offset, null)
            }
            return
        }

        val peerSession = getOrCreateEphemeralPeerSession(sessionId, device)
            ?: run {
                safeLogger("GATT_SERVER_WRITE_REJECTED reason=PEER_SESSION_UNAVAILABLE bytes=${value.size}")
                if (responseNeeded) {
                    gattController.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, offset, null)
                }
                return
            }

        safeLogger("GATT_SERVER_WRITE_RECEIVED bytes=${value.size} responseNeeded=$responseNeeded")
        val payloadCopy = value.copyOf()
        coroutineScope.launch {
            var responseSent = false
            try {
                peerSession.writeMutex.withLock {
                    if (!peerSession.active.get() ||
                        synchronized(lock) { activeSession?.id != sessionId }
                    ) {
                        if (responseNeeded) {
                            gattController.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, 0, null)
                            responseSent = true
                        }
                        return@withLock
                    }

                    val outcome = ingressBridge.onIncomingFrameChunk(peerSession.sessionKey, payloadCopy)
                    if (!peerSession.active.get()) {
                        ingressBridge.onPeerDisconnected(peerSession.sessionKey)
                        if (responseNeeded) {
                            gattController.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, 0, null)
                            responseSent = true
                        }
                        return@withLock
                    }

                    val responseStatus = when (outcome) {
                        is MeshIngressOutcome.AwaitingMoreChunks,
                        is MeshIngressOutcome.Enqueued,
                        -> BluetoothGatt.GATT_SUCCESS

                        is MeshIngressOutcome.Rejected,
                        is MeshIngressOutcome.Failed,
                        -> BluetoothGatt.GATT_FAILURE
                    }
                    when (outcome) {
                        is MeshIngressOutcome.AwaitingMoreChunks -> safeLogger(
                            "GATT_SERVER_REASSEMBLY_PROGRESS received=${outcome.receivedChunks}/${outcome.totalChunks} responseStatus=$responseStatus",
                        )
                        is MeshIngressOutcome.Enqueued -> safeLogger(
                            "GATT_SERVER_INGRESS_ENQUEUED messageId=${outcome.envelope.messageId} responseStatus=$responseStatus",
                        )
                        is MeshIngressOutcome.Rejected -> safeLogger(
                            "GATT_SERVER_INGRESS_REJECTED stage=${outcome.stage} responseStatus=$responseStatus",
                        )
                        is MeshIngressOutcome.Failed -> safeLogger(
                            "GATT_SERVER_INGRESS_FAILED stage=${outcome.stage} responseStatus=$responseStatus",
                        )
                    }
                    if (responseNeeded) {
                        gattController.sendResponse(device, requestId, responseStatus, 0, null)
                        responseSent = true
                    }
                    val listener = synchronized(lock) {
                        activeSession?.takeIf { it.id == sessionId }?.listener
                    }
                    listener?.onEnvelopeIngested(outcome)
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (ex: Exception) {
                safeLogger("GATT_SERVER_WRITE_EXCEPTION type=${ex.javaClass.simpleName}")
                // Ensure the remote GATT client receives failure rather than timing out.
            } finally {
                if (responseNeeded && !responseSent) {
                    safeLogger("GATT_SERVER_RESPONSE_FALLBACK status=${BluetoothGatt.GATT_FAILURE}")
                    gattController.sendResponse(device, requestId, BluetoothGatt.GATT_FAILURE, 0, null)
                }
            }
        }
    }

    private fun getOrCreateEphemeralPeerSession(
        sessionId: Long,
        device: BluetoothDevice,
    ): PeerSessionState? = synchronized(lock) {
        val current = activeSession?.takeIf { it.id == sessionId } ?: return@synchronized null
        val address = try {
            device.address
        } catch (_: SecurityException) {
            return@synchronized null
        } ?: return@synchronized null
        current.ephemeralSessionsByAddress.getOrPut(address) {
            PeerSessionState(sessionKey = UUID.randomUUID().toString())
        }
    }

    private fun removeEphemeralPeerSession(
        sessionId: Long,
        device: BluetoothDevice,
    ): PeerSessionState? = synchronized(lock) {
        val current = activeSession?.takeIf { it.id == sessionId } ?: return@synchronized null
        val address = try {
            device.address
        } catch (_: SecurityException) {
            return@synchronized null
        } ?: return@synchronized null
        current.ephemeralSessionsByAddress.remove(address)
    }

    private fun clearSession(sessionId: Long) {
        synchronized(lock) {
            if (activeSession?.id == sessionId) {
                activeSession?.ephemeralSessionsByAddress?.values?.forEach { it.active.set(false) }
                activeSession?.ephemeralSessionsByAddress?.clear()
                activeSession = null
                state = State.STOPPED
            }
        }
    }

    companion object {
        const val DEFAULT_MAX_WRITE_CHUNK_BYTES: Int = 512
        private const val BLE_LOG_TAG: String = "RESQNET_BLE"
    }
}
