package com.resqnet.app.mesh.gatt

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothProfile
import android.bluetooth.BluetoothStatusCodes
import android.content.Context
import android.os.Build
import com.resqnet.app.dtn.queue.DtnTransportBridge
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.config.MeshProtocolConfig
import com.resqnet.app.mesh.ingress.FrameReassemblyConfig
import com.resqnet.app.mesh.ingress.TransportFrameChunker
import com.resqnet.app.mesh.permissions.BlePermissionManager
import com.resqnet.app.mesh.scanner.BlePeer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID
import java.util.concurrent.atomic.AtomicBoolean

internal enum class BleGattFrameSendStatus {
    SENT,
    PEER_REJECTED,
    CONNECTION_LOST,
    TIMED_OUT,
    UNAVAILABLE,
}

internal interface BleGattClientSession : AutoCloseable {
    val negotiatedMtu: Int

    suspend fun sendFrames(
        frames: List<ByteArray>,
        transferTimeoutMillis: Long,
        maxChunkRetries: Int = DEFAULT_MAX_CHUNK_RETRIES,
    ): BleGattFrameSendStatus

    override fun close()

    companion object {
        const val DEFAULT_MAX_CHUNK_RETRIES: Int = 3
    }
}

/**
 * Abstraction over Android [BluetoothGatt] client write sessions for unit-testable outbound
 * DTN-over-BLE chunk delivery.
 */
internal interface BleGattClientController {
    suspend fun sendFrames(
        device: BluetoothDevice,
        serviceUuid: UUID,
        characteristicUuid: UUID,
        frames: List<ByteArray>,
        writeTimeoutMillis: Long,
    ): Boolean

    suspend fun openSession(
        device: BluetoothDevice,
        serviceUuid: UUID,
        characteristicUuid: UUID,
        requestedMtu: Int,
        defaultMtu: Int,
        connectTimeoutMillis: Long,
    ): BleGattClientSession? = LegacyWrappingGattSession(
        delegate = this,
        device = device,
        serviceUuid = serviceUuid,
        characteristicUuid = characteristicUuid,
        negotiatedMtu = maxOf(defaultMtu, requestedMtu),
    )
}

private class LegacyWrappingGattSession(
    private val delegate: BleGattClientController,
    private val device: BluetoothDevice,
    private val serviceUuid: UUID,
    private val characteristicUuid: UUID,
    override val negotiatedMtu: Int,
) : BleGattClientSession {
    override suspend fun sendFrames(
        frames: List<ByteArray>,
        transferTimeoutMillis: Long,
        maxChunkRetries: Int,
    ): BleGattFrameSendStatus {
        if (frames.isEmpty()) return BleGattFrameSendStatus.PEER_REJECTED
        val ok = delegate.sendFrames(
            device = device,
            serviceUuid = serviceUuid,
            characteristicUuid = characteristicUuid,
            frames = frames,
            writeTimeoutMillis = transferTimeoutMillis,
        )
        return if (ok) BleGattFrameSendStatus.SENT else BleGattFrameSendStatus.CONNECTION_LOST
    }

    override fun close() = Unit
}

internal class AndroidBleGattClientController(
    context: Context,
) : BleGattClientController {
    private val appContext = context.applicationContext

    override suspend fun sendFrames(
        device: BluetoothDevice,
        serviceUuid: UUID,
        characteristicUuid: UUID,
        frames: List<ByteArray>,
        writeTimeoutMillis: Long,
    ): Boolean {
        if (frames.isEmpty()) return false
        val session = openSession(
            device = device,
            serviceUuid = serviceUuid,
            characteristicUuid = characteristicUuid,
            requestedMtu = MeshProtocolConfig.BLE_DEFAULT_REQUESTED_MTU,
            defaultMtu = MeshProtocolConfig.BLE_MIN_ATT_MTU,
            connectTimeoutMillis = writeTimeoutMillis,
        ) ?: return false
        return session.use {
            it.sendFrames(frames, writeTimeoutMillis) == BleGattFrameSendStatus.SENT
        }
    }

    override suspend fun openSession(
        device: BluetoothDevice,
        serviceUuid: UUID,
        characteristicUuid: UUID,
        requestedMtu: Int,
        defaultMtu: Int,
        connectTimeoutMillis: Long,
    ): BleGattClientSession? {
        for (attempt in 0 until MAX_CONNECT_ATTEMPTS) {
            when (
                val outcome = openSingleSessionAttempt(
                    device = device,
                    serviceUuid = serviceUuid,
                    characteristicUuid = characteristicUuid,
                    requestedMtu = requestedMtu,
                    defaultMtu = defaultMtu,
                    connectTimeoutMillis = connectTimeoutMillis,
                )
            ) {
                is SessionOpenAttemptResult.Opened -> return outcome.session
                SessionOpenAttemptResult.SecurityDenied -> return null
                SessionOpenAttemptResult.TransientFailure -> {
                    if (attempt + 1 < MAX_CONNECT_ATTEMPTS) {
                        delay(CONNECT_RETRY_DELAY_MILLIS)
                    }
                }
            }
        }
        return null
    }

    private sealed interface SessionOpenAttemptResult {
        data class Opened(val session: BleGattClientSession) : SessionOpenAttemptResult
        object SecurityDenied : SessionOpenAttemptResult
        object TransientFailure : SessionOpenAttemptResult
    }

    @Suppress("DEPRECATION")
    private suspend fun openSingleSessionAttempt(
        device: BluetoothDevice,
        serviceUuid: UUID,
        characteristicUuid: UUID,
        requestedMtu: Int,
        defaultMtu: Int,
        connectTimeoutMillis: Long,
    ): SessionOpenAttemptResult {
        val lock = Any()
        val closed = AtomicBoolean(false)
        val connectedDeferred = CompletableDeferred<Boolean>()
        val mtuDeferred = CompletableDeferred<Int>()
        val servicesDeferred = CompletableDeferred<BluetoothGattCharacteristic?>()
        var gattRef: BluetoothGatt? = null
        var activeWriteDeferred: CompletableDeferred<Int>? = null

        fun cleanupGatt() {
            val gatt = synchronized(lock) {
                val ref = gattRef
                gattRef = null
                val pending = activeWriteDeferred
                activeWriteDeferred = null
                pending?.complete(STATUS_DISCONNECTED)
                ref
            }
            if (!connectedDeferred.isCompleted) connectedDeferred.complete(false)
            if (!mtuDeferred.isCompleted) mtuDeferred.complete(defaultMtu)
            if (!servicesDeferred.isCompleted) servicesDeferred.complete(null)
            try {
                gatt?.disconnect()
            } catch (_: SecurityException) {
            }
            try {
                gatt?.close()
            } catch (_: SecurityException) {
            }
        }

        val callback = object : BluetoothGattCallback() {
            override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                if (status != BluetoothGatt.GATT_SUCCESS || newState == BluetoothProfile.STATE_DISCONNECTED) {
                    closed.set(true)
                    if (!connectedDeferred.isCompleted) {
                        connectedDeferred.complete(false)
                    }
                    cleanupGatt()
                    return
                }
                if (newState == BluetoothProfile.STATE_CONNECTED) {
                    if (!connectedDeferred.isCompleted) {
                        connectedDeferred.complete(true)
                    }
                }
            }

            override fun onMtuChanged(gatt: BluetoothGatt, mtu: Int, status: Int) {
                val effective = if (status == BluetoothGatt.GATT_SUCCESS && mtu >= MeshProtocolConfig.BLE_MIN_ATT_MTU) {
                    mtu
                } else {
                    defaultMtu
                }
                if (!mtuDeferred.isCompleted) {
                    mtuDeferred.complete(effective)
                }
            }

            override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
                if (status != BluetoothGatt.GATT_SUCCESS) {
                    if (!servicesDeferred.isCompleted) servicesDeferred.complete(null)
                    return
                }
                val characteristic = gatt.getService(serviceUuid)?.getCharacteristic(characteristicUuid)
                if (!servicesDeferred.isCompleted) {
                    servicesDeferred.complete(characteristic)
                }
            }

            override fun onCharacteristicWrite(
                gatt: BluetoothGatt,
                characteristic: BluetoothGattCharacteristic,
                status: Int,
            ) {
                val pending = synchronized(lock) {
                    val current = activeWriteDeferred
                    activeWriteDeferred = null
                    current
                }
                pending?.complete(status)
            }
        }

        val openedGatt = try {
            device.connectGatt(appContext, false, callback, BluetoothDevice.TRANSPORT_LE)
        } catch (_: SecurityException) {
            return SessionOpenAttemptResult.SecurityDenied
        } ?: return SessionOpenAttemptResult.TransientFailure

        synchronized(lock) {
            gattRef = openedGatt
        }

        try {
            val connected = withTimeoutOrNull(connectTimeoutMillis) {
                connectedDeferred.await()
            } ?: false
            if (!connected || closed.get()) {
                cleanupGatt()
                return SessionOpenAttemptResult.TransientFailure
            }

            val negotiatedMtu = if (requestedMtu > defaultMtu) {
                val mtuStarted = try {
                    openedGatt.requestMtu(requestedMtu)
                } catch (_: SecurityException) {
                    cleanupGatt()
                    return SessionOpenAttemptResult.SecurityDenied
                }
                if (mtuStarted) {
                    withTimeoutOrNull(MTU_NEGOTIATION_TIMEOUT_MILLIS) {
                        mtuDeferred.await()
                    } ?: defaultMtu
                } else {
                    defaultMtu
                }
            } else {
                defaultMtu
            }

            if (closed.get()) {
                cleanupGatt()
                return SessionOpenAttemptResult.TransientFailure
            }

            val discoveryStarted = try {
                openedGatt.discoverServices()
            } catch (_: SecurityException) {
                cleanupGatt()
                return SessionOpenAttemptResult.SecurityDenied
            }
            if (!discoveryStarted) {
                cleanupGatt()
                return SessionOpenAttemptResult.TransientFailure
            }

            val characteristic = withTimeoutOrNull(connectTimeoutMillis) {
                servicesDeferred.await()
            }
            if (characteristic == null || closed.get()) {
                cleanupGatt()
                return SessionOpenAttemptResult.TransientFailure
            }

            val session = object : BleGattClientSession {
                override val negotiatedMtu: Int = negotiatedMtu

                override suspend fun sendFrames(
                    frames: List<ByteArray>,
                    transferTimeoutMillis: Long,
                    maxChunkRetries: Int,
                ): BleGattFrameSendStatus {
                    if (frames.isEmpty()) return BleGattFrameSendStatus.PEER_REJECTED
                    if (closed.get()) return BleGattFrameSendStatus.CONNECTION_LOST

                    val result = withTimeoutOrNull(transferTimeoutMillis) {
                        for (frame in frames) {
                            var chunkSent = false
                            for (attempt in 0..maxChunkRetries) {
                                if (closed.get()) {
                                    return@withTimeoutOrNull BleGattFrameSendStatus.CONNECTION_LOST
                                }
                                val writeDeferred = CompletableDeferred<Int>()
                                synchronized(lock) {
                                    if (closed.get()) {
                                        writeDeferred.complete(STATUS_DISCONNECTED)
                                    } else {
                                        activeWriteDeferred = writeDeferred
                                    }
                                }
                                if (writeDeferred.isCompleted) {
                                    return@withTimeoutOrNull BleGattFrameSendStatus.CONNECTION_LOST
                                }

                                val writeInitiation = try {
                                    initiateCharacteristicWrite(openedGatt, characteristic, frame)
                                } catch (_: SecurityException) {
                                    synchronized(lock) { activeWriteDeferred = null }
                                    return@withTimeoutOrNull BleGattFrameSendStatus.UNAVAILABLE
                                }

                                when (writeInitiation) {
                                    WriteInitResult.STARTED -> Unit
                                    WriteInitResult.BUSY -> {
                                        synchronized(lock) {
                                            if (activeWriteDeferred === writeDeferred) {
                                                activeWriteDeferred = null
                                            }
                                        }
                                        if (attempt < maxChunkRetries) {
                                            delay(RETRY_BACKOFF_MILLIS * (attempt + 1))
                                            continue
                                        }
                                        return@withTimeoutOrNull BleGattFrameSendStatus.CONNECTION_LOST
                                    }
                                    WriteInitResult.FAILED -> {
                                        synchronized(lock) {
                                            if (activeWriteDeferred === writeDeferred) {
                                                activeWriteDeferred = null
                                            }
                                        }
                                        return@withTimeoutOrNull BleGattFrameSendStatus.CONNECTION_LOST
                                    }
                                }

                                val gattStatus = writeDeferred.await()
                                when {
                                    gattStatus == BluetoothGatt.GATT_SUCCESS -> {
                                        chunkSent = true
                                        break
                                    }

                                    gattStatus == STATUS_DISCONNECTED ->
                                        return@withTimeoutOrNull BleGattFrameSendStatus.CONNECTION_LOST

                                    gattStatus == GATT_BUSY_STATUS && attempt < maxChunkRetries -> {
                                        delay(RETRY_BACKOFF_MILLIS * (attempt + 1))
                                        continue
                                    }

                                    isPeerRejectionStatus(gattStatus) ->
                                        return@withTimeoutOrNull BleGattFrameSendStatus.PEER_REJECTED

                                    else ->
                                        return@withTimeoutOrNull BleGattFrameSendStatus.CONNECTION_LOST
                                }
                            }
                            if (!chunkSent) {
                                return@withTimeoutOrNull BleGattFrameSendStatus.CONNECTION_LOST
                            }
                        }
                        BleGattFrameSendStatus.SENT
                    }
                    return result ?: run {
                        close()
                        BleGattFrameSendStatus.TIMED_OUT
                    }
                }

                override fun close() {
                    closed.set(true)
                    cleanupGatt()
                }
            }
            return SessionOpenAttemptResult.Opened(session)
        } catch (cancelled: CancellationException) {
            closed.set(true)
            cleanupGatt()
            throw cancelled
        } catch (_: Exception) {
            closed.set(true)
            cleanupGatt()
            return SessionOpenAttemptResult.TransientFailure
        }
    }

    private enum class WriteInitResult {
        STARTED,
        BUSY,
        FAILED,
    }

    @Suppress("DEPRECATION")
    private fun initiateCharacteristicWrite(
        gatt: BluetoothGatt,
        characteristic: BluetoothGattCharacteristic,
        frame: ByteArray,
    ): WriteInitResult {
        return if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
            when (
                gatt.writeCharacteristic(
                    characteristic,
                    frame,
                    BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
                )
            ) {
                BluetoothStatusCodes.SUCCESS -> WriteInitResult.STARTED
                BluetoothStatusCodes.ERROR_GATT_WRITE_REQUEST_BUSY -> WriteInitResult.BUSY
                else -> WriteInitResult.FAILED
            }
        } else {
            characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
            characteristic.value = frame
            if (gatt.writeCharacteristic(characteristic)) WriteInitResult.STARTED else WriteInitResult.BUSY
        }
    }

    private fun isPeerRejectionStatus(status: Int): Boolean =
        status == BluetoothGatt.GATT_FAILURE ||
            status == BluetoothGatt.GATT_INVALID_ATTRIBUTE_LENGTH ||
            status == BluetoothGatt.GATT_INVALID_OFFSET ||
            status == BluetoothGatt.GATT_REQUEST_NOT_SUPPORTED ||
            status == BluetoothGatt.GATT_WRITE_NOT_PERMITTED

    private companion object {
        const val STATUS_DISCONNECTED: Int = -1
        const val GATT_BUSY_STATUS: Int = 132
        const val MTU_NEGOTIATION_TIMEOUT_MILLIS: Long = 2_500L
        const val RETRY_BACKOFF_MILLIS: Long = 25L
        const val MAX_CONNECT_ATTEMPTS: Int = 2
        const val CONNECT_RETRY_DELAY_MILLIS: Long = 150L
    }
}

sealed interface OutboundMeshTransferResult {
    data class Completed(
        val attemptedCount: Int,
        val succeededCount: Int,
        val failedCount: Int,
        val skippedOrUnclaimedCount: Int,
        val negotiatedMtu: Int? = null,
        val abortedDueToLinkLoss: Boolean = false,
    ) : OutboundMeshTransferResult

    object Unsupported : OutboundMeshTransferResult
    object BluetoothDisabled : OutboundMeshTransferResult
    data class PermissionRequired(val missingPermissions: List<String>) : OutboundMeshTransferResult
    object TransferInProgress : OutboundMeshTransferResult
}

/**
 * Bridges queued DTN envelopes ([DtnTransportBridge]) to discovered BLE GATT peers ([BlePeer])
 * using `0x5251` bounded framing compatible with [BleGattIncomingReceiver].
 *
 * Guarantees dynamic ATT MTU negotiation before chunking, bounded hop-level chunk retries,
 * single-session multi-envelope batching, atomic `TRANSMITTING` claim transitions, batch abort
 * on link drop (leaving unclaimed envelopes untouched in `QUEUED_OFFLINE`), and non-cancellable
 * rollback to `QUEUED_OFFLINE`/backoff when cancelled or failed mid-flight.
 */
class BleGattOutgoingSender internal constructor(
    private val serviceUuid: UUID,
    private val incomingCharacteristicUuid: UUID,
    private val dtnTransportBridge: DtnTransportBridge,
    private val adapterManager: BleAdapterManager,
    private val clientController: BleGattClientController,
    private val maxWriteChunkBytes: Int = BleGattIncomingReceiver.DEFAULT_MAX_WRITE_CHUNK_BYTES,
    private val frameReassemblyConfig: FrameReassemblyConfig = FrameReassemblyConfig(),
    private val envelopeTransferTimeoutMillis: Long = DEFAULT_TRANSFER_TIMEOUT_MILLIS,
    private val maxChunkRetries: Int = BleGattClientSession.DEFAULT_MAX_CHUNK_RETRIES,
) {
    constructor(
        context: Context,
        serviceUuid: UUID,
        incomingCharacteristicUuid: UUID,
        dtnTransportBridge: DtnTransportBridge,
        adapterManager: BleAdapterManager = BleAdapterManager(context),
        maxWriteChunkBytes: Int = BleGattIncomingReceiver.DEFAULT_MAX_WRITE_CHUNK_BYTES,
        frameReassemblyConfig: FrameReassemblyConfig = FrameReassemblyConfig(),
        envelopeTransferTimeoutMillis: Long = DEFAULT_TRANSFER_TIMEOUT_MILLIS,
        maxChunkRetries: Int = BleGattClientSession.DEFAULT_MAX_CHUNK_RETRIES,
    ) : this(
        serviceUuid = serviceUuid,
        incomingCharacteristicUuid = incomingCharacteristicUuid,
        dtnTransportBridge = dtnTransportBridge,
        adapterManager = adapterManager,
        clientController = AndroidBleGattClientController(context),
        maxWriteChunkBytes = maxWriteChunkBytes,
        frameReassemblyConfig = frameReassemblyConfig,
        envelopeTransferTimeoutMillis = envelopeTransferTimeoutMillis,
        maxChunkRetries = maxChunkRetries,
    )

    private val transferMutex = Mutex()
    private val activeLock = Any()
    private var activeJob: Job? = null
    private var activeSession: BleGattClientSession? = null

    init {
        require(serviceUuid != incomingCharacteristicUuid) {
            "serviceUuid and incomingCharacteristicUuid must differ"
        }
        require(maxWriteChunkBytes > 0) { "maxWriteChunkBytes must be > 0" }
        require(envelopeTransferTimeoutMillis > 0L) { "envelopeTransferTimeoutMillis must be > 0" }
        require(maxChunkRetries >= 0) { "maxChunkRetries must be >= 0" }
    }

    fun isTransferActive(): Boolean = transferMutex.isLocked

    fun cancelActiveTransfers() {
        val (job, session) = synchronized(activeLock) {
            val j = activeJob
            val s = activeSession
            activeSession = null
            j to s
        }
        try {
            session?.close()
        } catch (_: Exception) {
        }
        job?.cancel(CancellationException("BLE mesh transfer cancelled"))
    }

    suspend fun flushPendingToPeer(
        peer: BlePeer,
        maxBatchCount: Int = DEFAULT_MAX_BATCH_COUNT,
        reachedGateway: Boolean = false,
        sdkInt: Int = Build.VERSION.SDK_INT,
        onBeforeSessionOpen: (() -> Unit)? = null,
        onAfterSessionClose: (() -> Unit)? = null,
    ): OutboundMeshTransferResult {
        require(maxBatchCount > 0) { "maxBatchCount must be > 0" }
        if (!transferMutex.tryLock()) {
            return OutboundMeshTransferResult.TransferInProgress
        }
        val callerJob = currentCoroutineContext()[Job]
        synchronized(activeLock) {
            activeJob = callerJob
        }

        var sessionHookOpened = false
        try {
            val status = adapterManager.getStatus(
                capabilities = setOf(BlePermissionManager.Capability.CONNECT),
                sdkInt = sdkInt,
            )
            when (status.state) {
                BleAdapterManager.State.UNSUPPORTED -> return OutboundMeshTransferResult.Unsupported
                BleAdapterManager.State.BLUETOOTH_DISABLED -> return OutboundMeshTransferResult.BluetoothDisabled
                BleAdapterManager.State.PERMISSION_REQUIRED -> {
                    return OutboundMeshTransferResult.PermissionRequired(status.missingPermissions)
                }
                BleAdapterManager.State.READY -> Unit
            }

            val pending = dtnTransportBridge.getPendingEnvelopesForTransmission(maxBatchCount)
            if (pending.isEmpty()) {
                return OutboundMeshTransferResult.Completed(
                    attemptedCount = 0,
                    succeededCount = 0,
                    failedCount = 0,
                    skippedOrUnclaimedCount = 0,
                )
            }

            val requestedMtu = MeshProtocolConfig.BLE_DEFAULT_REQUESTED_MTU
                .coerceAtLeast(MeshProtocolConfig.BLE_MIN_ATT_MTU)

            onBeforeSessionOpen?.invoke()
            sessionHookOpened = true

            val session = clientController.openSession(
                device = peer.bluetoothDevice,
                serviceUuid = serviceUuid,
                characteristicUuid = incomingCharacteristicUuid,
                requestedMtu = requestedMtu,
                defaultMtu = MeshProtocolConfig.BLE_MIN_ATT_MTU,
                connectTimeoutMillis = envelopeTransferTimeoutMillis,
            ) ?: return OutboundMeshTransferResult.Completed(
                attemptedCount = 0,
                succeededCount = 0,
                failedCount = 0,
                skippedOrUnclaimedCount = 0,
                negotiatedMtu = null,
                abortedDueToLinkLoss = true,
            )

            synchronized(activeLock) {
                activeSession = session
            }

            var attempted = 0
            var succeeded = 0
            var failed = 0
            var skipped = 0
            var abortedDueToLinkLoss = false
            val negotiatedMtu = session.negotiatedMtu

            session.use { active ->
                val effectiveMaxFrameBytes = try {
                    TransportFrameChunker.maxFrameBytesForAttMtu(
                        attMtu = negotiatedMtu,
                        configuredMaxFrameBytes = maxWriteChunkBytes,
                    )
                } catch (_: IllegalArgumentException) {
                    return OutboundMeshTransferResult.Completed(
                        attemptedCount = 0,
                        succeededCount = 0,
                        failedCount = 0,
                        skippedOrUnclaimedCount = 0,
                        negotiatedMtu = negotiatedMtu,
                        abortedDueToLinkLoss = true,
                    )
                }

                for (envelope in pending) {
                    val claimed = dtnTransportBridge.onTransmissionStarted(envelope.messageId)
                    if (!claimed) {
                        skipped++
                        continue
                    }
                    attempted++
                    val frames = try {
                        TransportFrameChunker.chunkEnvelope(
                            rawEnvelopeBytes = envelope.rawEnvelopeBytes,
                            maxFrameBytes = effectiveMaxFrameBytes,
                            config = frameReassemblyConfig,
                        )
                    } catch (_: IllegalArgumentException) {
                        withContext(NonCancellable) {
                            dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                        }
                        failed++
                        continue
                    }

                    val sendStatus = try {
                        active.sendFrames(
                            frames = frames,
                            transferTimeoutMillis = envelopeTransferTimeoutMillis,
                            maxChunkRetries = maxChunkRetries,
                        )
                    } catch (cancelled: CancellationException) {
                        withContext(NonCancellable) {
                            dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                        }
                        throw cancelled
                    } catch (_: Exception) {
                        BleGattFrameSendStatus.CONNECTION_LOST
                    }

                    when (sendStatus) {
                        BleGattFrameSendStatus.SENT -> {
                            withContext(NonCancellable) {
                                dtnTransportBridge.onTransmissionSuccess(
                                    messageId = envelope.messageId,
                                    reachedGateway = reachedGateway,
                                )
                            }
                            succeeded++
                        }

                        BleGattFrameSendStatus.PEER_REJECTED -> {
                            withContext(NonCancellable) {
                                dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                            }
                            failed++
                        }

                        BleGattFrameSendStatus.CONNECTION_LOST,
                        BleGattFrameSendStatus.TIMED_OUT,
                        BleGattFrameSendStatus.UNAVAILABLE,
                        -> {
                            withContext(NonCancellable) {
                                dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                            }
                            failed++
                            abortedDueToLinkLoss = true
                            break
                        }
                    }
                }
            }

            return OutboundMeshTransferResult.Completed(
                attemptedCount = attempted,
                succeededCount = succeeded,
                failedCount = failed,
                skippedOrUnclaimedCount = skipped,
                negotiatedMtu = negotiatedMtu,
                abortedDueToLinkLoss = abortedDueToLinkLoss,
            )
        } finally {
            synchronized(activeLock) {
                activeSession = null
                if (activeJob === callerJob) {
                    activeJob = null
                }
            }
            if (sessionHookOpened) {
                try {
                    onAfterSessionClose?.invoke()
                } catch (_: Exception) {
                }
            }
            transferMutex.unlock()
        }
    }

    companion object {
        const val DEFAULT_MAX_BATCH_COUNT: Int = 10
        const val DEFAULT_TRANSFER_TIMEOUT_MILLIS: Long = 15_000L
    }
}
