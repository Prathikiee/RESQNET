package com.resqnet.app.mesh.gatt

import android.bluetooth.BluetoothDevice
import android.bluetooth.BluetoothGatt
import android.bluetooth.BluetoothGattCallback
import android.bluetooth.BluetoothGattCharacteristic
import android.bluetooth.BluetoothProfile
import android.content.Context
import android.os.Build
import com.resqnet.app.dtn.queue.DtnTransportBridge
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.ingress.FrameReassemblyConfig
import com.resqnet.app.mesh.ingress.TransportFrameChunker
import com.resqnet.app.mesh.permissions.BlePermissionManager
import com.resqnet.app.mesh.scanner.BlePeer
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import kotlinx.coroutines.withTimeoutOrNull
import java.util.UUID
import kotlin.coroutines.resume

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
        return withTimeoutOrNull(writeTimeoutMillis) {
            suspendCancellableCoroutine { continuation ->
                val lock = Any()
                var gattRef: BluetoothGatt? = null
                var targetChar: BluetoothGattCharacteristic? = null
                var nextFrameIndex = 0
                var finished = false

                fun complete(success: Boolean, gatt: BluetoothGatt?) {
                    val shouldResume = synchronized(lock) {
                        if (finished) {
                            false
                        } else {
                            finished = true
                            true
                        }
                    }
                    if (!shouldResume) return
                    try {
                        gatt?.disconnect()
                    } catch (_: SecurityException) {
                    }
                    try {
                        gatt?.close()
                    } catch (_: SecurityException) {
                    }
                    if (continuation.isActive) {
                        continuation.resume(success)
                    }
                }

                @Suppress("DEPRECATION")
                fun writeNextFrame(gatt: BluetoothGatt, characteristic: BluetoothGattCharacteristic): Boolean {
                    val frame = synchronized(lock) {
                        if (finished || nextFrameIndex >= frames.size) return false
                        frames[nextFrameIndex++]
                    }
                    return try {
                        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.TIRAMISU) {
                            val status = gatt.writeCharacteristic(
                                characteristic,
                                frame,
                                BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT,
                            )
                            status == BluetoothGatt.GATT_SUCCESS
                        } else {
                            characteristic.writeType = BluetoothGattCharacteristic.WRITE_TYPE_DEFAULT
                            characteristic.value = frame
                            gatt.writeCharacteristic(characteristic)
                        }
                    } catch (_: SecurityException) {
                        false
                    }
                }

                val callback = object : BluetoothGattCallback() {
                    override fun onConnectionStateChange(gatt: BluetoothGatt, status: Int, newState: Int) {
                        if (status != BluetoothGatt.GATT_SUCCESS) {
                            complete(false, gatt)
                            return
                        }
                        when (newState) {
                            BluetoothProfile.STATE_CONNECTED -> {
                                val startedDiscovery = try {
                                    gatt.discoverServices()
                                } catch (_: SecurityException) {
                                    false
                                }
                                if (!startedDiscovery) {
                                    complete(false, gatt)
                                }
                            }
                            BluetoothProfile.STATE_DISCONNECTED -> complete(false, gatt)
                        }
                    }

                    override fun onServicesDiscovered(gatt: BluetoothGatt, status: Int) {
                        if (status != BluetoothGatt.GATT_SUCCESS) {
                            complete(false, gatt)
                            return
                        }
                        val characteristic = gatt.getService(serviceUuid)?.getCharacteristic(characteristicUuid)
                        if (characteristic == null) {
                            complete(false, gatt)
                            return
                        }
                        synchronized(lock) {
                            targetChar = characteristic
                        }
                        if (!writeNextFrame(gatt, characteristic)) {
                            complete(false, gatt)
                        }
                    }

                    override fun onCharacteristicWrite(
                        gatt: BluetoothGatt,
                        characteristic: BluetoothGattCharacteristic,
                        status: Int,
                    ) {
                        if (status != BluetoothGatt.GATT_SUCCESS) {
                            complete(false, gatt)
                            return
                        }
                        val done = synchronized(lock) { nextFrameIndex >= frames.size }
                        if (done) {
                            complete(true, gatt)
                            return
                        }
                        val currentChar = synchronized(lock) { targetChar }
                        if (currentChar == null || !writeNextFrame(gatt, currentChar)) {
                            complete(false, gatt)
                        }
                    }
                }

                continuation.invokeOnCancellation {
                    val gatt = synchronized(lock) {
                        finished = true
                        gattRef
                    }
                    try {
                        gatt?.disconnect()
                    } catch (_: SecurityException) {
                    }
                    try {
                        gatt?.close()
                    } catch (_: SecurityException) {
                    }
                }

                val openedGatt = try {
                    device.connectGatt(appContext, false, callback, BluetoothDevice.TRANSPORT_LE)
                } catch (_: SecurityException) {
                    null
                }
                if (openedGatt == null) {
                    complete(false, null)
                } else {
                    val alreadyFinished = synchronized(lock) {
                        gattRef = openedGatt
                        finished
                    }
                    if (alreadyFinished) {
                        try {
                            openedGatt.close()
                        } catch (_: SecurityException) {
                        }
                    }
                }
            }
        } ?: false
    }
}

sealed interface OutboundMeshTransferResult {
    data class Completed(
        val attemptedCount: Int,
        val succeededCount: Int,
        val failedCount: Int,
        val skippedOrUnclaimedCount: Int,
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
 * Guarantees atomic `TRANSMITTING` claim transitions, per-transfer timeout bounding, and
 * non-cancellable rollback to `QUEUED_OFFLINE`/backoff when cancelled mid-flight.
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
    ) : this(
        serviceUuid = serviceUuid,
        incomingCharacteristicUuid = incomingCharacteristicUuid,
        dtnTransportBridge = dtnTransportBridge,
        adapterManager = adapterManager,
        clientController = AndroidBleGattClientController(context),
        maxWriteChunkBytes = maxWriteChunkBytes,
        frameReassemblyConfig = frameReassemblyConfig,
        envelopeTransferTimeoutMillis = envelopeTransferTimeoutMillis,
    )

    private val transferMutex = Mutex()

    init {
        require(serviceUuid != incomingCharacteristicUuid) {
            "serviceUuid and incomingCharacteristicUuid must differ"
        }
        require(maxWriteChunkBytes > 0) { "maxWriteChunkBytes must be > 0" }
        require(envelopeTransferTimeoutMillis > 0L) { "envelopeTransferTimeoutMillis must be > 0" }
    }

    suspend fun flushPendingToPeer(
        peer: BlePeer,
        maxBatchCount: Int = DEFAULT_MAX_BATCH_COUNT,
        reachedGateway: Boolean = false,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): OutboundMeshTransferResult {
        require(maxBatchCount > 0) { "maxBatchCount must be > 0" }
        if (!transferMutex.tryLock()) {
            return OutboundMeshTransferResult.TransferInProgress
        }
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
            var attempted = 0
            var succeeded = 0
            var failed = 0
            var skipped = 0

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
                        maxFrameBytes = maxWriteChunkBytes,
                        config = frameReassemblyConfig,
                    )
                } catch (_: IllegalArgumentException) {
                    withContext(NonCancellable) {
                        dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                    }
                    failed++
                    continue
                }

                val sent = try {
                    clientController.sendFrames(
                        device = peer.bluetoothDevice,
                        serviceUuid = serviceUuid,
                        characteristicUuid = incomingCharacteristicUuid,
                        frames = frames,
                        writeTimeoutMillis = envelopeTransferTimeoutMillis,
                    )
                } catch (cancelled: CancellationException) {
                    withContext(NonCancellable) {
                        dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                    }
                    throw cancelled
                } catch (_: Exception) {
                    false
                }

                if (sent) {
                    withContext(NonCancellable) {
                        dtnTransportBridge.onTransmissionSuccess(
                            messageId = envelope.messageId,
                            reachedGateway = reachedGateway,
                        )
                    }
                    succeeded++
                } else {
                    withContext(NonCancellable) {
                        dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                    }
                    failed++
                }
            }

            return OutboundMeshTransferResult.Completed(
                attemptedCount = attempted,
                succeededCount = succeeded,
                failedCount = failed,
                skippedOrUnclaimedCount = skipped,
            )
        } finally {
            transferMutex.unlock()
        }
    }

    companion object {
        const val DEFAULT_MAX_BATCH_COUNT: Int = 10
        const val DEFAULT_TRANSFER_TIMEOUT_MILLIS: Long = 15_000L
    }
}
