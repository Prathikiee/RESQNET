package com.resqnet.app.mesh.wifidirect

import com.resqnet.app.dtn.queue.DtnTransportBridge
import com.resqnet.app.mesh.config.MeshProtocolConfig
import com.resqnet.app.mesh.config.WifiDirectEndpointConfig
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.ingress.TransportFrameChunker
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.delay
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.withContext
import java.io.BufferedInputStream
import java.io.BufferedOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.util.Collections
import java.util.UUID

/**
 * Bounded stream framing constants for RESQNET Wi-Fi Direct TCP socket transfers.
 *
 * Each `DATA_FRAME` wraps an exact `0x5251` (`TransportFrameHeader`) frame inside a length-bounded
 * TCP record (`[recordType: 1B][frameLength: 4B BE][0x5251 TransportFrame]`), ensuring strict
 * parity with BLE GATT framing, `TransportFrameReassembler`, `Dec06BinaryWireEnvelopeCodec`,
 * `InboundEnvelopeValidator`, and `SecureDtnIngress`.
 */
internal object WifiDirectWireFraming {
    const val RECORD_DATA_FRAME: Int = 0x01
    const val RECORD_PEER_HELLO: Int = 0x02
    const val RECORD_END_OF_BATCH: Int = 0x03

    const val ACK_AWAITING_MORE: Int = 0x10
    const val ACK_ENQUEUED: Int = 0x11
    const val ACK_REJECTED: Int = 0x12
    const val ACK_FAILED: Int = 0x13
}

/**
 * Accepts inbound Wi-Fi Direct TCP socket connections, reads bounded `0x5251` transport frames,
 * forwards them through [MeshToDtnIngressBridge], and returns explicit per-frame status acks.
 */
class WifiDirectSocketReceiver(
    private val ingressBridge: MeshToDtnIngressBridge,
    private val coroutineScope: CoroutineScope,
    private val config: WifiDirectEndpointConfig = MeshProtocolConfig.defaultWifiDirectConfig(),
    private val bindAddress: InetAddress? = null,
) {
    interface Listener {
        fun onReceiverStarted(boundPort: Int)
        fun onReceiverFailed(cause: Exception)
        fun onEnvelopeIngested(outcome: MeshIngressOutcome)
        fun onRemotePeerListenEndpoint(address: InetAddress, listenPort: Int) {}
    }

    sealed class StartResult {
        data class Started(val boundPort: Int) : StartResult()
        object AlreadyRunning : StartResult()
        data class Failed(val cause: Exception) : StartResult()
    }

    private val lock = Any()
    private val activeSockets: MutableSet<Socket> = Collections.synchronizedSet(HashSet())
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private var boundPort: Int? = null

    fun isRunning(): Boolean = synchronized(lock) { serverSocket != null && acceptJob?.isActive == true }

    fun boundPort(): Int? = synchronized(lock) { boundPort }

    fun start(listener: Listener): StartResult = synchronized(lock) {
        if (serverSocket != null) {
            return@synchronized StartResult.AlreadyRunning
        }

        val socket = try {
            ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(bindAddress, config.listenPort))
            }
        } catch (exception: Exception) {
            listener.onReceiverFailed(exception)
            return@synchronized StartResult.Failed(exception)
        }

        val localPort = socket.localPort
        serverSocket = socket
        boundPort = localPort
        acceptJob = coroutineScope.launch(Dispatchers.IO) {
            runAcceptLoop(socket, listener)
        }
        listener.onReceiverStarted(localPort)
        StartResult.Started(localPort)
    }

    fun stop(): Boolean = synchronized(lock) {
        val currentServer = serverSocket ?: return@synchronized false
        serverSocket = null
        boundPort = null
        val job = acceptJob
        acceptJob = null

        try {
            currentServer.close()
        } catch (_: IOException) {
        }
        val snapshot = synchronized(activeSockets) { activeSockets.toList() }
        snapshot.forEach { client ->
            try {
                client.close()
            } catch (_: IOException) {
            }
        }
        job?.cancel()
        true
    }

    private suspend fun runAcceptLoop(
        server: ServerSocket,
        listener: Listener,
    ) {
        try {
            while (currentCoroutineContext().isActive && !server.isClosed) {
                val clientSocket = try {
                    server.accept()
                } catch (_: SocketException) {
                    break
                } catch (_: IOException) {
                    if (server.isClosed) break
                    continue
                }

                activeSockets.add(clientSocket)
                coroutineScope.launch(Dispatchers.IO) {
                    handleClientSocket(clientSocket, listener)
                }
            }
        } finally {
            try {
                if (!server.isClosed) server.close()
            } catch (_: IOException) {
            }
        }
    }

    private suspend fun handleClientSocket(
        socket: Socket,
        listener: Listener,
    ) {
        val sessionKey = "wfd-${UUID.randomUUID()}"
        try {
            socket.soTimeout = config.transferTimeoutMillis.toInt().coerceAtLeast(1_000)
            val input = DataInputStream(BufferedInputStream(socket.getInputStream()))
            val output = DataOutputStream(BufferedOutputStream(socket.getOutputStream()))

            while (currentCoroutineContext().isActive && !socket.isClosed) {
                val recordType = try {
                    input.read()
                } catch (_: EOFException) {
                    break
                }
                if (recordType == -1 || recordType == WifiDirectWireFraming.RECORD_END_OF_BATCH) {
                    break
                }

                when (recordType) {
                    WifiDirectWireFraming.RECORD_PEER_HELLO -> {
                        val remotePort = input.readUnsignedShort()
                        val remoteAddr = socket.inetAddress
                        if (remotePort in 1..65_535 && remoteAddr != null) {
                            listener.onRemotePeerListenEndpoint(remoteAddr, remotePort)
                        }
                    }

                    WifiDirectWireFraming.RECORD_DATA_FRAME -> {
                        val frameLen = input.readInt()
                        if (frameLen <= 0 || frameLen > config.maxFrameBytes) {
                            output.writeByte(WifiDirectWireFraming.ACK_REJECTED)
                            output.flush()
                            break
                        }
                        val frameBytes = ByteArray(frameLen)
                        input.readFully(frameBytes)

                        val outcome = ingressBridge.onIncomingFrameChunk(sessionKey, frameBytes)
                        val ack = when (outcome) {
                            is MeshIngressOutcome.AwaitingMoreChunks -> WifiDirectWireFraming.ACK_AWAITING_MORE
                            is MeshIngressOutcome.Enqueued -> WifiDirectWireFraming.ACK_ENQUEUED
                            is MeshIngressOutcome.Rejected -> WifiDirectWireFraming.ACK_REJECTED
                            is MeshIngressOutcome.Failed -> WifiDirectWireFraming.ACK_FAILED
                        }
                        output.writeByte(ack)
                        output.flush()
                        listener.onEnvelopeIngested(outcome)
                    }

                    else -> {
                        output.writeByte(WifiDirectWireFraming.ACK_REJECTED)
                        output.flush()
                        break
                    }
                }
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: IOException) {
            // Peer closed or timed out; partial fragments cleared in finally.
        } finally {
            ingressBridge.onPeerDisconnected(sessionKey)
            activeSockets.remove(socket)
            try {
                socket.close()
            } catch (_: IOException) {
            }
        }
    }
}

sealed interface WifiDirectTransferResult {
    data class Completed(
        val attemptedCount: Int,
        val succeededCount: Int,
        val failedCount: Int,
        val skippedOrUnclaimedCount: Int,
        val abortedDueToLinkLoss: Boolean = false,
    ) : WifiDirectTransferResult

    object TransferInProgress : WifiDirectTransferResult
    data class ConnectionFailed(val safeReason: String) : WifiDirectTransferResult
}

/**
 * Transfers queued DTN envelopes ([DtnTransportBridge]) over a Wi-Fi Direct TCP socket using
 * bounded `0x5251` framing compatible with [WifiDirectSocketReceiver].
 *
 * Guarantees atomic `TRANSMITTING` claim transitions, explicit receiver ACK verification before
 * marking `onTransmissionSuccess`, batch abort on socket drop, and `NonCancellable` DTN rollback
 * on failure, timeout, rejection, or cancellation.
 */
class WifiDirectSocketSender(
    private val dtnTransportBridge: DtnTransportBridge,
    private val config: WifiDirectEndpointConfig = MeshProtocolConfig.defaultWifiDirectConfig(),
    private val socketFactory: () -> Socket = { Socket() },
) {
    private val transferMutex = Mutex()
    private val activeLock = Any()
    private var activeJob: Job? = null
    private var activeSocket: Socket? = null

    fun isTransferActive(): Boolean = transferMutex.isLocked

    fun cancelActiveTransfers() {
        val (job, socket) = synchronized(activeLock) {
            val j = activeJob
            val s = activeSocket
            activeSocket = null
            j to s
        }
        try {
            socket?.close()
        } catch (_: IOException) {
        }
        job?.cancel(CancellationException("Wi-Fi Direct transfer cancelled"))
    }

    suspend fun flushPendingToEndpoint(
        host: InetAddress,
        port: Int,
        localListenPort: Int? = null,
        sendHelloWhenQueueEmpty: Boolean = false,
        maxBatchCount: Int = DEFAULT_MAX_BATCH_COUNT,
        reachedGateway: Boolean = false,
    ): WifiDirectTransferResult {
        require(port in 1..65_535) { "port must be in 1..65535" }
        require(maxBatchCount > 0) { "maxBatchCount must be > 0" }
        if (!transferMutex.tryLock()) {
            return WifiDirectTransferResult.TransferInProgress
        }

        val callerJob = currentCoroutineContext()[Job]
        synchronized(activeLock) {
            activeJob = callerJob
        }

        return withContext(Dispatchers.IO) {
            try {
                val pending = dtnTransportBridge.getPendingEnvelopesForTransmission(maxBatchCount)
                val shouldOpenForHello = pending.isEmpty() && sendHelloWhenQueueEmpty && localListenPort != null
                if (pending.isEmpty() && !shouldOpenForHello) {
                    return@withContext WifiDirectTransferResult.Completed(
                        attemptedCount = 0,
                        succeededCount = 0,
                        failedCount = 0,
                        skippedOrUnclaimedCount = 0,
                    )
                }

                var connectedSocket: Socket? = null
                var lastConnectFailure: IOException? = null
                for (attempt in 1..MAX_CONNECT_ATTEMPTS) {
                    val candidateSocket = socketFactory()
                    synchronized(activeLock) {
                        activeSocket = candidateSocket
                    }
                    try {
                        candidateSocket.connect(
                            InetSocketAddress(host, port),
                            config.connectTimeoutMillis.toInt().coerceAtLeast(500),
                        )
                        candidateSocket.soTimeout = config.transferTimeoutMillis.toInt().coerceAtLeast(1_000)
                        connectedSocket = candidateSocket
                        break
                    } catch (cancelled: CancellationException) {
                        try {
                            candidateSocket.close()
                        } catch (_: IOException) {
                        }
                        synchronized(activeLock) {
                            if (activeSocket === candidateSocket) activeSocket = null
                        }
                        throw cancelled
                    } catch (io: IOException) {
                        lastConnectFailure = io
                        try {
                            candidateSocket.close()
                        } catch (_: IOException) {
                        }
                        synchronized(activeLock) {
                            if (activeSocket === candidateSocket) activeSocket = null
                        }
                        if (attempt < MAX_CONNECT_ATTEMPTS) {
                            delay(CONNECT_RETRY_DELAY_MILLIS)
                        }
                    }
                }
                val socket = connectedSocket ?: return@withContext WifiDirectTransferResult.ConnectionFailed(
                    safeReason = "Failed to open Wi-Fi Direct TCP socket: ${lastConnectFailure?.javaClass?.simpleName ?: "IOException"}",
                )

                var attempted = 0
                var succeeded = 0
                var failed = 0
                var skipped = 0
                var abortedDueToLinkLoss = false

                socket.use { openSocket ->
                    val output = DataOutputStream(BufferedOutputStream(openSocket.getOutputStream()))
                    val input = DataInputStream(BufferedInputStream(openSocket.getInputStream()))

                    if (localListenPort != null && localListenPort in 1..65_535) {
                        output.writeByte(WifiDirectWireFraming.RECORD_PEER_HELLO)
                        output.writeShort(localListenPort)
                        output.flush()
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
                                maxFrameBytes = config.maxFrameBytes,
                                config = config.frameReassemblyConfig,
                            )
                        } catch (_: IllegalArgumentException) {
                            withContext(NonCancellable) {
                                dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                            }
                            failed++
                            continue
                        }

                        var envelopeOutcome = EnvelopeSendStatus.CONNECTION_LOST
                        try {
                            for ((index, frame) in frames.withIndex()) {
                                output.writeByte(WifiDirectWireFraming.RECORD_DATA_FRAME)
                                output.writeInt(frame.size)
                                output.write(frame)
                                output.flush()

                                val ack = input.readUnsignedByte()
                                val isLast = index == frames.lastIndex
                                when {
                                    ack == WifiDirectWireFraming.ACK_ENQUEUED && isLast -> {
                                        envelopeOutcome = EnvelopeSendStatus.ENQUEUED
                                    }

                                    ack == WifiDirectWireFraming.ACK_AWAITING_MORE && !isLast -> {
                                        // Continue streaming remaining chunks
                                    }

                                    ack == WifiDirectWireFraming.ACK_REJECTED ||
                                        ack == WifiDirectWireFraming.ACK_FAILED -> {
                                        envelopeOutcome = EnvelopeSendStatus.PEER_REJECTED
                                        break
                                    }

                                    else -> {
                                        envelopeOutcome = EnvelopeSendStatus.CONNECTION_LOST
                                        break
                                    }
                                }
                            }
                        } catch (cancelled: CancellationException) {
                            withContext(NonCancellable) {
                                dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                            }
                            throw cancelled
                        } catch (_: IOException) {
                            envelopeOutcome = EnvelopeSendStatus.CONNECTION_LOST
                        }

                        when (envelopeOutcome) {
                            EnvelopeSendStatus.ENQUEUED -> {
                                withContext(NonCancellable) {
                                    dtnTransportBridge.onTransmissionSuccess(
                                        messageId = envelope.messageId,
                                        reachedGateway = reachedGateway,
                                    )
                                }
                                succeeded++
                            }

                            EnvelopeSendStatus.PEER_REJECTED -> {
                                withContext(NonCancellable) {
                                    dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                                }
                                failed++
                            }

                            EnvelopeSendStatus.CONNECTION_LOST -> {
                                withContext(NonCancellable) {
                                    dtnTransportBridge.onTransmissionFailed(envelope.messageId)
                                }
                                failed++
                                abortedDueToLinkLoss = true
                                break
                            }
                        }
                    }

                    if (!abortedDueToLinkLoss) {
                        try {
                            output.writeByte(WifiDirectWireFraming.RECORD_END_OF_BATCH)
                            output.flush()
                        } catch (_: IOException) {
                        }
                    }
                }

                WifiDirectTransferResult.Completed(
                    attemptedCount = attempted,
                    succeededCount = succeeded,
                    failedCount = failed,
                    skippedOrUnclaimedCount = skipped,
                    abortedDueToLinkLoss = abortedDueToLinkLoss,
                )
            } finally {
                synchronized(activeLock) {
                    activeSocket = null
                    if (activeJob === callerJob) {
                        activeJob = null
                    }
                }
                transferMutex.unlock()
            }
        }
    }

    private enum class EnvelopeSendStatus {
        ENQUEUED,
        PEER_REJECTED,
        CONNECTION_LOST,
    }

    companion object {
        const val DEFAULT_MAX_BATCH_COUNT: Int = 20
        private const val MAX_CONNECT_ATTEMPTS: Int = 2
        private const val CONNECT_RETRY_DELAY_MILLIS: Long = 200L
    }
}
