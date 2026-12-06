package com.resqnet.app.mesh.wifidirect

import android.content.Context
import android.os.Build
import android.os.SystemClock
import com.resqnet.app.dtn.queue.DtnTransportBridge
import com.resqnet.app.mesh.config.MeshProtocolConfig
import com.resqnet.app.mesh.config.WifiDirectEndpointConfig
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import java.net.InetAddress
import kotlin.math.min

/**
 * Coordinates RESQNET Wi-Fi Direct runtime lifecycle ([WifiDirectSocketReceiver],
 * [WifiDirectDiscoveryManager], [WifiDirectConnectionManager], and optional [WifiDirectSocketSender])
 * over an explicit [WifiDirectEndpointConfig].
 */
class WifiDirectNodeHost internal constructor(
    val config: WifiDirectEndpointConfig,
    val adapterManager: WifiDirectAdapterManager,
    val socketReceiver: WifiDirectSocketReceiver,
    val discoveryManager: WifiDirectDiscoveryManager,
    val connectionManager: WifiDirectConnectionManager,
    val socketSender: WifiDirectSocketSender? = null,
    private val coroutineScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    private val autoConnectAndSync: Boolean = socketSender != null,
    private val peerCooldownMillis: Long = DEFAULT_PEER_COOLDOWN_MILLIS,
    private val elapsedRealtimeMillis: () -> Long = { SystemClock.elapsedRealtime() },
) {
    constructor(
        context: Context,
        config: WifiDirectEndpointConfig = MeshProtocolConfig.defaultWifiDirectConfig(),
        ingressBridge: MeshToDtnIngressBridge,
        coroutineScope: CoroutineScope,
        dtnTransportBridge: DtnTransportBridge? = null,
        adapterManager: WifiDirectAdapterManager = WifiDirectAdapterManager(context),
        autoConnectAndSync: Boolean = dtnTransportBridge != null,
    ) : this(
        config = config,
        adapterManager = adapterManager,
        socketReceiver = WifiDirectSocketReceiver(
            ingressBridge = ingressBridge,
            coroutineScope = coroutineScope,
            config = config,
        ),
        discoveryManager = WifiDirectDiscoveryManager(
            context = context,
            serviceInstanceName = config.serviceInstanceName,
            serviceType = config.serviceType,
            adapterManager = adapterManager,
        ),
        connectionManager = WifiDirectConnectionManager(
            context = context,
            adapterManager = adapterManager,
        ),
        socketSender = dtnTransportBridge?.let { bridge ->
            WifiDirectSocketSender(
                dtnTransportBridge = bridge,
                config = config,
            )
        },
        coroutineScope = coroutineScope,
        autoConnectAndSync = autoConnectAndSync,
    )

    interface Listener {
        fun onReceiverStarted(boundPort: Int)
        fun onReceiverFailed(cause: Exception)
        fun onDiscoveryStarted()
        fun onDiscoveryFailed(reasonCode: Int)
        fun onPeerUpdated(peer: WifiDirectPeer)
        fun onConnected(connectionInfo: WifiDirectConnectionInfo)
        fun onConnectionFailed(reasonCode: Int)
        fun onDisconnected()
        fun onEnvelopeIngested(outcome: MeshIngressOutcome)
        fun onOutboundTransferCompleted(result: WifiDirectTransferResult) {}
        fun onP2pStateChanged(enabled: Boolean) {}
    }

    data class StartReport(
        val receiverResult: WifiDirectSocketReceiver.StartResult?,
        val connectionMonitorResult: WifiDirectConnectionManager.StartResult?,
        val discoveryResult: WifiDirectDiscoveryManager.StartResult?,
    ) {
        val allAccepted: Boolean
            get() = (receiverResult is WifiDirectSocketReceiver.StartResult.Started ||
                receiverResult is WifiDirectSocketReceiver.StartResult.AlreadyRunning) &&
                (connectionMonitorResult is WifiDirectConnectionManager.StartResult.Started ||
                    connectionMonitorResult is WifiDirectConnectionManager.StartResult.AlreadyRunning) &&
                (discoveryResult is WifiDirectDiscoveryManager.StartResult.Starting ||
                    discoveryResult is WifiDirectDiscoveryManager.StartResult.AlreadyDiscovering)
    }

    private data class TrackedPeer(
        var peer: WifiDirectPeer,
        var lastSeenMillis: Long,
        var nextAllowedAttemptMillis: Long = 0L,
        var consecutiveFailures: Int = 0,
    )

    private data class RemoteTcpEndpoint(
        val address: InetAddress,
        val port: Int,
    )

    private val lifecycleLock = Any()
    private val peerLock = Any()
    private val syncMutex = Mutex()
    private val peersById = LinkedHashMap<String, TrackedPeer>()
    private val activeTransferJobs: MutableSet<Job> = java.util.Collections.synchronizedSet(HashSet())

    private var sessionToken: Long = 0L
    private var activeListener: Listener? = null
    private var activeSdkInt: Int = Build.VERSION.SDK_INT
    private var remoteClientEndpoint: RemoteTcpEndpoint? = null

    fun isRunning(): Boolean = synchronized(lifecycleLock) {
        activeListener != null &&
            socketReceiver.isRunning() &&
            (discoveryManager.isDiscovering() || discoveryManager.isStarting())
    }

    fun start(
        listener: Listener,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartReport = synchronized(lifecycleLock) {
        val token = ++sessionToken
        activeSdkInt = sdkInt

        val adapterStatus = adapterManager.getStatus(sdkInt)
        when (adapterStatus.state) {
            WifiDirectAdapterManager.State.UNSUPPORTED -> {
                return@synchronized StartReport(
                    receiverResult = null,
                    connectionMonitorResult = WifiDirectConnectionManager.StartResult.Unsupported,
                    discoveryResult = WifiDirectDiscoveryManager.StartResult.Unsupported,
                )
            }

            WifiDirectAdapterManager.State.PERMISSION_REQUIRED -> {
                return@synchronized StartReport(
                    receiverResult = null,
                    connectionMonitorResult = WifiDirectConnectionManager.StartResult.PermissionRequired(
                        adapterStatus.missingPermissions,
                    ),
                    discoveryResult = WifiDirectDiscoveryManager.StartResult.PermissionRequired(
                        adapterStatus.missingPermissions,
                    ),
                )
            }

            WifiDirectAdapterManager.State.WIFI_DISABLED -> {
                return@synchronized StartReport(
                    receiverResult = null,
                    connectionMonitorResult = WifiDirectConnectionManager.StartResult.WifiDisabled,
                    discoveryResult = WifiDirectDiscoveryManager.StartResult.WifiDisabled,
                )
            }

            WifiDirectAdapterManager.State.READY -> Unit
        }

        val receiverResult = socketReceiver.start(
            object : WifiDirectSocketReceiver.Listener {
                override fun onReceiverStarted(boundPort: Int) {
                    if (isCurrentSession(token)) {
                        listener.onReceiverStarted(boundPort)
                    }
                }

                override fun onReceiverFailed(cause: Exception) {
                    if (isCurrentSession(token)) {
                        listener.onReceiverFailed(cause)
                    }
                }

                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) {
                    if (isCurrentSession(token)) {
                        listener.onEnvelopeIngested(outcome)
                    }
                }

                override fun onRemotePeerListenEndpoint(address: InetAddress, listenPort: Int) {
                    if (!isCurrentSession(token)) return
                    val endpoint = RemoteTcpEndpoint(address, listenPort)
                    synchronized(lifecycleLock) {
                        remoteClientEndpoint = endpoint
                    }
                    if (autoConnectAndSync && socketSender != null) {
                        launchEndpointFlush(token, endpoint.address, endpoint.port, localListenPort = null, sendHello = false, listener = listener)
                    }
                }
            },
        )
        val advertisedPort = when (receiverResult) {
            is WifiDirectSocketReceiver.StartResult.Started -> receiverResult.boundPort
            WifiDirectSocketReceiver.StartResult.AlreadyRunning -> socketReceiver.boundPort() ?: config.listenPort
            is WifiDirectSocketReceiver.StartResult.Failed -> {
                return@synchronized StartReport(receiverResult, null, null)
            }
        }

        val connectionMonitorResult = connectionManager.start(
            listener = object : WifiDirectConnectionManager.Listener {
                override fun onConnected(connectionInfo: WifiDirectConnectionInfo) {
                    if (!isCurrentSession(token)) return
                    listener.onConnected(connectionInfo)
                    if (autoConnectAndSync && socketSender != null &&
                        connectionInfo.role == WifiDirectConnectionRole.CLIENT
                    ) {
                        val targetPort = connectionInfo.peerServicePort ?: config.listenPort
                        val localPort = socketReceiver.boundPort()
                        launchEndpointFlush(
                            token = token,
                            host = connectionInfo.groupOwnerAddress,
                            port = targetPort,
                            localListenPort = localPort,
                            sendHello = true,
                            listener = listener,
                        )
                    }
                }

                override fun onConnectionFailed(reasonCode: Int) {
                    if (!isCurrentSession(token)) return
                    listener.onConnectionFailed(reasonCode)
                }

                override fun onDisconnected() {
                    if (!isCurrentSession(token)) return
                    synchronized(lifecycleLock) {
                        remoteClientEndpoint = null
                    }
                    socketSender?.cancelActiveTransfers()
                    listener.onDisconnected()
                }
            },
            sdkInt = sdkInt,
        )
        if (connectionMonitorResult !is WifiDirectConnectionManager.StartResult.Started &&
            connectionMonitorResult !is WifiDirectConnectionManager.StartResult.AlreadyRunning
        ) {
            socketReceiver.stop()
            return@synchronized StartReport(receiverResult, connectionMonitorResult, null)
        }

        val discoveryResult = discoveryManager.start(
            advertisedPort = advertisedPort,
            listener = object : WifiDirectDiscoveryManager.Listener {
                override fun onDiscoveryStarted() {
                    if (isCurrentSession(token)) {
                        listener.onDiscoveryStarted()
                    }
                }

                override fun onDiscoveryFailed(reasonCode: Int) {
                    val active = synchronized(lifecycleLock) {
                        if (!isCurrentSession(token)) {
                            false
                        } else {
                            sessionToken++
                            activeListener = null
                            stopComponentsLocked()
                            true
                        }
                    }
                    if (active) {
                        listener.onDiscoveryFailed(reasonCode)
                    }
                }

                override fun onPeerUpdated(peer: WifiDirectPeer) {
                    if (!isCurrentSession(token)) return
                    recordDiscoveredPeer(peer)
                    listener.onPeerUpdated(peer)
                    if (autoConnectAndSync &&
                        socketSender != null &&
                        connectionManager.connectionState() == WifiDirectConnectionManager.ConnectionState.DISCONNECTED
                    ) {
                        maybeConnectBestPeer(sdkInt)
                    }
                }

                override fun onP2pStateChanged(enabled: Boolean) {
                    if (!isCurrentSession(token)) return
                    if (!enabled) {
                        synchronized(lifecycleLock) {
                            remoteClientEndpoint = null
                        }
                        socketSender?.cancelActiveTransfers()
                        connectionManager.disconnect()
                    }
                    listener.onP2pStateChanged(enabled)
                }
            },
            sdkInt = sdkInt,
        )
        if (discoveryResult !is WifiDirectDiscoveryManager.StartResult.Starting &&
            discoveryResult !is WifiDirectDiscoveryManager.StartResult.AlreadyDiscovering
        ) {
            connectionManager.stop()
            socketReceiver.stop()
            return@synchronized StartReport(receiverResult, connectionMonitorResult, discoveryResult)
        }

        activeListener = listener
        StartReport(receiverResult, connectionMonitorResult, discoveryResult)
    }

    suspend fun flushQueuedToEndpoint(
        host: InetAddress,
        port: Int,
        localListenPort: Int? = socketReceiver.boundPort(),
        sendHelloWhenQueueEmpty: Boolean = false,
        maxBatchCount: Int = WifiDirectSocketSender.DEFAULT_MAX_BATCH_COUNT,
        reachedGateway: Boolean = false,
    ): WifiDirectTransferResult? = socketSender?.flushPendingToEndpoint(
        host = host,
        port = port,
        localListenPort = localListenPort,
        sendHelloWhenQueueEmpty = sendHelloWhenQueueEmpty,
        maxBatchCount = maxBatchCount,
        reachedGateway = reachedGateway,
    )

    fun triggerOutboundSync() {
        if (socketSender == null) return
        val (token, listener, clientEndpoint, connInfo) = synchronized(lifecycleLock) {
            val l = activeListener ?: return
            Quad(sessionToken, l, remoteClientEndpoint, connectionManager.currentConnectionInfo())
        }
        when {
            connInfo?.role == WifiDirectConnectionRole.CLIENT -> {
                val targetPort = connInfo.peerServicePort ?: config.listenPort
                launchEndpointFlush(
                    token = token,
                    host = connInfo.groupOwnerAddress,
                    port = targetPort,
                    localListenPort = socketReceiver.boundPort(),
                    sendHello = true,
                    listener = listener,
                )
            }

            connInfo?.role == WifiDirectConnectionRole.GROUP_OWNER && clientEndpoint != null -> {
                launchEndpointFlush(
                    token = token,
                    host = clientEndpoint.address,
                    port = clientEndpoint.port,
                    localListenPort = null,
                    sendHello = false,
                    listener = listener,
                )
            }

            connectionManager.connectionState() == WifiDirectConnectionManager.ConnectionState.DISCONNECTED -> {
                maybeConnectBestPeer(activeSdkInt, resetCooldown = true)
            }
        }
    }

    fun activePeersSnapshot(): List<WifiDirectPeer> {
        val now = elapsedRealtimeMillis()
        return synchronized(peerLock) {
            pruneStalePeersLocked(now)
            peersById.values.map { it.peer }
        }
    }

    fun stop() {
        synchronized(lifecycleLock) {
            sessionToken++
            activeListener = null
            remoteClientEndpoint = null
            stopComponentsLocked()
            synchronized(peerLock) {
                peersById.clear()
            }
        }
    }

    private fun stopComponentsLocked() {
        val jobsSnapshot = synchronized(activeTransferJobs) { activeTransferJobs.toList() }
        jobsSnapshot.forEach { it.cancel() }
        activeTransferJobs.clear()
        socketSender?.cancelActiveTransfers()
        discoveryManager.stop()
        connectionManager.stop()
        socketReceiver.stop()
    }

    private fun isCurrentSession(token: Long): Boolean =
        synchronized(lifecycleLock) { sessionToken == token }

    private fun recordDiscoveredPeer(peer: WifiDirectPeer) {
        val now = elapsedRealtimeMillis()
        synchronized(peerLock) {
            pruneStalePeersLocked(now)
            val existing = peersById[peer.peerId]
            if (existing != null) {
                existing.peer = peer
                existing.lastSeenMillis = now
            } else {
                if (peersById.size >= MAX_TRACKED_PEERS) {
                    val oldestKey = peersById.entries.minByOrNull { it.value.lastSeenMillis }?.key
                    if (oldestKey != null) peersById.remove(oldestKey)
                }
                peersById[peer.peerId] = TrackedPeer(peer = peer, lastSeenMillis = now)
            }
        }
    }

    private fun maybeConnectBestPeer(
        sdkInt: Int,
        resetCooldown: Boolean = false,
    ) {
        val now = elapsedRealtimeMillis()
        val candidate = synchronized(peerLock) {
            pruneStalePeersLocked(now)
            if (resetCooldown) {
                peersById.values.forEach {
                    if (it.consecutiveFailures == 0) it.nextAllowedAttemptMillis = 0L
                }
            }
            peersById.values
                .filter { it.nextAllowedAttemptMillis <= now }
                .maxByOrNull { it.peer.lastSeenElapsedRealtimeNanos }
        } ?: return

        val res = connectionManager.connect(candidate.peer, sdkInt = sdkInt)
        synchronized(peerLock) {
            val tracked = peersById[candidate.peer.peerId] ?: return@synchronized
            when (res) {
                WifiDirectConnectionManager.ConnectResult.Connecting -> {
                    tracked.nextAllowedAttemptMillis = now + peerCooldownMillis
                }
                WifiDirectConnectionManager.ConnectResult.AlreadyConnectedOrConnecting -> Unit
                else -> {
                    tracked.consecutiveFailures++
                    val shift = min(tracked.consecutiveFailures - 1, 4)
                    tracked.nextAllowedAttemptMillis = now + min(MAX_BACKOFF_MILLIS, peerCooldownMillis * (1L shl shift))
                }
            }
        }
    }

    private fun launchEndpointFlush(
        token: Long,
        host: InetAddress,
        port: Int,
        localListenPort: Int?,
        sendHello: Boolean,
        listener: Listener,
    ) {
        val sender = socketSender ?: return
        synchronized(lifecycleLock) {
            if (!isCurrentSession(token)) return
            val job = coroutineScope.launch {
                syncMutex.withLock {
                    if (!isCurrentSession(token)) return@withLock
                    val result = try {
                        sender.flushPendingToEndpoint(
                            host = host,
                            port = port,
                            localListenPort = localListenPort,
                            sendHelloWhenQueueEmpty = sendHello,
                        )
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        null
                    } ?: return@withLock

                    if (isCurrentSession(token)) {
                        listener.onOutboundTransferCompleted(result)
                    }
                }
            }
            activeTransferJobs.add(job)
            job.invokeOnCompletion {
                activeTransferJobs.remove(job)
            }
        }
    }

    private fun pruneStalePeersLocked(nowMillis: Long) {
        val iterator = peersById.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (nowMillis - entry.value.lastSeenMillis > DEFAULT_PEER_STALE_TIMEOUT_MILLIS) {
                iterator.remove()
            }
        }
    }

    private data class Quad<A, B, C, D>(val first: A, val second: B, val third: C, val fourth: D)

    companion object {
        const val MAX_TRACKED_PEERS: Int = 32
        const val DEFAULT_PEER_COOLDOWN_MILLIS: Long = 10_000L
        const val MAX_BACKOFF_MILLIS: Long = 60_000L
        const val DEFAULT_PEER_STALE_TIMEOUT_MILLIS: Long = 60_000L
    }
}
