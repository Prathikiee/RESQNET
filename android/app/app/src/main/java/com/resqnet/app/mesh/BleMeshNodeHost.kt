package com.resqnet.app.mesh

import android.bluetooth.BluetoothAdapter
import android.bluetooth.le.ScanSettings
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.os.Build
import android.os.SystemClock
import androidx.core.content.ContextCompat
import com.resqnet.app.dtn.queue.DtnTransportBridge
import com.resqnet.app.mesh.adapter.BleAdapterManager
import com.resqnet.app.mesh.advertiser.BleAdvertiser
import com.resqnet.app.mesh.gatt.BleGattIncomingReceiver
import com.resqnet.app.mesh.gatt.BleGattOutgoingSender
import com.resqnet.app.mesh.gatt.OutboundMeshTransferResult
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.scanner.BlePeer
import com.resqnet.app.mesh.scanner.BleScanner
import com.resqnet.app.security.config.BleMeshEndpointConfig
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.launch
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock
import kotlin.math.min

/**
 * Coordinates RESQNET BLE mesh runtime lifecycle ([BleAdvertiser], [BleScanner],
 * [BleGattIncomingReceiver], and optional [BleGattOutgoingSender]) over an explicit
 * [BleMeshEndpointConfig].
 *
 * Provides:
 * - Atomic startup with rollback on synchronous or asynchronous component failure.
 * - Bounded peer discovery cache with stale pruning and RSSI-prioritized outbound sync.
 * - Per-peer sync cooldown and failure backoff so scans do not spam GATT connections.
 * - Bluetooth adapter `STATE_OFF` / `STATE_ON` lifecycle cleanup and recovery.
 * - Clean teardown on [stop] cancelling in-flight transfers with non-cancellable DTN rollback.
 */
class BleMeshNodeHost internal constructor(
    val config: BleMeshEndpointConfig,
    val advertiser: BleAdvertiser,
    val scanner: BleScanner,
    val gattIncomingReceiver: BleGattIncomingReceiver,
    val gattOutgoingSender: BleGattOutgoingSender? = null,
    private val coroutineScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    private val appContext: Context? = null,
    private val autoSyncDiscoveredPeers: Boolean = gattOutgoingSender != null,
    private val monitorAdapterState: Boolean = appContext != null,
    private val peerSyncCooldownMillis: Long = DEFAULT_PEER_SYNC_COOLDOWN_MILLIS,
    private val peerFailureBackoffBaseMillis: Long = DEFAULT_PEER_FAILURE_BACKOFF_MILLIS,
    private val peerStaleTimeoutMillis: Long = DEFAULT_PEER_STALE_TIMEOUT_MILLIS,
    private val elapsedRealtimeMillis: () -> Long = { SystemClock.elapsedRealtime() },
) {
    constructor(
        context: Context,
        config: BleMeshEndpointConfig,
        ingressBridge: MeshToDtnIngressBridge,
        coroutineScope: CoroutineScope,
        dtnTransportBridge: DtnTransportBridge? = null,
        adapterManager: BleAdapterManager = BleAdapterManager(context),
        autoSyncDiscoveredPeers: Boolean = dtnTransportBridge != null,
    ) : this(
        config = config,
        advertiser = BleAdvertiser(
            context = context,
            serviceUuid = config.serviceUuid,
            adapterManager = adapterManager,
        ),
        scanner = BleScanner(
            context = context,
            serviceUuid = config.serviceUuid,
            adapterManager = adapterManager,
        ),
        gattIncomingReceiver = BleGattIncomingReceiver(
            context = context,
            serviceUuid = config.serviceUuid,
            incomingCharacteristicUuid = config.incomingCharacteristicUuid,
            ingressBridge = ingressBridge,
            coroutineScope = coroutineScope,
            adapterManager = adapterManager,
            maxWriteChunkBytes = config.maxWriteChunkBytes,
        ),
        gattOutgoingSender = dtnTransportBridge?.let { bridge ->
            BleGattOutgoingSender(
                context = context,
                serviceUuid = config.serviceUuid,
                incomingCharacteristicUuid = config.incomingCharacteristicUuid,
                dtnTransportBridge = bridge,
                adapterManager = adapterManager,
                maxWriteChunkBytes = config.maxWriteChunkBytes,
                frameReassemblyConfig = config.frameReassemblyConfig,
            )
        },
        coroutineScope = coroutineScope,
        appContext = context.applicationContext,
        autoSyncDiscoveredPeers = autoSyncDiscoveredPeers,
        monitorAdapterState = true,
    )

    interface Listener {
        fun onGattServerStarted()
        fun onGattServerFailed(errorCode: Int)
        fun onAdvertisingStarted()
        fun onAdvertisingFailed(errorCode: Int)
        fun onPeerUpdated(peer: BlePeer)
        fun onScanFailed(errorCode: Int)
        fun onEnvelopeIngested(outcome: MeshIngressOutcome)
        fun onOutboundTransferCompleted(peer: BlePeer, result: OutboundMeshTransferResult) {}
        fun onAdapterStateChanged(bluetoothEnabled: Boolean) {}
    }

    data class StartReport(
        val gattResult: BleGattIncomingReceiver.StartResult,
        val advertiserResult: BleAdvertiser.StartResult?,
        val scannerResult: BleScanner.StartResult?,
    ) {
        val allAccepted: Boolean
            get() = (gattResult is BleGattIncomingReceiver.StartResult.Starting ||
                gattResult is BleGattIncomingReceiver.StartResult.AlreadyRunning) &&
                (advertiserResult is BleAdvertiser.StartResult.Starting ||
                    advertiserResult is BleAdvertiser.StartResult.AlreadyAdvertising) &&
                (scannerResult is BleScanner.StartResult.Started ||
                    scannerResult is BleScanner.StartResult.AlreadyScanning)
    }

    private data class TrackedPeer(
        var peer: BlePeer,
        var lastSeenMillis: Long,
        var nextAllowedSyncMillis: Long = 0L,
        var consecutiveFailures: Int = 0,
    )

    private data class DesiredRunParams(
        val listener: Listener,
        val scanMode: Int,
        val sdkInt: Int,
    )

    private val lifecycleLock = Any()
    private val peerLock = Any()
    private val syncMutex = Mutex()
    private val peersById = LinkedHashMap<String, TrackedPeer>()

    private var activeSessionToken: Long = 0L
    private var desiredParams: DesiredRunParams? = null
    private var activeSyncJob: Job? = null
    private var adapterStateReceiver: BroadcastReceiver? = null

    fun isRunning(): Boolean = synchronized(lifecycleLock) {
        desiredParams != null &&
            (gattIncomingReceiver.isRunning() || gattIncomingReceiver.isStarting()) &&
            (advertiser.isAdvertising() || advertiser.isStarting()) &&
            scanner.isScanning()
    }

    fun start(
        listener: Listener,
        scanMode: Int = ScanSettings.SCAN_MODE_LOW_POWER,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartReport = synchronized(lifecycleLock) {
        val sessionToken = ++activeSessionToken
        val report = startRadiosLocked(
            sessionToken = sessionToken,
            listener = listener,
            scanMode = scanMode,
            sdkInt = sdkInt,
        )
        if (report.allAccepted) {
            desiredParams = DesiredRunParams(
                listener = listener,
                scanMode = scanMode,
                sdkInt = sdkInt,
            )
            registerAdapterReceiverLocked()
        } else {
            desiredParams = null
            unregisterAdapterReceiverLocked()
        }
        report
    }

    private fun startRadiosLocked(
        sessionToken: Long,
        listener: Listener,
        scanMode: Int,
        sdkInt: Int,
    ): StartReport {
        val gattResult = gattIncomingReceiver.start(
            listener = object : BleGattIncomingReceiver.Listener {
                override fun onGattServerStarted() {
                    if (isCurrentSession(sessionToken)) {
                        listener.onGattServerStarted()
                    }
                }

                override fun onGattServerFailed(errorCode: Int) {
                    val active = synchronized(lifecycleLock) {
                        if (!isCurrentSession(sessionToken)) {
                            false
                        } else {
                            activeSessionToken++
                            desiredParams = null
                            stopRadiosAndTransfersLocked()
                            unregisterAdapterReceiverLocked()
                            true
                        }
                    }
                    if (active) {
                        listener.onGattServerFailed(errorCode)
                    }
                }

                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) {
                    if (isCurrentSession(sessionToken)) {
                        listener.onEnvelopeIngested(outcome)
                    }
                }
            },
            sdkInt = sdkInt,
        )
        if (gattResult !is BleGattIncomingReceiver.StartResult.Starting &&
            gattResult !is BleGattIncomingReceiver.StartResult.AlreadyRunning
        ) {
            return StartReport(
                gattResult = gattResult,
                advertiserResult = null,
                scannerResult = null,
            )
        }

        val advertiserResult = advertiser.start(
            listener = object : BleAdvertiser.Listener {
                override fun onAdvertisingStarted() {
                    if (isCurrentSession(sessionToken)) {
                        listener.onAdvertisingStarted()
                    }
                }

                override fun onAdvertisingFailed(errorCode: Int) {
                    val active = synchronized(lifecycleLock) {
                        if (!isCurrentSession(sessionToken)) {
                            false
                        } else {
                            activeSessionToken++
                            desiredParams = null
                            stopRadiosAndTransfersLocked()
                            unregisterAdapterReceiverLocked()
                            true
                        }
                    }
                    if (active) {
                        listener.onAdvertisingFailed(errorCode)
                    }
                }
            },
        )
        if (advertiserResult !is BleAdvertiser.StartResult.Starting &&
            advertiserResult !is BleAdvertiser.StartResult.AlreadyAdvertising
        ) {
            gattIncomingReceiver.stop()
            return StartReport(
                gattResult = gattResult,
                advertiserResult = advertiserResult,
                scannerResult = null,
            )
        }

        val scannerResult = scanner.start(
            listener = object : BleScanner.Listener {
                override fun onPeerUpdated(peer: BlePeer) {
                    if (!isCurrentSession(sessionToken)) return
                    recordDiscoveredPeer(peer)
                    listener.onPeerUpdated(peer)
                    if (autoSyncDiscoveredPeers && gattOutgoingSender != null) {
                        scheduleOutboundSync(sessionToken)
                    }
                }

                override fun onScanFailed(errorCode: Int) {
                    if (isCurrentSession(sessionToken)) {
                        listener.onScanFailed(errorCode)
                    }
                }
            },
            scanMode = scanMode,
        )
        if (scannerResult !is BleScanner.StartResult.Started &&
            scannerResult !is BleScanner.StartResult.AlreadyScanning
        ) {
            advertiser.stop()
            gattIncomingReceiver.stop()
        }

        return StartReport(
            gattResult = gattResult,
            advertiserResult = advertiserResult,
            scannerResult = scannerResult,
        )
    }

    suspend fun flushQueuedToPeer(
        peer: BlePeer,
        maxBatchCount: Int = BleGattOutgoingSender.DEFAULT_MAX_BATCH_COUNT,
        reachedGateway: Boolean = false,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): OutboundMeshTransferResult? = gattOutgoingSender?.flushPendingToPeer(
        peer = peer,
        maxBatchCount = maxBatchCount,
        reachedGateway = reachedGateway,
        sdkInt = sdkInt,
    )

    fun activePeersSnapshot(): List<BlePeer> {
        val now = elapsedRealtimeMillis()
        return synchronized(peerLock) {
            pruneStalePeersLocked(now)
            peersById.values.map { it.peer }
        }
    }

    fun triggerOutboundSync(forceResetCooldown: Boolean = true) {
        if (gattOutgoingSender == null) return
        val sessionToken = synchronized(lifecycleLock) {
            if (desiredParams == null) return
            activeSessionToken
        }
        if (forceResetCooldown) {
            synchronized(peerLock) {
                peersById.values.forEach { tracked ->
                    if (tracked.consecutiveFailures == 0) {
                        tracked.nextAllowedSyncMillis = 0L
                    }
                }
            }
        }
        scheduleOutboundSync(sessionToken)
    }

    internal fun handleAdapterStateChanged(state: Int) {
        when (state) {
            BluetoothAdapter.STATE_OFF,
            BluetoothAdapter.STATE_TURNING_OFF,
            -> {
                val listener = synchronized(lifecycleLock) {
                    activeSessionToken++
                    stopRadiosAndTransfersLocked()
                    synchronized(peerLock) {
                        peersById.clear()
                    }
                    desiredParams?.listener
                }
                listener?.onAdapterStateChanged(false)
            }

            BluetoothAdapter.STATE_ON -> {
                val params = synchronized(lifecycleLock) {
                    val saved = desiredParams ?: return
                    if (!isRunning()) {
                        val token = ++activeSessionToken
                        val restart = startRadiosLocked(
                            sessionToken = token,
                            listener = saved.listener,
                            scanMode = saved.scanMode,
                            sdkInt = saved.sdkInt,
                        )
                        if (!restart.allAccepted) {
                            // Keep desiredParams null if permanent permission/hardware failure on restart
                            if (restart.gattResult is BleGattIncomingReceiver.StartResult.PermissionRequired ||
                                restart.gattResult is BleGattIncomingReceiver.StartResult.Unsupported
                            ) {
                                desiredParams = null
                                unregisterAdapterReceiverLocked()
                            }
                        }
                    }
                    saved
                }
                params.listener.onAdapterStateChanged(true)
            }
        }
    }

    fun stop() {
        synchronized(lifecycleLock) {
            activeSessionToken++
            desiredParams = null
            unregisterAdapterReceiverLocked()
            stopRadiosAndTransfersLocked()
            synchronized(peerLock) {
                peersById.clear()
            }
        }
    }

    private fun stopRadiosAndTransfersLocked() {
        activeSyncJob?.cancel()
        activeSyncJob = null
        gattOutgoingSender?.cancelActiveTransfers()
        scanner.stop()
        advertiser.stop()
        gattIncomingReceiver.stop()
    }

    private fun isCurrentSession(sessionToken: Long): Boolean =
        synchronized(lifecycleLock) { activeSessionToken == sessionToken }

    private fun recordDiscoveredPeer(peer: BlePeer) {
        val now = elapsedRealtimeMillis()
        synchronized(peerLock) {
            pruneStalePeersLocked(now)
            val existing = peersById[peer.peerId]
            if (existing != null) {
                existing.peer = peer
                existing.lastSeenMillis = now
            } else {
                if (peersById.size >= MAX_TRACKED_PEERS) {
                    val oldestKey = peersById.entries
                        .minByOrNull { it.value.lastSeenMillis }
                        ?.key
                    if (oldestKey != null) {
                        peersById.remove(oldestKey)
                    }
                }
                peersById[peer.peerId] = TrackedPeer(
                    peer = peer,
                    lastSeenMillis = now,
                    nextAllowedSyncMillis = 0L,
                    consecutiveFailures = 0,
                )
            }
        }
    }

    private fun scheduleOutboundSync(sessionToken: Long) {
        val sender = gattOutgoingSender ?: return
        val params = synchronized(lifecycleLock) {
            if (activeSessionToken != sessionToken) return
            if (activeSyncJob?.isActive == true) return
            val desired = desiredParams ?: return
            val job = coroutineScope.launch {
                runOutboundSyncLoop(sessionToken, sender, desired)
            }
            activeSyncJob = job
            desired
        }
        // params consumed inside coroutine
        @Suppress("UNUSED_EXPRESSION")
        params
    }

    private suspend fun runOutboundSyncLoop(
        sessionToken: Long,
        sender: BleGattOutgoingSender,
        params: DesiredRunParams,
    ) {
        syncMutex.withLock {
            while (isCurrentSession(sessionToken)) {
                val now = elapsedRealtimeMillis()
                val candidates = synchronized(peerLock) {
                    pruneStalePeersLocked(now)
                    peersById.values
                        .filter { it.nextAllowedSyncMillis <= now }
                        .sortedByDescending { it.peer.rssi }
                        .map { it.peer }
                }
                if (candidates.isEmpty()) break

                var anyWorkDone = false
                for (peer in candidates) {
                    if (!isCurrentSession(sessionToken)) break
                    val result = try {
                        sender.flushPendingToPeer(
                            peer = peer,
                            maxBatchCount = BleGattOutgoingSender.DEFAULT_MAX_BATCH_COUNT,
                            reachedGateway = false,
                            sdkInt = params.sdkInt,
                        )
                    } catch (cancelled: CancellationException) {
                        throw cancelled
                    } catch (_: Exception) {
                        null
                    } ?: continue

                    if (result is OutboundMeshTransferResult.TransferInProgress) {
                        continue
                    }

                    updatePeerCooldown(peer.peerId, result)
                    if (isCurrentSession(sessionToken)) {
                        params.listener.onOutboundTransferCompleted(peer, result)
                    }

                    if (result is OutboundMeshTransferResult.Completed && result.succeededCount > 0) {
                        anyWorkDone = true
                    }
                }
                if (!anyWorkDone) break
            }
        }
    }

    private fun updatePeerCooldown(
        peerId: String,
        result: OutboundMeshTransferResult,
    ) {
        val now = elapsedRealtimeMillis()
        synchronized(peerLock) {
            val tracked = peersById[peerId] ?: return
            when (result) {
                is OutboundMeshTransferResult.Completed -> {
                    if (result.abortedDueToLinkLoss || (result.failedCount > 0 && result.succeededCount == 0)) {
                        tracked.consecutiveFailures++
                        val shift = min(tracked.consecutiveFailures - 1, 4)
                        val backoff = min(
                            MAX_PEER_BACKOFF_MILLIS,
                            peerFailureBackoffBaseMillis * (1L shl shift),
                        )
                        tracked.nextAllowedSyncMillis = now + backoff
                    } else {
                        tracked.consecutiveFailures = 0
                        tracked.nextAllowedSyncMillis = now + peerSyncCooldownMillis
                    }
                }

                OutboundMeshTransferResult.BluetoothDisabled,
                OutboundMeshTransferResult.Unsupported,
                is OutboundMeshTransferResult.PermissionRequired,
                -> {
                    tracked.nextAllowedSyncMillis = now + MAX_PEER_BACKOFF_MILLIS
                }

                OutboundMeshTransferResult.TransferInProgress -> Unit
            }
        }
    }

    private fun pruneStalePeersLocked(nowMillis: Long) {
        val iterator = peersById.entries.iterator()
        while (iterator.hasNext()) {
            val entry = iterator.next()
            if (nowMillis - entry.value.lastSeenMillis > peerStaleTimeoutMillis) {
                iterator.remove()
            }
        }
    }

    private fun registerAdapterReceiverLocked() {
        val ctx = appContext ?: return
        if (!monitorAdapterState || adapterStateReceiver != null) return
        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                if (intent?.action != BluetoothAdapter.ACTION_STATE_CHANGED) return
                val state = intent.getIntExtra(BluetoothAdapter.EXTRA_STATE, BluetoothAdapter.ERROR)
                handleAdapterStateChanged(state)
            }
        }
        try {
            ContextCompat.registerReceiver(
                ctx,
                receiver,
                IntentFilter(BluetoothAdapter.ACTION_STATE_CHANGED),
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )
            adapterStateReceiver = receiver
        } catch (_: Exception) {
        }
    }

    private fun unregisterAdapterReceiverLocked() {
        val ctx = appContext ?: return
        val receiver = adapterStateReceiver ?: return
        adapterStateReceiver = null
        try {
            ctx.unregisterReceiver(receiver)
        } catch (_: IllegalArgumentException) {
        }
    }

    companion object {
        const val MAX_TRACKED_PEERS: Int = 32
        const val DEFAULT_PEER_SYNC_COOLDOWN_MILLIS: Long = 5_000L
        const val DEFAULT_PEER_FAILURE_BACKOFF_MILLIS: Long = 5_000L
        const val MAX_PEER_BACKOFF_MILLIS: Long = 60_000L
        const val DEFAULT_PEER_STALE_TIMEOUT_MILLIS: Long = 45_000L
    }
}
