package com.resqnet.app.mesh.wifidirect

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.p2p.WifiP2pDevice
import android.net.wifi.p2p.WifiP2pManager
import android.net.wifi.p2p.nsd.WifiP2pDnsSdServiceInfo
import android.net.wifi.p2p.nsd.WifiP2pDnsSdServiceRequest
import android.os.Build
import android.os.Looper
import android.os.SystemClock
import androidx.core.content.ContextCompat
import com.resqnet.app.mesh.config.MeshProtocolConfig
import java.util.UUID

/**
 * Privacy-preserving Wi-Fi Direct peer model.
 *
 * [peerId] is an ephemeral per-session identifier; [deviceAddress] is strictly internal and is
 * never exposed in public properties or `toString()`.
 */
class WifiDirectPeer internal constructor(
    val peerId: String,
    val servicePort: Int,
    val lastSeenElapsedRealtimeNanos: Long,
    val isServiceVerified: Boolean,
    internal val deviceAddress: String,
) {
    override fun toString(): String =
        "WifiDirectPeer(peerId=$peerId, servicePort=$servicePort, isServiceVerified=$isServiceVerified)"
}

internal class WifiP2pUnavailableException :
    Exception("Wi-Fi Direct P2P manager or channel is unavailable")

internal interface WifiP2pDiscoveryController {
    interface Callback {
        fun onStarted()
        fun onStartFailed(reasonCode: Int)
        fun onServicePeerFound(
            deviceAddress: String,
            servicePort: Int,
            timestampNanos: Long,
        )

        fun onP2pStateChanged(enabled: Boolean)
        fun onDiscoveryFailed(reasonCode: Int)
    }

    fun start(
        serviceInstanceName: String,
        serviceType: String,
        advertisedPort: Int,
        callback: Callback,
    )

    fun stop(callback: Callback)
}

internal class AndroidWifiP2pDiscoveryController(
    context: Context,
) : WifiP2pDiscoveryController {

    private val appContext = context.applicationContext
    private val lock = Any()

    private data class ActiveDiscovery(
        val manager: WifiP2pManager,
        val channel: WifiP2pManager.Channel,
        val localService: WifiP2pDnsSdServiceInfo,
        val serviceRequest: WifiP2pDnsSdServiceRequest,
        val receiver: BroadcastReceiver,
        val callback: WifiP2pDiscoveryController.Callback,
    )

    private var activeDiscovery: ActiveDiscovery? = null

    @SuppressLint("MissingPermission")
    override fun start(
        serviceInstanceName: String,
        serviceType: String,
        advertisedPort: Int,
        callback: WifiP2pDiscoveryController.Callback,
    ) {
        val manager = appContext.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
            ?: throw WifiP2pUnavailableException()

        val channel = manager.initialize(
            appContext,
            Looper.getMainLooper(),
        ) {
            val failedCallback = synchronized(lock) {
                val current = activeDiscovery
                if (current?.callback === callback) {
                    activeDiscovery = null
                    unregisterReceiverQuietly(current.receiver)
                    callback
                } else {
                    null
                }
            }
            failedCallback?.onDiscoveryFailed(WifiP2pManager.ERROR)
        } ?: throw WifiP2pUnavailableException()

        val txtRecord = mapOf(
            "v" to "1",
            "proto" to "RQW1",
            "port" to advertisedPort.toString(),
        )
        val localService = WifiP2pDnsSdServiceInfo.newInstance(
            serviceInstanceName,
            serviceType,
            txtRecord,
        )
        val serviceRequest = WifiP2pDnsSdServiceRequest.newInstance(serviceType)

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION -> {
                        val state = intent.getIntExtra(
                            WifiP2pManager.EXTRA_WIFI_STATE,
                            WifiP2pManager.WIFI_P2P_STATE_DISABLED,
                        )
                        callback.onP2pStateChanged(state == WifiP2pManager.WIFI_P2P_STATE_ENABLED)
                    }

                    WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION -> {
                        val current = synchronized(lock) { activeDiscovery }
                        if (current?.callback === callback) {
                            try {
                                current.manager.discoverServices(current.channel, null)
                            } catch (_: SecurityException) {
                            }
                        }
                    }
                }
            }
        }

        val discoveredPortsByAddress = HashMap<String, Int>()
        manager.setDnsSdResponseListeners(
            channel,
            { _, registrationType, srcDevice: WifiP2pDevice ->
                if (!registrationType.startsWith(serviceType, ignoreCase = true)) return@setDnsSdResponseListeners
                val addr = srcDevice.deviceAddress ?: return@setDnsSdResponseListeners
                val port = synchronized(discoveredPortsByAddress) {
                    discoveredPortsByAddress[addr] ?: MeshProtocolConfig.WIFI_DIRECT_DEFAULT_PORT
                }
                callback.onServicePeerFound(addr, port, SystemClock.elapsedRealtimeNanos())
            },
            { fullDomainName, txtRecordMap, srcDevice: WifiP2pDevice ->
                if (!fullDomainName.contains(serviceType, ignoreCase = true)) return@setDnsSdResponseListeners
                val addr = srcDevice.deviceAddress ?: return@setDnsSdResponseListeners
                val parsedPort = txtRecordMap["port"]?.toIntOrNull()?.takeIf { it in 1..65_535 }
                    ?: MeshProtocolConfig.WIFI_DIRECT_DEFAULT_PORT
                synchronized(discoveredPortsByAddress) {
                    discoveredPortsByAddress[addr] = parsedPort
                }
                callback.onServicePeerFound(addr, parsedPort, SystemClock.elapsedRealtimeNanos())
            },
        )

        synchronized(lock) {
            check(activeDiscovery == null) {
                "A Wi-Fi Direct discovery session is already active"
            }

            ContextCompat.registerReceiver(
                appContext,
                receiver,
                IntentFilter().apply {
                    addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
                    addAction(WifiP2pManager.WIFI_P2P_PEERS_CHANGED_ACTION)
                },
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )

            activeDiscovery = ActiveDiscovery(
                manager = manager,
                channel = channel,
                localService = localService,
                serviceRequest = serviceRequest,
                receiver = receiver,
                callback = callback,
            )

            try {
                manager.clearLocalServices(
                    channel,
                    object : WifiP2pManager.ActionListener {
                        override fun onSuccess() {
                            addLocalServiceAndStartDiscovery(
                                manager = manager,
                                channel = channel,
                                localService = localService,
                                serviceRequest = serviceRequest,
                                callback = callback,
                            )
                        }

                        override fun onFailure(reason: Int) {
                            addLocalServiceAndStartDiscovery(
                                manager = manager,
                                channel = channel,
                                localService = localService,
                                serviceRequest = serviceRequest,
                                callback = callback,
                            )
                        }
                    },
                )
            } catch (exception: Exception) {
                activeDiscovery = null
                unregisterReceiverQuietly(receiver)
                closeChannelQuietly(channel)
                throw exception
            }
        }
    }

    @SuppressLint("MissingPermission")
    private fun addLocalServiceAndStartDiscovery(
        manager: WifiP2pManager,
        channel: WifiP2pManager.Channel,
        localService: WifiP2pDnsSdServiceInfo,
        serviceRequest: WifiP2pDnsSdServiceRequest,
        callback: WifiP2pDiscoveryController.Callback,
    ) {
        if (synchronized(lock) { activeDiscovery?.callback !== callback }) return
        try {
            manager.addLocalService(
                channel,
                localService,
                object : WifiP2pManager.ActionListener {
                    override fun onSuccess() {
                        if (synchronized(lock) { activeDiscovery?.callback !== callback }) return
                        manager.clearServiceRequests(
                            channel,
                            object : WifiP2pManager.ActionListener {
                                override fun onSuccess() = registerServiceRequestAndDiscover(
                                    manager,
                                    channel,
                                    serviceRequest,
                                    callback,
                                )

                                override fun onFailure(reason: Int) = registerServiceRequestAndDiscover(
                                    manager,
                                    channel,
                                    serviceRequest,
                                    callback,
                                )
                            },
                        )
                    }

                    override fun onFailure(reason: Int) {
                        abortStartup(callback, reason)
                    }
                },
            )
        } catch (_: SecurityException) {
            abortStartup(callback, WifiP2pManager.ERROR)
        }
    }

    @SuppressLint("MissingPermission")
    private fun registerServiceRequestAndDiscover(
        manager: WifiP2pManager,
        channel: WifiP2pManager.Channel,
        serviceRequest: WifiP2pDnsSdServiceRequest,
        callback: WifiP2pDiscoveryController.Callback,
    ) {
        if (synchronized(lock) { activeDiscovery?.callback !== callback }) return
        try {
            manager.addServiceRequest(
                channel,
                serviceRequest,
                object : WifiP2pManager.ActionListener {
                    override fun onSuccess() {
                        if (synchronized(lock) { activeDiscovery?.callback !== callback }) return
                        manager.discoverServices(
                            channel,
                            object : WifiP2pManager.ActionListener {
                                override fun onSuccess() {
                                    callback.onStarted()
                                }

                                override fun onFailure(reason: Int) {
                                    abortStartup(callback, reason)
                                }
                            },
                        )
                    }

                    override fun onFailure(reason: Int) {
                        abortStartup(callback, reason)
                    }
                },
            )
        } catch (_: SecurityException) {
            abortStartup(callback, WifiP2pManager.ERROR)
        }
    }

    private fun abortStartup(
        callback: WifiP2pDiscoveryController.Callback,
        reason: Int,
    ) {
        val current = synchronized(lock) {
            val active = activeDiscovery
            if (active?.callback !== callback) {
                null
            } else {
                activeDiscovery = null
                active
            }
        }
        if (current != null) {
            cleanupSession(current)
            callback.onStartFailed(reason)
        }
    }

    override fun stop(callback: WifiP2pDiscoveryController.Callback) {
        val current = synchronized(lock) {
            val active = activeDiscovery
            if (active?.callback !== callback) {
                null
            } else {
                activeDiscovery = null
                active
            }
        } ?: return
        cleanupSession(current)
    }

    @SuppressLint("MissingPermission")
    private fun cleanupSession(session: ActiveDiscovery) {
        unregisterReceiverQuietly(session.receiver)
        try {
            session.manager.stopPeerDiscovery(session.channel, null)
        } catch (_: SecurityException) {
        }
        try {
            session.manager.clearServiceRequests(session.channel, null)
        } catch (_: SecurityException) {
        }
        try {
            session.manager.removeLocalService(session.channel, session.localService, null)
        } catch (_: SecurityException) {
        }
        closeChannelQuietly(session.channel)
    }

    private fun unregisterReceiverQuietly(receiver: BroadcastReceiver) {
        try {
            appContext.unregisterReceiver(receiver)
        } catch (_: IllegalArgumentException) {
        }
    }

    private fun closeChannelQuietly(channel: WifiP2pManager.Channel) {
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            try {
                channel.close()
            } catch (_: Exception) {
            }
        }
    }
}

/**
 * RESQNET Wi-Fi Direct peer and DNS-SD service discovery manager.
 *
 * Advertises `_resqnet._tcp` with no static device identifiers or SOS data, and maps discovered
 * peer addresses strictly internally to ephemeral session [WifiDirectPeer.peerId] values.
 */
class WifiDirectDiscoveryManager internal constructor(
    private val serviceInstanceName: String,
    private val serviceType: String,
    private val adapterManager: WifiDirectAdapterManager,
    private val discoveryController: WifiP2pDiscoveryController,
) {
    constructor(
        context: Context,
        serviceInstanceName: String = MeshProtocolConfig.WIFI_DIRECT_SERVICE_INSTANCE_NAME,
        serviceType: String = MeshProtocolConfig.WIFI_DIRECT_SERVICE_TYPE,
        adapterManager: WifiDirectAdapterManager = WifiDirectAdapterManager(context),
    ) : this(
        serviceInstanceName = serviceInstanceName,
        serviceType = serviceType,
        adapterManager = adapterManager,
        discoveryController = AndroidWifiP2pDiscoveryController(context),
    )

    interface Listener {
        fun onDiscoveryStarted()
        fun onDiscoveryFailed(reasonCode: Int)
        fun onPeerUpdated(peer: WifiDirectPeer)
        fun onP2pStateChanged(enabled: Boolean) {}
    }

    sealed class StartResult {
        object Starting : StartResult()
        object AlreadyDiscovering : StartResult()
        object Unsupported : StartResult()
        object WifiDisabled : StartResult()
        object ServiceUnavailable : StartResult()
        data class PermissionRequired(val missingPermissions: List<String>) : StartResult()
        data class Failed(val cause: Exception) : StartResult()
    }

    private enum class State {
        STOPPED,
        STARTING,
        DISCOVERING,
    }

    private data class DiscoverySession(
        val id: Long,
        val listener: Listener,
        val callback: WifiP2pDiscoveryController.Callback,
        val peerIdsByAddress: MutableMap<String, String> = HashMap(),
    )

    private val lock = Any()
    private val operationLock = Any()

    private var nextSessionId = 1L
    private var activeSession: DiscoverySession? = null
    private var state = State.STOPPED

    fun isDiscovering(): Boolean = synchronized(lock) { state == State.DISCOVERING }

    fun isStarting(): Boolean = synchronized(lock) { state == State.STARTING }

    fun start(
        advertisedPort: Int,
        listener: Listener,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartResult = synchronized(operationLock) {
        if (advertisedPort !in 1..65_535) {
            return@synchronized StartResult.Failed(
                IllegalArgumentException("advertisedPort must be in 1..65535"),
            )
        }
        if (synchronized(lock) { state != State.STOPPED }) {
            return@synchronized StartResult.AlreadyDiscovering
        }

        val status = adapterManager.getStatus(sdkInt)
        when (status.state) {
            WifiDirectAdapterManager.State.UNSUPPORTED -> return@synchronized StartResult.Unsupported
            WifiDirectAdapterManager.State.PERMISSION_REQUIRED ->
                return@synchronized StartResult.PermissionRequired(status.missingPermissions)
            WifiDirectAdapterManager.State.WIFI_DISABLED -> return@synchronized StartResult.WifiDisabled
            WifiDirectAdapterManager.State.READY -> Unit
        }

        lateinit var session: DiscoverySession
        val callback = object : WifiP2pDiscoveryController.Callback {
            override fun onStarted() {
                val activeListener = synchronized(lock) {
                    val current = activeSession
                    if (current == null || current.id != session.id || state != State.STARTING) {
                        null
                    } else {
                        state = State.DISCOVERING
                        current.listener
                    }
                } ?: return
                activeListener.onDiscoveryStarted()
            }

            override fun onStartFailed(reasonCode: Int) {
                handleFailure(session.id, reasonCode)
            }

            override fun onServicePeerFound(
                deviceAddress: String,
                servicePort: Int,
                timestampNanos: Long,
            ) {
                if (deviceAddress.isBlank() || servicePort !in 1..65_535) return
                val pair = synchronized(lock) {
                    val current = activeSession
                    if (current == null || current.id != session.id) {
                        null
                    } else {
                        val peerId = current.peerIdsByAddress.getOrPut(deviceAddress) {
                            UUID.randomUUID().toString()
                        }
                        val peer = WifiDirectPeer(
                            peerId = peerId,
                            servicePort = servicePort,
                            lastSeenElapsedRealtimeNanos = if (timestampNanos > 0L) {
                                timestampNanos
                            } else {
                                SystemClock.elapsedRealtimeNanos()
                            },
                            isServiceVerified = true,
                            deviceAddress = deviceAddress,
                        )
                        current.listener to peer
                    }
                } ?: return
                pair.first.onPeerUpdated(pair.second)
            }

            override fun onP2pStateChanged(enabled: Boolean) {
                var stoppedSession: DiscoverySession? = null
                val activeListener = synchronized(lock) {
                    val current = activeSession
                    if (current == null || current.id != session.id) {
                        null
                    } else {
                        if (!enabled) {
                            activeSession = null
                            state = State.STOPPED
                            stoppedSession = current
                        }
                        current.listener
                    }
                } ?: return
                if (stoppedSession != null) {
                    try {
                        discoveryController.stop(stoppedSession!!.callback)
                    } catch (_: SecurityException) {
                    } catch (_: IllegalStateException) {
                    }
                }
                activeListener.onP2pStateChanged(enabled)
            }

            override fun onDiscoveryFailed(reasonCode: Int) {
                handleFailure(session.id, reasonCode)
            }
        }

        session = synchronized(lock) {
            val created = DiscoverySession(
                id = nextSessionId++,
                listener = listener,
                callback = callback,
            )
            activeSession = created
            state = State.STARTING
            created
        }

        return@synchronized try {
            discoveryController.start(
                serviceInstanceName = serviceInstanceName,
                serviceType = serviceType,
                advertisedPort = advertisedPort,
                callback = callback,
            )
            StartResult.Starting
        } catch (_: SecurityException) {
            clearSession(session.id)
            StartResult.PermissionRequired(emptyList())
        } catch (_: WifiP2pUnavailableException) {
            clearSession(session.id)
            StartResult.ServiceUnavailable
        } catch (exception: Exception) {
            clearSession(session.id)
            StartResult.Failed(exception)
        }
    }

    fun stop(): Boolean = synchronized(operationLock) {
        val session = synchronized(lock) {
            val current = activeSession
            activeSession = null
            state = State.STOPPED
            current
        } ?: return@synchronized false

        return@synchronized try {
            discoveryController.stop(session.callback)
            true
        } catch (_: SecurityException) {
            false
        } catch (_: IllegalStateException) {
            false
        }
    }

    private fun handleFailure(
        sessionId: Long,
        reasonCode: Int,
    ) {
        val listener = synchronized(lock) {
            val current = activeSession
            if (current == null || current.id != sessionId) {
                null
            } else {
                activeSession = null
                state = State.STOPPED
                current.listener
            }
        } ?: return
        listener.onDiscoveryFailed(reasonCode)
    }

    private fun clearSession(sessionId: Long) {
        synchronized(lock) {
            if (activeSession?.id == sessionId) {
                activeSession = null
                state = State.STOPPED
            }
        }
    }
}
