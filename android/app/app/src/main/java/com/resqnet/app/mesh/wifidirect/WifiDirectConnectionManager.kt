package com.resqnet.app.mesh.wifidirect

import android.annotation.SuppressLint
import android.content.BroadcastReceiver
import android.content.Context
import android.content.Intent
import android.content.IntentFilter
import android.net.wifi.WpsInfo
import android.net.wifi.p2p.WifiP2pConfig
import android.net.wifi.p2p.WifiP2pInfo
import android.net.wifi.p2p.WifiP2pManager
import android.os.Build
import android.os.Looper
import androidx.core.content.ContextCompat
import java.net.InetAddress

enum class WifiDirectConnectionRole {
    GROUP_OWNER,
    CLIENT,
}

data class WifiDirectConnectionInfo(
    val role: WifiDirectConnectionRole,
    val groupOwnerAddress: InetAddress,
    val peerId: String? = null,
    val peerServicePort: Int? = null,
)

internal interface WifiP2pConnectionController {
    interface Callback {
        fun onConnectionFormed(role: WifiDirectConnectionRole, groupOwnerAddress: InetAddress)
        fun onConnectRequestFailed(reasonCode: Int)
        fun onDisconnected()
    }

    fun startMonitoring(callback: Callback)
    fun connect(deviceAddress: String, callback: Callback)
    fun disconnect(callback: Callback)
    fun stopMonitoring(callback: Callback)
}

internal class AndroidWifiP2pConnectionController(
    context: Context,
) : WifiP2pConnectionController {
    private val appContext = context.applicationContext
    private val lock = Any()

    private data class MonitorSession(
        val manager: WifiP2pManager,
        val channel: WifiP2pManager.Channel,
        val receiver: BroadcastReceiver,
        val callback: WifiP2pConnectionController.Callback,
        var wasGroupFormed: Boolean = false,
    )

    private var activeSession: MonitorSession? = null

    @SuppressLint("MissingPermission")
    override fun startMonitoring(callback: WifiP2pConnectionController.Callback) {
        val manager = appContext.getSystemService(Context.WIFI_P2P_SERVICE) as? WifiP2pManager
            ?: throw WifiP2pUnavailableException()

        val channel = manager.initialize(
            appContext,
            Looper.getMainLooper(),
        ) {
            val failedCallback = synchronized(lock) {
                val current = activeSession
                if (current?.callback === callback) {
                    activeSession = null
                    unregisterReceiverQuietly(current.receiver)
                    callback
                } else {
                    null
                }
            }
            failedCallback?.onDisconnected()
        } ?: throw WifiP2pUnavailableException()

        val receiver = object : BroadcastReceiver() {
            override fun onReceive(context: Context?, intent: Intent?) {
                when (intent?.action) {
                    WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION -> {
                        val current = synchronized(lock) { activeSession } ?: return
                        if (current.callback !== callback) return
                        try {
                            current.manager.requestConnectionInfo(current.channel) { info: WifiP2pInfo? ->
                                handleConnectionInfo(current, info)
                            }
                        } catch (_: SecurityException) {
                        }
                    }

                    WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION -> {
                        val state = intent.getIntExtra(
                            WifiP2pManager.EXTRA_WIFI_STATE,
                            WifiP2pManager.WIFI_P2P_STATE_DISABLED,
                        )
                        if (state != WifiP2pManager.WIFI_P2P_STATE_ENABLED) {
                            val notify = synchronized(lock) {
                                val current = activeSession
                                if (current?.callback === callback && current.wasGroupFormed) {
                                    current.wasGroupFormed = false
                                    true
                                } else {
                                    false
                                }
                            }
                            if (notify) {
                                callback.onDisconnected()
                            }
                        }
                    }
                }
            }
        }

        synchronized(lock) {
            check(activeSession == null) {
                "A Wi-Fi Direct connection monitor is already active"
            }

            ContextCompat.registerReceiver(
                appContext,
                receiver,
                IntentFilter().apply {
                    addAction(WifiP2pManager.WIFI_P2P_CONNECTION_CHANGED_ACTION)
                    addAction(WifiP2pManager.WIFI_P2P_STATE_CHANGED_ACTION)
                },
                ContextCompat.RECEIVER_NOT_EXPORTED,
            )

            activeSession = MonitorSession(
                manager = manager,
                channel = channel,
                receiver = receiver,
                callback = callback,
            )
        }
    }

    private fun handleConnectionInfo(
        session: MonitorSession,
        info: WifiP2pInfo?,
    ) {
        val formed = info != null && info.groupFormed && info.groupOwnerAddress != null
        if (formed) {
            val addr = info!!.groupOwnerAddress!!
            val role = if (info.isGroupOwner) {
                WifiDirectConnectionRole.GROUP_OWNER
            } else {
                WifiDirectConnectionRole.CLIENT
            }
            val shouldEmit = synchronized(lock) {
                if (activeSession?.callback === session.callback) {
                    session.wasGroupFormed = true
                    true
                } else {
                    false
                }
            }
            if (shouldEmit) {
                session.callback.onConnectionFormed(role, addr)
            }
        } else {
            val shouldEmitDisconnect = synchronized(lock) {
                if (activeSession?.callback === session.callback && session.wasGroupFormed) {
                    session.wasGroupFormed = false
                    true
                } else {
                    false
                }
            }
            if (shouldEmitDisconnect) {
                session.callback.onDisconnected()
            }
        }
    }

    @SuppressLint("MissingPermission")
    override fun connect(
        deviceAddress: String,
        callback: WifiP2pConnectionController.Callback,
    ) {
        val current = synchronized(lock) {
            activeSession?.takeIf { it.callback === callback }
        } ?: throw IllegalStateException("Wi-Fi Direct connection monitor is not active")

        val config = WifiP2pConfig().apply {
            this.deviceAddress = deviceAddress
            wps.setup = WpsInfo.PBC
        }
        current.manager.connect(
            current.channel,
            config,
            object : WifiP2pManager.ActionListener {
                override fun onSuccess() = Unit
                override fun onFailure(reason: Int) {
                    callback.onConnectRequestFailed(reason)
                }
            },
        )
    }

    @SuppressLint("MissingPermission")
    override fun disconnect(callback: WifiP2pConnectionController.Callback) {
        val current = synchronized(lock) {
            activeSession?.takeIf { it.callback === callback }
        } ?: return

        synchronized(lock) {
            current.wasGroupFormed = false
        }
        try {
            current.manager.cancelConnect(current.channel, null)
        } catch (_: SecurityException) {
        }
        try {
            current.manager.removeGroup(current.channel, null)
        } catch (_: SecurityException) {
        }
    }

    override fun stopMonitoring(callback: WifiP2pConnectionController.Callback) {
        val current = synchronized(lock) {
            val session = activeSession
            if (session?.callback !== callback) {
                null
            } else {
                activeSession = null
                session
            }
        } ?: return

        unregisterReceiverQuietly(current.receiver)
        try {
            current.manager.cancelConnect(current.channel, null)
        } catch (_: SecurityException) {
        }
        try {
            current.manager.removeGroup(current.channel, null)
        } catch (_: SecurityException) {
        }
        if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.O_MR1) {
            try {
                current.channel.close()
            } catch (_: Exception) {
            }
        }
    }

    private fun unregisterReceiverQuietly(receiver: BroadcastReceiver) {
        try {
            appContext.unregisterReceiver(receiver)
        } catch (_: IllegalArgumentException) {
        }
    }
}

/**
 * Manages Wi-Fi Direct peer group negotiation, Group Owner vs Client role resolution, and clean
 * group teardown.
 */
class WifiDirectConnectionManager internal constructor(
    private val adapterManager: WifiDirectAdapterManager,
    private val controller: WifiP2pConnectionController,
) {
    constructor(
        context: Context,
        adapterManager: WifiDirectAdapterManager = WifiDirectAdapterManager(context),
    ) : this(
        adapterManager = adapterManager,
        controller = AndroidWifiP2pConnectionController(context),
    )

    interface Listener {
        fun onConnected(connectionInfo: WifiDirectConnectionInfo)
        fun onConnectionFailed(reasonCode: Int)
        fun onDisconnected()
    }

    enum class ConnectionState {
        STOPPED,
        DISCONNECTED,
        CONNECTING,
        CONNECTED,
    }

    sealed class StartResult {
        object Started : StartResult()
        object AlreadyRunning : StartResult()
        object Unsupported : StartResult()
        object WifiDisabled : StartResult()
        object ServiceUnavailable : StartResult()
        data class PermissionRequired(val missingPermissions: List<String>) : StartResult()
        data class Failed(val cause: Exception) : StartResult()
    }

    sealed class ConnectResult {
        object Connecting : ConnectResult()
        object AlreadyConnectedOrConnecting : ConnectResult()
        object NotStarted : ConnectResult()
        object Unsupported : ConnectResult()
        object WifiDisabled : ConnectResult()
        data class PermissionRequired(val missingPermissions: List<String>) : ConnectResult()
        data class Failed(val cause: Exception) : ConnectResult()
    }

    private data class MonitorSession(
        val id: Long,
        val listener: Listener,
        val callback: WifiP2pConnectionController.Callback,
        var state: ConnectionState = ConnectionState.DISCONNECTED,
        var pendingPeerId: String? = null,
        var pendingPeerPort: Int? = null,
        var activeConnectionInfo: WifiDirectConnectionInfo? = null,
    )

    private val lock = Any()
    private val operationLock = Any()
    private var nextSessionId = 1L
    private var activeSession: MonitorSession? = null

    fun connectionState(): ConnectionState = synchronized(lock) {
        activeSession?.state ?: ConnectionState.STOPPED
    }

    fun currentConnectionInfo(): WifiDirectConnectionInfo? = synchronized(lock) {
        activeSession?.activeConnectionInfo
    }

    fun start(
        listener: Listener,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartResult = synchronized(operationLock) {
        if (synchronized(lock) { activeSession != null }) {
            return@synchronized StartResult.AlreadyRunning
        }

        val status = adapterManager.getStatus(sdkInt)
        when (status.state) {
            WifiDirectAdapterManager.State.UNSUPPORTED -> return@synchronized StartResult.Unsupported
            WifiDirectAdapterManager.State.PERMISSION_REQUIRED ->
                return@synchronized StartResult.PermissionRequired(status.missingPermissions)
            WifiDirectAdapterManager.State.WIFI_DISABLED -> return@synchronized StartResult.WifiDisabled
            WifiDirectAdapterManager.State.READY -> Unit
        }

        lateinit var session: MonitorSession
        val callback = object : WifiP2pConnectionController.Callback {
            override fun onConnectionFormed(
                role: WifiDirectConnectionRole,
                groupOwnerAddress: InetAddress,
            ) {
                val event = synchronized(lock) {
                    val current = activeSession
                    if (current == null || current.id != session.id) {
                        null
                    } else {
                        val info = WifiDirectConnectionInfo(
                            role = role,
                            groupOwnerAddress = groupOwnerAddress,
                            peerId = current.pendingPeerId,
                            peerServicePort = current.pendingPeerPort,
                        )
                        current.state = ConnectionState.CONNECTED
                        current.activeConnectionInfo = info
                        current.listener to info
                    }
                } ?: return
                event.first.onConnected(event.second)
            }

            override fun onConnectRequestFailed(reasonCode: Int) {
                val activeListener = synchronized(lock) {
                    val current = activeSession
                    if (current == null || current.id != session.id) {
                        null
                    } else {
                        current.state = ConnectionState.DISCONNECTED
                        current.pendingPeerId = null
                        current.pendingPeerPort = null
                        current.activeConnectionInfo = null
                        current.listener
                    }
                } ?: return
                activeListener.onConnectionFailed(reasonCode)
            }

            override fun onDisconnected() {
                val activeListener = synchronized(lock) {
                    val current = activeSession
                    if (current == null || current.id != session.id) {
                        null
                    } else {
                        current.state = ConnectionState.DISCONNECTED
                        current.pendingPeerId = null
                        current.pendingPeerPort = null
                        current.activeConnectionInfo = null
                        current.listener
                    }
                } ?: return
                activeListener.onDisconnected()
            }
        }

        session = synchronized(lock) {
            MonitorSession(
                id = nextSessionId++,
                listener = listener,
                callback = callback,
                state = ConnectionState.DISCONNECTED,
            ).also { activeSession = it }
        }

        return@synchronized try {
            controller.startMonitoring(callback)
            StartResult.Started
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

    fun connect(
        peer: WifiDirectPeer,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): ConnectResult = synchronized(operationLock) {
        val status = adapterManager.getStatus(sdkInt)
        when (status.state) {
            WifiDirectAdapterManager.State.UNSUPPORTED -> return@synchronized ConnectResult.Unsupported
            WifiDirectAdapterManager.State.PERMISSION_REQUIRED ->
                return@synchronized ConnectResult.PermissionRequired(status.missingPermissions)
            WifiDirectAdapterManager.State.WIFI_DISABLED -> return@synchronized ConnectResult.WifiDisabled
            WifiDirectAdapterManager.State.READY -> Unit
        }

        val session = synchronized(lock) {
            val current = activeSession ?: return@synchronized null
            if (current.state == ConnectionState.CONNECTING || current.state == ConnectionState.CONNECTED) {
                return@synchronized current to false
            }
            current.state = ConnectionState.CONNECTING
            current.pendingPeerId = peer.peerId
            current.pendingPeerPort = peer.servicePort
            current to true
        } ?: return@synchronized ConnectResult.NotStarted

        if (!session.second) {
            return@synchronized ConnectResult.AlreadyConnectedOrConnecting
        }

        return@synchronized try {
            controller.connect(peer.deviceAddress, session.first.callback)
            ConnectResult.Connecting
        } catch (_: SecurityException) {
            resetToDisconnected(session.first.id)
            ConnectResult.PermissionRequired(emptyList())
        } catch (exception: Exception) {
            resetToDisconnected(session.first.id)
            ConnectResult.Failed(exception)
        }
    }

    fun disconnect(): Boolean = synchronized(operationLock) {
        val session = synchronized(lock) {
            val current = activeSession ?: return@synchronized null
            current.state = ConnectionState.DISCONNECTED
            current.pendingPeerId = null
            current.pendingPeerPort = null
            current.activeConnectionInfo = null
            current
        } ?: return@synchronized false

        return@synchronized try {
            controller.disconnect(session.callback)
            true
        } catch (_: SecurityException) {
            false
        } catch (_: IllegalStateException) {
            false
        }
    }

    fun stop(): Boolean = synchronized(operationLock) {
        val session = synchronized(lock) {
            val current = activeSession
            activeSession = null
            current
        } ?: return@synchronized false

        return@synchronized try {
            controller.stopMonitoring(session.callback)
            true
        } catch (_: SecurityException) {
            false
        } catch (_: IllegalStateException) {
            false
        }
    }

    private fun clearSession(sessionId: Long) {
        synchronized(lock) {
            if (activeSession?.id == sessionId) {
                activeSession = null
            }
        }
    }

    private fun resetToDisconnected(sessionId: Long) {
        synchronized(lock) {
            val current = activeSession ?: return
            if (current.id == sessionId) {
                current.state = ConnectionState.DISCONNECTED
                current.pendingPeerId = null
                current.pendingPeerPort = null
            }
        }
    }
}
