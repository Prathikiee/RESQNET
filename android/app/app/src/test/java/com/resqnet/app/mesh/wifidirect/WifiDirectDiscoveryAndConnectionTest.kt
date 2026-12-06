package com.resqnet.app.mesh.wifidirect

import android.Manifest
import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import androidx.test.core.app.ApplicationProvider
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.net.InetAddress

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class WifiDirectDiscoveryAndConnectionTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private fun prepareReadyWifiDirect() {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_WIFI_DIRECT, true)
        shadowOf(context as Application).grantPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        @Suppress("DEPRECATION")
        wifiManager.setWifiEnabled(true)
    }

    @Test
    fun discoveryLifecycleDeduplicatesPeersHidesMacAndHandlesStopAndFailures() {
        prepareReadyWifiDirect()
        val controller = FakeDiscoveryController()
        val discovery = WifiDirectDiscoveryManager(
            serviceInstanceName = "resqnet",
            serviceType = "_resqnet._tcp",
            adapterManager = WifiDirectAdapterManager(context),
            discoveryController = controller,
        )

        val discoveredPeers = mutableListOf<WifiDirectPeer>()
        var startedCount = 0
        val failures = mutableListOf<Int>()
        val p2pStates = mutableListOf<Boolean>()

        val listener = object : WifiDirectDiscoveryManager.Listener {
            override fun onDiscoveryStarted() {
                startedCount++
            }

            override fun onDiscoveryFailed(reasonCode: Int) {
                failures.add(reasonCode)
            }

            override fun onPeerUpdated(peer: WifiDirectPeer) {
                discoveredPeers.add(peer)
            }

            override fun onP2pStateChanged(enabled: Boolean) {
                p2pStates.add(enabled)
            }
        }

        val startRes = discovery.start(advertisedPort = 48951, listener = listener, sdkInt = 35)
        assertEquals(WifiDirectDiscoveryManager.StartResult.Starting, startRes)
        assertTrue(discovery.isStarting())
        assertEquals(WifiDirectDiscoveryManager.StartResult.AlreadyDiscovering, discovery.start(48951, listener, 35))

        controller.callbacks[0].onStarted()
        assertTrue(discovery.isDiscovering())
        assertEquals(1, startedCount)

        // Same peer address reuses ephemeral peerId and never leaks MAC in peerId or toString()
        val secretMac = "02:11:22:33:44:55"
        controller.callbacks[0].onServicePeerFound(secretMac, 48951, 100L)
        controller.callbacks[0].onServicePeerFound(secretMac, 48952, 200L)
        controller.callbacks[0].onServicePeerFound("02:66:77:88:99:AA", 48951, 300L)

        assertEquals(3, discoveredPeers.size)
        assertEquals(discoveredPeers[0].peerId, discoveredPeers[1].peerId)
        assertNotEquals(discoveredPeers[0].peerId, discoveredPeers[2].peerId)
        assertEquals(48952, discoveredPeers[1].servicePort)
        assertFalse(discoveredPeers[0].peerId.contains("02:11"))
        assertFalse(discoveredPeers[0].toString().contains(secretMac))

        // Stop and ignore stale callback from first session
        assertTrue(discovery.stop())
        assertFalse(discovery.isDiscovering())
        controller.callbacks[0].onServicePeerFound(secretMac, 48951, 400L)
        assertEquals(3, discoveredPeers.size)

        // Restart and handle P2P disabled + discovery failure cleanly
        assertEquals(WifiDirectDiscoveryManager.StartResult.Starting, discovery.start(48951, listener, 35))
        controller.callbacks[1].onStarted()
        controller.callbacks[1].onP2pStateChanged(false)
        assertEquals(listOf(false), p2pStates)
        assertFalse(discovery.isDiscovering())

        assertEquals(WifiDirectDiscoveryManager.StartResult.Starting, discovery.start(48951, listener, 35))
        controller.callbacks[2].onDiscoveryFailed(2)
        assertEquals(listOf(2), failures)
        assertFalse(discovery.isDiscovering())
    }

    @Test
    fun connectionManagerTracksRolesPreventsConcurrentConnectsAndHandlesDisconnectAndStop() {
        prepareReadyWifiDirect()
        val controller = FakeConnectionController()
        val connManager = WifiDirectConnectionManager(
            adapterManager = WifiDirectAdapterManager(context),
            controller = controller,
        )
        val peer = WifiDirectPeer(
            peerId = "ephemeral-wfd-1",
            servicePort = 49100,
            lastSeenElapsedRealtimeNanos = 100L,
            isServiceVerified = true,
            deviceAddress = "02:AA:BB:CC:DD:EE",
        )

        assertEquals(WifiDirectConnectionManager.ConnectResult.NotStarted, connManager.connect(peer, sdkInt = 35))

        val connectedList = mutableListOf<WifiDirectConnectionInfo>()
        val failedList = mutableListOf<Int>()
        var disconnects = 0

        val startRes = connManager.start(
            object : WifiDirectConnectionManager.Listener {
                override fun onConnected(connectionInfo: WifiDirectConnectionInfo) {
                    connectedList.add(connectionInfo)
                }

                override fun onConnectionFailed(reasonCode: Int) {
                    failedList.add(reasonCode)
                }

                override fun onDisconnected() {
                    disconnects++
                }
            },
            sdkInt = 35,
        )
        assertEquals(WifiDirectConnectionManager.StartResult.Started, startRes)
        assertEquals(WifiDirectConnectionManager.ConnectionState.DISCONNECTED, connManager.connectionState())

        // Connect transitions to CONNECTING and prevents duplicate concurrent connects
        assertEquals(WifiDirectConnectionManager.ConnectResult.Connecting, connManager.connect(peer, sdkInt = 35))
        assertEquals(WifiDirectConnectionManager.ConnectionState.CONNECTING, connManager.connectionState())
        assertEquals(
            WifiDirectConnectionManager.ConnectResult.AlreadyConnectedOrConnecting,
            connManager.connect(peer, sdkInt = 35),
        )

        // Form connection as CLIENT
        val goAddr = InetAddress.getByName("192.168.49.1")
        controller.callback!!.onConnectionFormed(WifiDirectConnectionRole.CLIENT, goAddr)
        assertEquals(WifiDirectConnectionManager.ConnectionState.CONNECTED, connManager.connectionState())
        assertEquals(1, connectedList.size)
        assertEquals(WifiDirectConnectionRole.CLIENT, connectedList[0].role)
        assertEquals(goAddr, connectedList[0].groupOwnerAddress)
        assertEquals("ephemeral-wfd-1", connectedList[0].peerId)
        assertEquals(49100, connectedList[0].peerServicePort)

        // Disconnect resets state
        controller.callback!!.onDisconnected()
        assertEquals(1, disconnects)
        assertEquals(WifiDirectConnectionManager.ConnectionState.DISCONNECTED, connManager.connectionState())
        assertNull(connManager.currentConnectionInfo())

        // Connect failure resets state for retry
        assertEquals(WifiDirectConnectionManager.ConnectResult.Connecting, connManager.connect(peer, sdkInt = 35))
        controller.callback!!.onConnectRequestFailed(0)
        assertEquals(listOf(0), failedList)
        assertEquals(WifiDirectConnectionManager.ConnectionState.DISCONNECTED, connManager.connectionState())

        assertTrue(connManager.stop())
        assertEquals(WifiDirectConnectionManager.ConnectionState.STOPPED, connManager.connectionState())
        assertTrue(controller.stopped)
    }

    private class FakeDiscoveryController : WifiP2pDiscoveryController {
        val callbacks = mutableListOf<WifiP2pDiscoveryController.Callback>()
        override fun start(
            serviceInstanceName: String,
            serviceType: String,
            advertisedPort: Int,
            callback: WifiP2pDiscoveryController.Callback,
        ) {
            callbacks.add(callback)
        }

        override fun stop(callback: WifiP2pDiscoveryController.Callback) = Unit
    }

    private class FakeConnectionController : WifiP2pConnectionController {
        var callback: WifiP2pConnectionController.Callback? = null
        var stopped = false

        override fun startMonitoring(callback: WifiP2pConnectionController.Callback) {
            this.callback = callback
        }

        override fun connect(deviceAddress: String, callback: WifiP2pConnectionController.Callback) = Unit
        override fun disconnect(callback: WifiP2pConnectionController.Callback) = Unit
        override fun stopMonitoring(callback: WifiP2pConnectionController.Callback) {
            stopped = true
        }
    }
}
