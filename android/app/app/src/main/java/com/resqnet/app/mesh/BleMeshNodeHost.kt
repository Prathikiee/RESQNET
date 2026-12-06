package com.resqnet.app.mesh

import android.bluetooth.le.ScanSettings
import android.content.Context
import android.os.Build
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
import kotlinx.coroutines.CoroutineScope

/**
 * Coordinates RESQNET BLE mesh runtime lifecycle ([BleAdvertiser], [BleScanner],
 * [BleGattIncomingReceiver], and optional [BleGattOutgoingSender]) over an explicit
 * [BleMeshEndpointConfig].
 *
 * Callers must obtain Android runtime BLE permissions before calling [start], and must call [stop]
 * on lifecycle teardown so GATT servers, scanners, and advertisers do not remain leaked.
 */
class BleMeshNodeHost internal constructor(
    val config: BleMeshEndpointConfig,
    val advertiser: BleAdvertiser,
    val scanner: BleScanner,
    val gattIncomingReceiver: BleGattIncomingReceiver,
    val gattOutgoingSender: BleGattOutgoingSender? = null,
) {
    constructor(
        context: Context,
        config: BleMeshEndpointConfig,
        ingressBridge: MeshToDtnIngressBridge,
        coroutineScope: CoroutineScope,
        dtnTransportBridge: DtnTransportBridge? = null,
        adapterManager: BleAdapterManager = BleAdapterManager(context),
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
    )

    interface Listener {
        fun onGattServerStarted()
        fun onGattServerFailed(errorCode: Int)
        fun onAdvertisingStarted()
        fun onAdvertisingFailed(errorCode: Int)
        fun onPeerUpdated(peer: BlePeer)
        fun onScanFailed(errorCode: Int)
        fun onEnvelopeIngested(outcome: MeshIngressOutcome)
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

    private val lifecycleLock = Any()

    fun start(
        listener: Listener,
        scanMode: Int = ScanSettings.SCAN_MODE_LOW_POWER,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): StartReport = synchronized(lifecycleLock) {
        val gattResult = gattIncomingReceiver.start(
            listener = object : BleGattIncomingReceiver.Listener {
                override fun onGattServerStarted() = listener.onGattServerStarted()
                override fun onGattServerFailed(errorCode: Int) = listener.onGattServerFailed(errorCode)
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = listener.onEnvelopeIngested(outcome)
            },
            sdkInt = sdkInt,
        )
        if (gattResult !is BleGattIncomingReceiver.StartResult.Starting &&
            gattResult !is BleGattIncomingReceiver.StartResult.AlreadyRunning
        ) {
            return@synchronized StartReport(
                gattResult = gattResult,
                advertiserResult = null,
                scannerResult = null,
            )
        }

        val advertiserResult = advertiser.start(
            listener = object : BleAdvertiser.Listener {
                override fun onAdvertisingStarted() = listener.onAdvertisingStarted()
                override fun onAdvertisingFailed(errorCode: Int) = listener.onAdvertisingFailed(errorCode)
            },
        )
        if (advertiserResult !is BleAdvertiser.StartResult.Starting &&
            advertiserResult !is BleAdvertiser.StartResult.AlreadyAdvertising
        ) {
            gattIncomingReceiver.stop()
            return@synchronized StartReport(
                gattResult = gattResult,
                advertiserResult = advertiserResult,
                scannerResult = null,
            )
        }

        val scannerResult = scanner.start(
            listener = object : BleScanner.Listener {
                override fun onPeerUpdated(peer: BlePeer) = listener.onPeerUpdated(peer)
                override fun onScanFailed(errorCode: Int) = listener.onScanFailed(errorCode)
            },
            scanMode = scanMode,
        )
        if (scannerResult !is BleScanner.StartResult.Started &&
            scannerResult !is BleScanner.StartResult.AlreadyScanning
        ) {
            advertiser.stop()
            gattIncomingReceiver.stop()
        }

        return@synchronized StartReport(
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

    fun stop() {
        synchronized(lifecycleLock) {
            scanner.stop()
            advertiser.stop()
            gattIncomingReceiver.stop()
        }
    }
}
