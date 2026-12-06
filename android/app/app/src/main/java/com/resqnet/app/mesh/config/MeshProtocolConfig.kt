package com.resqnet.app.mesh.config

import com.resqnet.app.mesh.gatt.BleGattIncomingReceiver
import com.resqnet.app.mesh.ingress.FrameReassemblyConfig
import com.resqnet.app.mesh.ingress.TransportFrameChunker
import com.resqnet.app.security.config.BleMeshEndpointConfig
import java.util.UUID

/**
 * Shared RESQNET Mesh & Network protocol configuration for BLE GATT and Wi-Fi Direct.
 *
 * Protocol status:
 * - [BLE_SERVICE_UUID] matches `docs/wire-protocol-v1.md` Section 6.1 (`df0ee6ce-493b-4e02-adb3-ef15ba88282a`).
 * - [BLE_INCOMING_CHARACTERISTIC_UUID] (`df0ee6ce-493b-4e02-adb3-ef15ba88282b`) is `PROVISIONAL`
 *   pending full-team ratification (`DEC-07`), matching the UUID already exercised in
 *   `BleGattIncomingReceiverTest`.
 * - Wi-Fi Direct DNS-SD service type, default TCP port, and 1400-byte socket frame limit are
 *   `PROVISIONAL` pending physical multi-device validation (`DEC-07` / `DEC-08`).
 */
object MeshProtocolConfig {

    /**
     * Proposed RESQNET BLE Service UUID (`docs/wire-protocol-v1.md` Section 6.1).
     */
    val BLE_SERVICE_UUID: UUID = UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88282a")

    /**
     * Provisional RESQNET BLE GATT incoming envelope write characteristic UUID.
     * Derived immediately adjacent to [BLE_SERVICE_UUID] (`...282a` -> `...282b`) and kept
     * configurable via [BleMeshEndpointConfig] until formal team ratification.
     */
    val BLE_INCOMING_CHARACTERISTIC_UUID: UUID =
        UUID.fromString("df0ee6ce-493b-4e02-adb3-ef15ba88282b")

    const val BLE_ATT_HEADER_BYTES: Int = 3
    const val BLE_MIN_ATT_MTU: Int = 23
    const val BLE_DEFAULT_REQUESTED_MTU: Int = 517
    const val BLE_MAX_WRITE_CHUNK_BYTES: Int = BleGattIncomingReceiver.DEFAULT_MAX_WRITE_CHUNK_BYTES

    const val WIFI_DIRECT_SERVICE_INSTANCE_NAME: String = "resqnet"
    const val WIFI_DIRECT_SERVICE_TYPE: String = "_resqnet._tcp"
    const val WIFI_DIRECT_DEFAULT_PORT: Int = 48951
    const val WIFI_DIRECT_MAX_FRAME_BYTES: Int = 1400
    const val WIFI_DIRECT_CONNECT_TIMEOUT_MILLIS: Long = 10_000L
    const val WIFI_DIRECT_TRANSFER_TIMEOUT_MILLIS: Long = 20_000L

    val DEFAULT_FRAME_REASSEMBLY_CONFIG: FrameReassemblyConfig = FrameReassemblyConfig(
        maxEnvelopeBytes = FrameReassemblyConfig.DEFAULT_MAX_ENVELOPE_BYTES,
        maxChunksPerMessage = FrameReassemblyConfig.DEFAULT_MAX_CHUNKS_PER_MESSAGE,
        maxConcurrentSessions = FrameReassemblyConfig.DEFAULT_MAX_CONCURRENT_SESSIONS,
        sessionTimeoutMillis = FrameReassemblyConfig.DEFAULT_SESSION_TIMEOUT_MILLIS,
    )

    fun defaultBleEndpointConfig(
        serviceUuid: UUID = BLE_SERVICE_UUID,
        incomingCharacteristicUuid: UUID = BLE_INCOMING_CHARACTERISTIC_UUID,
        maxWriteChunkBytes: Int = BLE_MAX_WRITE_CHUNK_BYTES,
        frameReassemblyConfig: FrameReassemblyConfig = DEFAULT_FRAME_REASSEMBLY_CONFIG,
    ): BleMeshEndpointConfig = BleMeshEndpointConfig(
        serviceUuid = serviceUuid,
        incomingCharacteristicUuid = incomingCharacteristicUuid,
        maxWriteChunkBytes = maxWriteChunkBytes,
        frameReassemblyConfig = frameReassemblyConfig,
    )

    fun defaultWifiDirectConfig(
        serviceInstanceName: String = WIFI_DIRECT_SERVICE_INSTANCE_NAME,
        serviceType: String = WIFI_DIRECT_SERVICE_TYPE,
        listenPort: Int = WIFI_DIRECT_DEFAULT_PORT,
        maxFrameBytes: Int = WIFI_DIRECT_MAX_FRAME_BYTES,
        frameReassemblyConfig: FrameReassemblyConfig = DEFAULT_FRAME_REASSEMBLY_CONFIG,
        connectTimeoutMillis: Long = WIFI_DIRECT_CONNECT_TIMEOUT_MILLIS,
        transferTimeoutMillis: Long = WIFI_DIRECT_TRANSFER_TIMEOUT_MILLIS,
    ): WifiDirectEndpointConfig = WifiDirectEndpointConfig(
        serviceInstanceName = serviceInstanceName,
        serviceType = serviceType,
        listenPort = listenPort,
        maxFrameBytes = maxFrameBytes,
        frameReassemblyConfig = frameReassemblyConfig,
        connectTimeoutMillis = connectTimeoutMillis,
        transferTimeoutMillis = transferTimeoutMillis,
    )
}

/**
 * Explicit configuration for RESQNET Wi-Fi Direct discovery and TCP socket framing.
 */
data class WifiDirectEndpointConfig(
    val serviceInstanceName: String = MeshProtocolConfig.WIFI_DIRECT_SERVICE_INSTANCE_NAME,
    val serviceType: String = MeshProtocolConfig.WIFI_DIRECT_SERVICE_TYPE,
    val listenPort: Int = MeshProtocolConfig.WIFI_DIRECT_DEFAULT_PORT,
    val maxFrameBytes: Int = MeshProtocolConfig.WIFI_DIRECT_MAX_FRAME_BYTES,
    val frameReassemblyConfig: FrameReassemblyConfig = MeshProtocolConfig.DEFAULT_FRAME_REASSEMBLY_CONFIG,
    val connectTimeoutMillis: Long = MeshProtocolConfig.WIFI_DIRECT_CONNECT_TIMEOUT_MILLIS,
    val transferTimeoutMillis: Long = MeshProtocolConfig.WIFI_DIRECT_TRANSFER_TIMEOUT_MILLIS,
) {
    init {
        require(serviceInstanceName.isNotBlank()) { "serviceInstanceName must not be blank" }
        require(serviceType.isNotBlank()) { "serviceType must not be blank" }
        require(listenPort in 0..65_535) { "listenPort must be in 0..65535" }
        require(maxFrameBytes >= TransportFrameChunker.MIN_FRAME_BYTES) {
            "maxFrameBytes must be at least ${TransportFrameChunker.MIN_FRAME_BYTES}"
        }
        require(connectTimeoutMillis > 0L) { "connectTimeoutMillis must be > 0" }
        require(transferTimeoutMillis > 0L) { "transferTimeoutMillis must be > 0" }
    }
}
