package com.resqnet.app.gateway

import com.resqnet.app.mesh.MeshTransportCoordinator
import org.json.JSONArray
import org.json.JSONObject
import java.security.MessageDigest
import java.time.Instant
import java.util.UUID

/**
 * Thread-safe repository backing the local RESQNET Gateway endpoints and Android gateway state.
 *
 * Guarantees:
 * - Atomic deduplication by `message_id` + envelope SHA-256 digest (identical retry returns cached ACK,
 *   conflicting payload with an existing `message_id` is rejected cleanly).
 * - Never fabricates `SIGNATURE_VERIFIED`, `SENDER_AUTHORIZED`, or `DECRYPTED_SUCCESS` states.
 * - Redacts cryptographic keys, ciphertext, and private credentials from all API responses/events.
 */
class GatewayIncidentRepository(
    private val gatewayId: String = DEFAULT_GATEWAY_ID,
    private val coordinatorSnapshotProvider: (() -> MeshTransportCoordinator.StatusSnapshot?)? = null,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
) {
    private data class StoredRecord(
        val incident: GatewayDashboardIncident,
        val ack: GatewayIngestAck,
        val rawEnvelopeSha256Hex: String,
    )

    private val lock = Any()
    private val recordsByMessageId = LinkedHashMap<String, StoredRecord>()
    private val securityEvents = ArrayDeque<GatewaySecurityEventRecord>()
    private var serverRunning: Boolean = false
    private var lastIngestAtMillis: Long? = null

    fun setServerRunning(running: Boolean) {
        synchronized(lock) {
            serverRunning = running
        }
    }

    sealed interface RegistrationOutcome {
        data class Registered(val ack: GatewayIngestAck) : RegistrationOutcome
        data class DuplicateRetry(val ack: GatewayIngestAck) : RegistrationOutcome
        data class Conflict(val safeMessage: String) : RegistrationOutcome
    }

    fun checkDuplicateOrConflict(
        messageId: String,
        rawEnvelopeBytes: ByteArray,
    ): RegistrationOutcome? {
        val digestHex = sha256Hex(rawEnvelopeBytes)
        return synchronized(lock) {
            val existing = recordsByMessageId[messageId] ?: return@synchronized null
            if (existing.rawEnvelopeSha256Hex == digestHex) {
                RegistrationOutcome.DuplicateRetry(existing.ack.copy(duplicate = true))
            } else {
                RegistrationOutcome.Conflict("Conflicting payload received for existing message_id")
            }
        }
    }

    fun registerVerifiedIncident(
        incident: GatewayDashboardIncident,
        rawEnvelopeBytes: ByteArray,
    ): RegistrationOutcome {
        val digestHex = sha256Hex(rawEnvelopeBytes)
        return synchronized(lock) {
            val existing = recordsByMessageId[incident.messageId]
            if (existing != null) {
                if (existing.rawEnvelopeSha256Hex == digestHex) {
                    return@synchronized RegistrationOutcome.DuplicateRetry(existing.ack.copy(duplicate = true))
                }
                return@synchronized RegistrationOutcome.Conflict("Conflicting payload for existing message_id")
            }
            val now = currentTimeMillis()
            val ack = GatewayIngestAck(
                messageId = incident.messageId,
                acknowledgementId = "ack-${UUID.randomUUID().toString().take(12)}",
                receivedAtMillis = incident.receivedAtMillis,
                deliveryState = incident.deliveryState,
                incidentId = incident.incidentId,
                duplicate = false,
            )
            recordsByMessageId[incident.messageId] = StoredRecord(
                incident = incident,
                ack = ack,
                rawEnvelopeSha256Hex = digestHex,
            )
            lastIngestAtMillis = now
            appendEventLocked(
                GatewaySecurityEventRecord(
                    eventId = "evt-${UUID.randomUUID().toString().take(12)}",
                    occurredAtMillis = incident.createdAtMillis,
                    recordedAtMillis = now,
                    eventType = "SIGNATURE_VERIFIED",
                    severity = "INFO",
                    description = "Verified & decrypted SOS ${incident.categoryDisplay} incident (${incident.messageId})",
                    messageId = incident.messageId,
                    gatewayId = gatewayId,
                    signatureState = incident.security.signatureState,
                    senderAuthorizationState = incident.security.senderAuthorizationState,
                    payloadState = incident.security.payloadState,
                    replayState = incident.security.replayState,
                    deliveryState = incident.deliveryState,
                    reasonCode = "OK",
                ),
            )
            RegistrationOutcome.Registered(ack)
        }
    }

    fun recordSecurityRejectionEvent(
        eventType: String,
        severity: String,
        description: String,
        messageId: String?,
        signatureState: GatewaySignatureState,
        senderAuthorizationState: GatewaySenderAuthState,
        payloadState: GatewayPayloadState,
        replayState: GatewayReplayState,
        reasonCode: String,
    ) {
        val now = currentTimeMillis()
        synchronized(lock) {
            appendEventLocked(
                GatewaySecurityEventRecord(
                    eventId = "evt-${UUID.randomUUID().toString().take(12)}",
                    occurredAtMillis = now,
                    recordedAtMillis = now,
                    eventType = eventType,
                    severity = severity,
                    description = description,
                    messageId = messageId,
                    gatewayId = gatewayId,
                    signatureState = signatureState,
                    senderAuthorizationState = senderAuthorizationState,
                    payloadState = payloadState,
                    replayState = replayState,
                    deliveryState = GatewayDeliveryState.REJECTED_OR_FAILED,
                    reasonCode = reasonCode,
                ),
            )
        }
    }

    fun incidentsSnapshot(): List<GatewayDashboardIncident> = synchronized(lock) {
        recordsByMessageId.values
            .map { it.incident }
            .sortedWith(
                compareByDescending<GatewayDashboardIncident> { it.updatedAtMillis }
                    .thenBy { it.incidentId },
            )
    }

    fun securityEventsSnapshot(): List<GatewaySecurityEventRecord> = synchronized(lock) {
        securityEvents.toList()
    }

    fun buildDashboardPayloadJson(): JSONObject {
        val now = currentTimeMillis()
        val (incidents, events, isRunning, lastIngest) = synchronized(lock) {
            val inc = recordsByMessageId.values
                .map { it.incident }
                .sortedWith(
                    compareByDescending<GatewayDashboardIncident> { it.updatedAtMillis }
                        .thenBy { it.incidentId },
                )
            Quad(inc, securityEvents.toList(), serverRunning, lastIngestAtMillis)
        }
        val meshStatus = coordinatorSnapshotProvider?.invoke()
        val nodes = buildNetworkNodes(meshStatus)

        val gatewayConnectionState = if (isRunning) "Connected" else "Not connected"
        val gatewayDetail = buildString {
            append("Local Gateway ")
            append(gatewayId)
            append(if (isRunning) " listening" else " stopped")
            if (meshStatus != null) {
                append(" · BLE ")
                append(if (meshStatus.bleRunning) "ON (${meshStatus.bleActivePeerCount} peers)" else "OFF")
                append(" · Wi-Fi Direct ")
                append(if (meshStatus.wifiDirectRunning) "ON (${meshStatus.wifiDirectActivePeerCount} peers)" else "OFF")
            }
            if (lastIngest != null) {
                append(" · Last ingest ${Instant.ofEpochMilli(lastIngest)}")
            }
        }

        return JSONObject().apply {
            put("alerts", JSONArray().apply { incidents.forEach { put(it.toDashboardAlertJson()) } })
            put("networkNodes", JSONArray().apply { nodes.forEach { put(it.toJson()) } })
            put(
                "gatewayStatus",
                JSONObject().apply {
                    put("connectionState", gatewayConnectionState)
                    put("detail", gatewayDetail)
                },
            )
            put("securityFeedStatus", if (isRunning) "connected" else "not-connected")
            put("securityEvents", JSONArray().apply { events.forEach { put(it.toDashboardEventJson()) } })
            put("server_time", Instant.ofEpochMilli(now).toString())
        }
    }

    fun buildContractIncidentsJson(limit: Int = 50): JSONObject {
        val now = currentTimeMillis()
        val items = incidentsSnapshot().take(limit.coerceIn(1, 200))
        return JSONObject().apply {
            put("items", JSONArray().apply { items.forEach { put(it.toContractItemJson()) } })
            put("next_cursor", JSONObject.NULL)
            put("server_time", Instant.ofEpochMilli(now).toString())
        }
    }

    fun buildContractGatewayStatusJson(pendingQueueCount: Int? = null): JSONObject {
        val now = currentTimeMillis()
        val (isRunning, lastIngest) = synchronized(lock) { serverRunning to lastIngestAtMillis }
        return JSONObject().apply {
            put(
                "items",
                JSONArray().apply {
                    put(
                        JSONObject().apply {
                            put("gateway_id", gatewayId)
                            put("connection_state", if (isRunning) "ONLINE" else "OFFLINE")
                            put("last_seen_at", Instant.ofEpochMilli(now).toString())
                            lastIngest?.let { put("last_successful_ingest_at", Instant.ofEpochMilli(it).toString()) }
                            pendingQueueCount?.let { put("pending_upload_count", it) }
                        },
                    )
                },
            )
            put("next_cursor", JSONObject.NULL)
            put("server_time", Instant.ofEpochMilli(now).toString())
        }
    }

    fun buildContractSecurityEventsJson(limit: Int = 100): JSONObject {
        val now = currentTimeMillis()
        val items = securityEventsSnapshot().take(limit.coerceIn(1, 200))
        return JSONObject().apply {
            put("items", JSONArray().apply { items.forEach { put(it.toContractEventJson()) } })
            put("next_cursor", JSONObject.NULL)
            put("server_time", Instant.ofEpochMilli(now).toString())
        }
    }

    private fun buildNetworkNodes(meshStatus: MeshTransportCoordinator.StatusSnapshot?): List<GatewayNetworkNodeRecord> {
        val nodes = ArrayList<GatewayNetworkNodeRecord>()
        nodes += GatewayNetworkNodeRecord(
            id = gatewayId,
            name = "Gateway Node ($gatewayId)",
            status = if (synchronized(lock) { serverRunning }) "Online" else "Offline",
        )
        if (meshStatus != null) {
            nodes += GatewayNetworkNodeRecord(
                id = "ble-transport",
                name = if (meshStatus.bleActivePeerCount > 0) {
                    "BLE Mesh (${meshStatus.bleActivePeerCount} active peers)"
                } else {
                    "BLE Mesh Host"
                },
                status = if (meshStatus.bleRunning) "Online" else "Offline",
            )
            nodes += GatewayNetworkNodeRecord(
                id = "wifi-direct-transport",
                name = if (meshStatus.wifiDirectActivePeerCount > 0) {
                    "Wi-Fi Direct (${meshStatus.wifiDirectActivePeerCount} peers)"
                } else {
                    "Wi-Fi Direct Host"
                },
                status = if (meshStatus.wifiDirectRunning) "Online" else "Offline",
            )
        }
        return nodes
    }

    private fun appendEventLocked(event: GatewaySecurityEventRecord) {
        securityEvents.addFirst(event)
        while (securityEvents.size > MAX_SECURITY_EVENTS) {
            securityEvents.removeLast()
        }
    }

    private fun sha256Hex(bytes: ByteArray): String =
        MessageDigest.getInstance("SHA-256")
            .digest(bytes)
            .joinToString(separator = "") { "%02x".format(it.toInt() and 0xFF) }

    private data class Quad<A, B, C, D>(val a: A, val b: B, val c: C, val d: D)

    companion object {
        const val DEFAULT_GATEWAY_ID: String = "resqnet-local-gateway"
        private const val MAX_SECURITY_EVENTS: Int = 200
    }
}
