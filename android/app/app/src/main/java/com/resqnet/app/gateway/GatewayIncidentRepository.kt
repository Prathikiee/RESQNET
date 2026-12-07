package com.resqnet.app.gateway

import com.resqnet.app.mesh.MeshTransportCoordinator
import com.resqnet.app.mesh.scanner.BlePeer
import com.resqnet.app.mesh.wifidirect.WifiDirectPeer
import com.resqnet.app.security.config.TrustStatusSnapshot
import org.json.JSONArray
import org.json.JSONObject
import java.io.File
import java.io.FileOutputStream
import java.nio.file.AtomicMoveNotSupportedException
import java.nio.file.Files
import java.nio.file.StandardCopyOption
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
    private val blePeersProvider: (() -> List<BlePeer>)? = null,
    private val wifiDirectPeersProvider: (() -> List<WifiDirectPeer>)? = null,
    private val dtnTelemetryProvider: (() -> GatewayDtnQueueTelemetry?)? = null,
    private val trustStatusProvider: (() -> TrustStatusSnapshot?)? = null,
    private val stateFile: File? = null,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
) {
    private data class StoredRecord(
        val incident: GatewayDashboardIncident,
        val ack: GatewayIngestAck,
        val rawEnvelopeSha256Hex: String,
        val dispatcherAckId: String? = null,
    )

    private val lock = Any()
    private val recordsByMessageId = LinkedHashMap<String, StoredRecord>()
    private val securityEvents = ArrayDeque<GatewaySecurityEventRecord>()
    private var serverRunning: Boolean = false
    private var lastIngestAtMillis: Long? = null

    init {
        loadPersistedStateIfPresent()
    }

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
            persistStateLocked()
            RegistrationOutcome.Registered(ack)
        }
    }

    sealed interface DispatcherAckOutcome {
        data class Acknowledged(
            val response: GatewayDispatcherAckResponse,
            val httpStatus: Int,
        ) : DispatcherAckOutcome

        data class NotFound(val safeMessage: String) : DispatcherAckOutcome
        data class InvalidRequest(val safeMessage: String) : DispatcherAckOutcome
    }

    fun acknowledgeIncident(
        messageId: String,
        dispatcherId: String = DEFAULT_DISPATCHER_ID,
        note: String? = null,
    ): DispatcherAckOutcome {
        val cleanMessageId = messageId.trim()
        val cleanDispatcher = dispatcherId.trim().ifEmpty { DEFAULT_DISPATCHER_ID }.take(64)
        val cleanNote = note?.trim()?.takeIf { it.isNotEmpty() }?.take(240)
        if (cleanMessageId.isEmpty()) {
            return DispatcherAckOutcome.InvalidRequest("message_id is required to acknowledge an incident")
        }
        return synchronized(lock) {
            val existing = recordsByMessageId[cleanMessageId]
                ?: return@synchronized DispatcherAckOutcome.NotFound("No verified incident found for message_id=$cleanMessageId")
            val existingAckAt = existing.incident.dispatcherAcknowledgedAtMillis
            val existingAckId = existing.dispatcherAckId
            if (existingAckAt != null && existingAckId != null) {
                return@synchronized DispatcherAckOutcome.Acknowledged(
                    httpStatus = 200,
                    response = GatewayDispatcherAckResponse(
                        messageId = cleanMessageId,
                        incidentId = existing.incident.incidentId,
                        acknowledgementId = existingAckId,
                        acknowledgedAtMillis = existingAckAt,
                        acknowledgedBy = existing.incident.dispatcherAcknowledgedBy ?: cleanDispatcher,
                        note = existing.incident.dispatcherNote,
                        duplicate = true,
                    ),
                )
            }
            val now = currentTimeMillis()
            val ackId = "dack-${UUID.randomUUID().toString().take(12)}"
            val updatedIncident = existing.incident.copy(
                updatedAtMillis = maxOf(now, existing.incident.updatedAtMillis),
                dispatcherAcknowledgedAtMillis = now,
                dispatcherAcknowledgedBy = cleanDispatcher,
                dispatcherNote = cleanNote,
            )
            recordsByMessageId[cleanMessageId] = existing.copy(
                incident = updatedIncident,
                dispatcherAckId = ackId,
            )
            appendEventLocked(
                GatewaySecurityEventRecord(
                    eventId = "evt-${UUID.randomUUID().toString().take(12)}",
                    occurredAtMillis = now,
                    recordedAtMillis = now,
                    eventType = "DISPATCHER_ACKNOWLEDGED",
                    severity = "INFO",
                    description = "Dispatcher $cleanDispatcher acknowledged incident $cleanMessageId",
                    messageId = cleanMessageId,
                    gatewayId = gatewayId,
                    signatureState = updatedIncident.security.signatureState,
                    senderAuthorizationState = updatedIncident.security.senderAuthorizationState,
                    payloadState = updatedIncident.security.payloadState,
                    replayState = updatedIncident.security.replayState,
                    deliveryState = updatedIncident.deliveryState,
                    reasonCode = "ACKNOWLEDGED",
                ),
            )
            persistStateLocked()
            DispatcherAckOutcome.Acknowledged(
                httpStatus = 200,
                response = GatewayDispatcherAckResponse(
                    messageId = cleanMessageId,
                    incidentId = updatedIncident.incidentId,
                    acknowledgementId = ackId,
                    acknowledgedAtMillis = now,
                    acknowledgedBy = cleanDispatcher,
                    note = cleanNote,
                    duplicate = false,
                ),
            )
        }
    }

    fun findAckByMessageId(messageId: String): GatewayIngestAck? = synchronized(lock) {
        recordsByMessageId[messageId]?.ack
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
            persistStateLocked()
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
        val blePeers = blePeersProvider?.invoke().orEmpty()
        val wifiDirectPeers = wifiDirectPeersProvider?.invoke().orEmpty()
        val telemetry = dtnTelemetryProvider?.invoke()
        val trust = trustStatusProvider?.invoke()
        val nodes = buildNetworkNodes(meshStatus, blePeers, wifiDirectPeers)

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
            if (telemetry != null) {
                append(" · Queue pending ${telemetry.activePendingCount}")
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
            telemetry?.let {
                put("dtnTelemetry", it.toJson())
                put("pendingUploadCount", it.activePendingCount)
            }
            trust?.let {
                put(
                    "trustSummary",
                    JSONObject().apply {
                        put("mode", it.mode.name)
                        it.activeRecipientKeyId?.let { kid -> put("activeRecipientKeyId", kid) }
                        put("localGatewayDecryptionReady", it.localGatewayDecryptionReady)
                    },
                )
            }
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
        val telemetry = dtnTelemetryProvider?.invoke()
        val trust = trustStatusProvider?.invoke()
        val effectivePending = pendingQueueCount ?: telemetry?.activePendingCount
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
                            effectivePending?.let { put("pending_upload_count", it) }
                            telemetry?.let { put("dtn_queue", it.toJson()) }
                            trust?.let { put("trust_mode", it.mode.name) }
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

    private fun buildNetworkNodes(
        meshStatus: MeshTransportCoordinator.StatusSnapshot?,
        blePeers: List<BlePeer>,
        wifiDirectPeers: List<WifiDirectPeer>,
    ): List<GatewayNetworkNodeRecord> {
        val nodes = ArrayList<GatewayNetworkNodeRecord>()
        nodes += GatewayNetworkNodeRecord(
            id = gatewayId,
            name = "Gateway Node ($gatewayId)",
            status = if (synchronized(lock) { serverRunning }) "Online" else "Offline",
            nodeType = "GATEWAY",
            transport = "HTTP",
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
                nodeType = "TRANSPORT_HOST",
                transport = "BLE",
            )
            nodes += GatewayNetworkNodeRecord(
                id = "wifi-direct-transport",
                name = if (meshStatus.wifiDirectActivePeerCount > 0) {
                    "Wi-Fi Direct (${meshStatus.wifiDirectActivePeerCount} peers)"
                } else {
                    "Wi-Fi Direct Host"
                },
                status = if (meshStatus.wifiDirectRunning) "Online" else "Offline",
                nodeType = "TRANSPORT_HOST",
                transport = "WIFI_DIRECT",
            )
        }
        for (peer in blePeers) {
            nodes += GatewayNetworkNodeRecord(
                id = "ble:${peer.peerId}",
                name = "BLE Peer ${peer.peerId} (${peer.rssi} dBm)",
                status = "Online",
                nodeType = "DTN_PEER",
                transport = "BLE",
                rssiDbm = peer.rssi,
            )
        }
        for (peer in wifiDirectPeers) {
            val status = if (peer.isServiceVerified) "Online" else "Unknown"
            nodes += GatewayNetworkNodeRecord(
                id = "wfd:${peer.peerId}",
                name = "Wi-Fi Direct Peer ${peer.peerId} (port ${peer.servicePort})",
                status = status,
                nodeType = "DTN_PEER",
                transport = "WIFI_DIRECT",
            )
        }
        return nodes
    }

    private fun loadPersistedStateIfPresent() {
        val file = stateFile ?: return
        if (!file.exists() || !file.isFile) return
        try {
            val raw = String(file.readBytes(), Charsets.UTF_8)
            val root = JSONObject(raw)
            if (root.optInt("schema_version", -1) != STATE_SCHEMA_VERSION) return
            val recordsArr = root.optJSONArray("records") ?: JSONArray()
            val storedSha = root.optString("digest_sha256", "")
            val eventsArr = root.optJSONArray("security_events") ?: JSONArray()
            val canonical = canonicalDigestSource(
                recordsArr = recordsArr,
                eventsArr = eventsArr,
                lastIngestMillis = if (root.has("last_ingest_at")) root.optLong("last_ingest_at", -1L) else null,
            )
            if (storedSha != sha256Hex(canonical.toByteArray(Charsets.UTF_8))) {
                return
            }
            synchronized(lock) {
                recordsByMessageId.clear()
                for (i in 0 until recordsArr.length()) {
                    val recJson = recordsArr.optJSONObject(i) ?: continue
                    val record = decodeStoredRecord(recJson) ?: continue
                    recordsByMessageId[record.incident.messageId] = record
                }
                securityEvents.clear()
                for (i in 0 until eventsArr.length()) {
                    val evJson = eventsArr.optJSONObject(i) ?: continue
                    val event = decodeSecurityEvent(evJson) ?: continue
                    securityEvents.addLast(event)
                }
                lastIngestAtMillis = if (root.has("last_ingest_at")) {
                    root.optLong("last_ingest_at", -1L).takeIf { it >= 0L }
                } else {
                    null
                }
            }
        } catch (_: Exception) {
            // Corrupt or unreadable state fails closed to empty repository rather than trusting partial/unverified data.
        }
    }

    private fun persistStateLocked() {
        val file = stateFile ?: return
        try {
            file.parentFile?.mkdirs()
            val recordsArr = JSONArray().apply {
                recordsByMessageId.values.forEach { put(encodeStoredRecord(it)) }
            }
            val eventsArr = JSONArray().apply {
                securityEvents.forEach { put(encodeSecurityEvent(it)) }
            }
            val digestHex = sha256Hex(
                canonicalDigestSource(recordsArr, eventsArr, lastIngestAtMillis).toByteArray(Charsets.UTF_8),
            )
            val root = JSONObject().apply {
                put("schema_version", STATE_SCHEMA_VERSION)
                put("records", recordsArr)
                put("security_events", eventsArr)
                lastIngestAtMillis?.let { put("last_ingest_at", it) }
                put("digest_sha256", digestHex)
            }
            val bytes = root.toString().toByteArray(Charsets.UTF_8)
            val temp = File(file.parentFile, "${file.name}.tmp")
            FileOutputStream(temp).use { stream ->
                stream.write(bytes)
                stream.flush()
                stream.fd.sync()
            }
            try {
                Files.move(
                    temp.toPath(),
                    file.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                    StandardCopyOption.ATOMIC_MOVE,
                )
            } catch (_: AtomicMoveNotSupportedException) {
                Files.move(
                    temp.toPath(),
                    file.toPath(),
                    StandardCopyOption.REPLACE_EXISTING,
                )
            }
        } catch (_: Exception) {
        }
    }

    private fun canonicalDigestSource(
        recordsArr: JSONArray,
        eventsArr: JSONArray,
        lastIngestMillis: Long?,
    ): String = "$STATE_SCHEMA_VERSION|${recordsArr.toString()}|${eventsArr.toString()}|${lastIngestMillis ?: -1L}"

    private fun encodeStoredRecord(record: StoredRecord): JSONObject = JSONObject().apply {
        val inc = record.incident
        put("incident_id", inc.incidentId)
        put("message_id", inc.messageId)
        put("created_at", inc.createdAtMillis)
        put("received_at", inc.receivedAtMillis)
        put("updated_at", inc.updatedAtMillis)
        put("category", inc.categoryDisplay)
        put("priority", inc.priorityDisplay)
        put("description", inc.description)
        put("location_status", inc.location.status)
        inc.location.latitude?.let { put("latitude", it) }
        inc.location.longitude?.let { put("longitude", it) }
        inc.location.accuracyMeters?.let { put("accuracy_meters", it) }
        inc.location.timestampMillis?.let { put("location_timestamp", it) }
        put("delivery_state", inc.deliveryState.name)
        put("signature_state", inc.security.signatureState.name)
        put("sender_authorization_state", inc.security.senderAuthorizationState.name)
        put("payload_state", inc.security.payloadState.name)
        put("replay_state", inc.security.replayState.name)
        inc.security.verifiedAtMillis?.let { put("verified_at", it) }
        inc.batteryLevelPercent?.let { put("battery_level_percent", it) }
        inc.recipientKeyId?.let { put("recipient_key_id", it) }
        inc.dispatcherAcknowledgedAtMillis?.let { put("dispatcher_acknowledged_at", it) }
        inc.dispatcherAcknowledgedBy?.let { put("dispatcher_acknowledged_by", it) }
        inc.dispatcherNote?.let { put("dispatcher_note", it) }
        put("raw_envelope_sha256", record.rawEnvelopeSha256Hex)
        put("acknowledgement_id", record.ack.acknowledgementId)
        record.dispatcherAckId?.let { put("dispatcher_ack_id", it) }
    }

    private fun decodeStoredRecord(json: JSONObject): StoredRecord? {
        val incidentId = json.optString("incident_id", "").trim()
        val messageId = json.optString("message_id", "").trim()
        val ackId = json.optString("acknowledgement_id", "").trim()
        val digest = json.optString("raw_envelope_sha256", "").trim()
        if (incidentId.isEmpty() || messageId.isEmpty() || ackId.isEmpty() || digest.isEmpty()) {
            return null
        }
        val deliveryState = runCatching {
            GatewayDeliveryState.valueOf(json.optString("delivery_state"))
        }.getOrNull() ?: return null
        val sigState = runCatching {
            GatewaySignatureState.valueOf(json.optString("signature_state"))
        }.getOrNull() ?: return null
        val authState = runCatching {
            GatewaySenderAuthState.valueOf(json.optString("sender_authorization_state"))
        }.getOrNull() ?: return null
        val payloadState = runCatching {
            GatewayPayloadState.valueOf(json.optString("payload_state"))
        }.getOrNull() ?: return null
        val replayState = runCatching {
            GatewayReplayState.valueOf(json.optString("replay_state"))
        }.getOrNull() ?: return null

        val locStatus = json.optString("location_status", GatewayIncidentLocation.STATUS_UNAVAILABLE)
        val location = if (locStatus == GatewayIncidentLocation.STATUS_AVAILABLE &&
            json.has("latitude") && json.has("longitude")
        ) {
            GatewayIncidentLocation(
                status = GatewayIncidentLocation.STATUS_AVAILABLE,
                latitude = json.optDouble("latitude"),
                longitude = json.optDouble("longitude"),
                accuracyMeters = if (json.has("accuracy_meters")) json.optDouble("accuracy_meters") else null,
                timestampMillis = if (json.has("location_timestamp")) json.optLong("location_timestamp") else null,
            )
        } else {
            GatewayIncidentLocation.unavailable()
        }
        val receivedAt = json.optLong("received_at", -1L).takeIf { it >= 0L } ?: return null
        val incident = GatewayDashboardIncident(
            incidentId = incidentId,
            messageId = messageId,
            createdAtMillis = json.optLong("created_at", receivedAt),
            receivedAtMillis = receivedAt,
            updatedAtMillis = json.optLong("updated_at", receivedAt),
            categoryDisplay = json.optString("category", "Other"),
            priorityDisplay = json.optString("priority", "Medium"),
            description = json.optString("description", ""),
            location = location,
            deliveryState = deliveryState,
            security = GatewaySecurityStatus(
                signatureState = sigState,
                senderAuthorizationState = authState,
                payloadState = payloadState,
                replayState = replayState,
                verifiedAtMillis = if (json.has("verified_at")) json.optLong("verified_at") else null,
            ),
            batteryLevelPercent = if (json.has("battery_level_percent")) json.optInt("battery_level_percent") else null,
            recipientKeyId = json.optString("recipient_key_id", "").takeIf { it.isNotEmpty() },
            dispatcherAcknowledgedAtMillis = if (json.has("dispatcher_acknowledged_at")) {
                json.optLong("dispatcher_acknowledged_at")
            } else {
                null
            },
            dispatcherAcknowledgedBy = json.optString("dispatcher_acknowledged_by", "").takeIf { it.isNotEmpty() },
            dispatcherNote = json.optString("dispatcher_note", "").takeIf { it.isNotEmpty() },
        )
        return StoredRecord(
            incident = incident,
            ack = GatewayIngestAck(
                messageId = messageId,
                acknowledgementId = ackId,
                receivedAtMillis = receivedAt,
                deliveryState = deliveryState,
                incidentId = incidentId,
                duplicate = false,
            ),
            rawEnvelopeSha256Hex = digest,
            dispatcherAckId = json.optString("dispatcher_ack_id", "").takeIf { it.isNotEmpty() },
        )
    }

    private fun encodeSecurityEvent(event: GatewaySecurityEventRecord): JSONObject = JSONObject().apply {
        put("event_id", event.eventId)
        put("occurred_at", event.occurredAtMillis)
        put("recorded_at", event.recordedAtMillis)
        put("event_type", event.eventType)
        put("severity", event.severity)
        put("description", event.description)
        event.messageId?.let { put("message_id", it) }
        event.gatewayId?.let { put("gateway_id", it) }
        put("signature_state", event.signatureState.name)
        put("sender_authorization_state", event.senderAuthorizationState.name)
        put("payload_state", event.payloadState.name)
        put("replay_state", event.replayState.name)
        event.deliveryState?.let { put("delivery_state", it.name) }
        event.reasonCode?.let { put("reason_code", it) }
    }

    private fun decodeSecurityEvent(json: JSONObject): GatewaySecurityEventRecord? {
        val eventId = json.optString("event_id", "").trim()
        val eventType = json.optString("event_type", "").trim()
        val description = json.optString("description", "").trim()
        if (eventId.isEmpty() || eventType.isEmpty() || description.isEmpty()) return null
        val sig = runCatching { GatewaySignatureState.valueOf(json.optString("signature_state")) }.getOrNull()
            ?: GatewaySignatureState.UNVERIFIED
        val auth = runCatching { GatewaySenderAuthState.valueOf(json.optString("sender_authorization_state")) }.getOrNull()
            ?: GatewaySenderAuthState.UNKNOWN
        val pay = runCatching { GatewayPayloadState.valueOf(json.optString("payload_state")) }.getOrNull()
            ?: GatewayPayloadState.NOT_DECRYPTED
        val rep = runCatching { GatewayReplayState.valueOf(json.optString("replay_state")) }.getOrNull()
            ?: GatewayReplayState.NOT_CHECKED
        val deliv = json.optString("delivery_state", "").takeIf { it.isNotEmpty() }?.let {
            runCatching { GatewayDeliveryState.valueOf(it) }.getOrNull()
        }
        return GatewaySecurityEventRecord(
            eventId = eventId,
            occurredAtMillis = json.optLong("occurred_at", 0L),
            recordedAtMillis = json.optLong("recorded_at", 0L),
            eventType = eventType,
            severity = json.optString("severity", "INFO"),
            description = description,
            messageId = json.optString("message_id", "").takeIf { it.isNotEmpty() },
            gatewayId = json.optString("gateway_id", "").takeIf { it.isNotEmpty() },
            signatureState = sig,
            senderAuthorizationState = auth,
            payloadState = pay,
            replayState = rep,
            deliveryState = deliv,
            reasonCode = json.optString("reason_code", "").takeIf { it.isNotEmpty() },
        )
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
        const val DEFAULT_DISPATCHER_ID: String = "command-dispatcher"
        private const val MAX_SECURITY_EVENTS: Int = 200
        private const val STATE_SCHEMA_VERSION: Int = 1
    }
}
