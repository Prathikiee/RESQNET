package com.resqnet.app.gateway

import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.dtn.model.DtnPriority
import org.json.JSONArray
import org.json.JSONException
import org.json.JSONObject
import java.time.Instant
import java.util.Locale

enum class GatewayDeliveryState {
    RECEIVED_BY_GATEWAY,
    DELIVERED_TO_DASHBOARD,
    EXPIRED,
    REJECTED_OR_FAILED,
}

enum class GatewaySignatureState {
    UNVERIFIED,
    SIGNATURE_VERIFIED,
    SIGNATURE_INVALID,
}

enum class GatewaySenderAuthState {
    UNKNOWN,
    SENDER_AUTHORIZED,
    UNAUTHORIZED_SENDER,
}

enum class GatewayPayloadState {
    NOT_DECRYPTED,
    DECRYPTED_SUCCESS,
    DECRYPTION_FAILED,
}

enum class GatewayReplayState {
    NOT_CHECKED,
    CLEAR,
    REPLAY_DETECTED,
}

data class GatewayIncidentLocation(
    val status: String,
    val latitude: Double? = null,
    val longitude: Double? = null,
    val accuracyMeters: Double? = null,
    val timestampMillis: Long? = null,
) {
    fun formattedDisplay(): String {
        if (status != STATUS_AVAILABLE || latitude == null || longitude == null) {
            return "Location unavailable"
        }
        val coords = String.format(Locale.US, "%.4f, %.4f", latitude, longitude)
        return if (accuracyMeters != null && accuracyMeters.isFinite()) {
            "$coords (±${accuracyMeters.toInt().coerceAtLeast(1)}m)"
        } else {
            coords
        }
    }

    fun toJson(): JSONObject = JSONObject().apply {
        put("status", status)
        if (status == STATUS_AVAILABLE && latitude != null && longitude != null) {
            put("latitude", latitude)
            put("longitude", longitude)
            accuracyMeters?.let { put("accuracy_meters", it) }
            timestampMillis?.let { put("timestamp", Instant.ofEpochMilli(it).toString()) }
        }
    }

    companion object {
        const val STATUS_AVAILABLE: String = "LOCATION_AVAILABLE"
        const val STATUS_UNAVAILABLE: String = "LOCATION_UNAVAILABLE"

        fun unavailable(): GatewayIncidentLocation = GatewayIncidentLocation(status = STATUS_UNAVAILABLE)
    }
}

data class GatewaySecurityStatus(
    val signatureState: GatewaySignatureState,
    val senderAuthorizationState: GatewaySenderAuthState,
    val payloadState: GatewayPayloadState,
    val replayState: GatewayReplayState,
    val verifiedAtMillis: Long? = null,
) {
    val isFullyVerified: Boolean
        get() = signatureState == GatewaySignatureState.SIGNATURE_VERIFIED &&
            senderAuthorizationState == GatewaySenderAuthState.SENDER_AUTHORIZED &&
            payloadState == GatewayPayloadState.DECRYPTED_SUCCESS &&
            replayState == GatewayReplayState.CLEAR

    fun toDashboardJson(): JSONObject = JSONObject().apply {
        put("signatureState", signatureState.name)
        put("senderAuthorizationState", senderAuthorizationState.name)
        put("payloadState", payloadState.name)
        put("replayState", replayState.name)
        verifiedAtMillis?.let { put("verifiedAt", Instant.ofEpochMilli(it).toString()) }
    }

    fun toContractJson(): JSONObject = JSONObject().apply {
        put("signature_state", signatureState.name)
        put("sender_authorization_state", senderAuthorizationState.name)
        put("payload_state", payloadState.name)
        put("replay_state", replayState.name)
        verifiedAtMillis?.let { put("verified_at", Instant.ofEpochMilli(it).toString()) }
    }
}

data class GatewayDashboardIncident(
    val incidentId: String,
    val messageId: String,
    val createdAtMillis: Long,
    val receivedAtMillis: Long,
    val updatedAtMillis: Long,
    val categoryDisplay: String,
    val priorityDisplay: String,
    val description: String,
    val location: GatewayIncidentLocation,
    val deliveryState: GatewayDeliveryState,
    val security: GatewaySecurityStatus,
    val batteryLevelPercent: Int? = null,
    val recipientKeyId: String? = null,
    val dispatcherAcknowledgedAtMillis: Long? = null,
    val dispatcherAcknowledgedBy: String? = null,
    val dispatcherNote: String? = null,
) {
    fun toDashboardAlertJson(): JSONObject = JSONObject().apply {
        put("id", messageId)
        put("incidentId", incidentId)
        put("type", categoryDisplay)
        put("description", description)
        put("location", location.formattedDisplay())
        put("locationDetails", location.toJson())
        put("time", Instant.ofEpochMilli(receivedAtMillis).toString())
        put("createdAt", Instant.ofEpochMilli(createdAtMillis).toString())
        put("priority", priorityDisplay)
        put("deliveryState", deliveryState.name)
        put("securityMetadata", security.toDashboardJson())
        batteryLevelPercent?.let { put("batteryLevelPercent", it) }
        dispatcherAcknowledgedAtMillis?.let {
            put("acknowledgedAt", Instant.ofEpochMilli(it).toString())
        }
        dispatcherAcknowledgedBy?.let { put("acknowledgedBy", it) }
        dispatcherNote?.let { put("acknowledgementNote", it) }
    }

    fun toContractItemJson(): JSONObject = JSONObject().apply {
        put("incident_id", incidentId)
        put("message_id", messageId)
        put("created_at", Instant.ofEpochMilli(createdAtMillis).toString())
        put("received_at", Instant.ofEpochMilli(receivedAtMillis).toString())
        put("updated_at", Instant.ofEpochMilli(updatedAtMillis).toString())
        put("category", categoryDisplay)
        put("priority", priorityDisplay)
        put("description", description)
        put("location", location.toJson())
        put("delivery_state", deliveryState.name)
        put("security", security.toContractJson())
        dispatcherAcknowledgedAtMillis?.let {
            put("acknowledged_at", Instant.ofEpochMilli(it).toString())
        }
        dispatcherAcknowledgedBy?.let { put("acknowledged_by", it) }
        dispatcherNote?.let { put("acknowledgement_note", it) }
    }
}

data class GatewayNetworkNodeRecord(
    val id: String,
    val name: String,
    val status: String,
    val nodeType: String? = null,
    val transport: String? = null,
    val rssiDbm: Int? = null,
    val lastSeenAtMillis: Long? = null,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("id", id)
        put("name", name)
        put("status", status)
        nodeType?.let { put("nodeType", it) }
        transport?.let { put("transport", it) }
        rssiDbm?.let { put("rssiDbm", it) }
        lastSeenAtMillis?.let { put("lastSeen", Instant.ofEpochMilli(it).toString()) }
    }
}

data class GatewayDtnQueueTelemetry(
    val totalEnvelopes: Int = 0,
    val queuedOfflineCount: Int = 0,
    val transmittingCount: Int = 0,
    val forwardedToPeerCount: Int = 0,
    val deliveredToGatewayCount: Int = 0,
    val expiredCount: Int = 0,
    val failedCount: Int = 0,
) {
    val activePendingCount: Int
        get() = queuedOfflineCount + transmittingCount

    fun toJson(): JSONObject = JSONObject().apply {
        put("totalEnvelopes", totalEnvelopes)
        put("queuedOffline", queuedOfflineCount)
        put("transmitting", transmittingCount)
        put("forwardedToPeer", forwardedToPeerCount)
        put("deliveredToGateway", deliveredToGatewayCount)
        put("expired", expiredCount)
        put("failed", failedCount)
    }
}

data class GatewayDispatcherAckResponse(
    val messageId: String,
    val incidentId: String,
    val acknowledgementId: String,
    val acknowledgedAtMillis: Long,
    val acknowledgedBy: String,
    val note: String? = null,
    val duplicate: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("message_id", messageId)
        put("incident_id", incidentId)
        put("acknowledgement_id", acknowledgementId)
        put("acknowledged_at", Instant.ofEpochMilli(acknowledgedAtMillis).toString())
        put("acknowledged_by", acknowledgedBy)
        note?.let { put("note", it) }
        put("duplicate", duplicate)
    }
}

data class GatewaySecurityEventRecord(
    val eventId: String,
    val occurredAtMillis: Long,
    val recordedAtMillis: Long,
    val eventType: String,
    val severity: String,
    val description: String,
    val messageId: String? = null,
    val gatewayId: String? = null,
    val signatureState: GatewaySignatureState = GatewaySignatureState.UNVERIFIED,
    val senderAuthorizationState: GatewaySenderAuthState = GatewaySenderAuthState.UNKNOWN,
    val payloadState: GatewayPayloadState = GatewayPayloadState.NOT_DECRYPTED,
    val replayState: GatewayReplayState = GatewayReplayState.NOT_CHECKED,
    val deliveryState: GatewayDeliveryState? = null,
    val reasonCode: String? = null,
) {
    fun toDashboardEventJson(): JSONObject = JSONObject().apply {
        put("id", eventId)
        put("description", description)
        put("time", Instant.ofEpochMilli(recordedAtMillis).toString())
        put("eventType", eventType)
        put("severity", severity)
        messageId?.let { put("messageId", it) }
        reasonCode?.let { put("reasonCode", it) }
        deliveryState?.let { put("deliveryState", it.name) }
    }

    fun toContractEventJson(): JSONObject = JSONObject().apply {
        put("event_id", eventId)
        put("occurred_at", Instant.ofEpochMilli(occurredAtMillis).toString())
        put("recorded_at", Instant.ofEpochMilli(recordedAtMillis).toString())
        put("event_type", eventType)
        put("severity", severity)
        messageId?.let { put("message_id", it) }
        gatewayId?.let { put("gateway_id", it) }
        put("signature_state", signatureState.name)
        put("sender_authorization_state", senderAuthorizationState.name)
        put("payload_state", payloadState.name)
        put("replay_state", replayState.name)
        deliveryState?.let { put("delivery_state", it.name) }
        reasonCode?.let { put("reason_code", it) }
        put("details", description)
    }
}

data class GatewayIngestRequest(
    val protocolVersion: Int,
    val messageId: String,
    val gatewayId: String,
    val ingestTimestampMillis: Long,
    val rawWireEnvelopeBase64: String,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("protocol_version", protocolVersion)
        put("message_id", messageId)
        put(
            "gateway_metadata",
            JSONObject().apply {
                put("gateway_id", gatewayId)
                put("ingest_timestamp", ingestTimestampMillis)
            },
        )
        put("raw_wire_envelope_b64", rawWireEnvelopeBase64)
    }

    companion object {
        fun fromJson(json: JSONObject): GatewayIngestRequest? {
            if (!json.has("protocol_version") || !json.has("message_id") || !json.has("raw_wire_envelope_b64")) {
                return null
            }
            val protocolVersion = json.optInt("protocol_version", -1)
            val messageId = json.optString("message_id", "").trim()
            val rawB64 = json.optString("raw_wire_envelope_b64", "").trim()
            val meta = json.optJSONObject("gateway_metadata") ?: return null
            val gatewayId = meta.optString("gateway_id", "").trim()
            val ingestTs = meta.optLong("ingest_timestamp", -1L)
            if (protocolVersion <= 0 || messageId.isEmpty() || gatewayId.isEmpty() || rawB64.isEmpty() || ingestTs < 0L) {
                return null
            }
            return GatewayIngestRequest(
                protocolVersion = protocolVersion,
                messageId = messageId,
                gatewayId = gatewayId,
                ingestTimestampMillis = ingestTs,
                rawWireEnvelopeBase64 = rawB64,
            )
        }
    }
}

data class GatewayIngestAck(
    val messageId: String,
    val acknowledgementId: String,
    val receivedAtMillis: Long,
    val deliveryState: GatewayDeliveryState,
    val incidentId: String,
    val duplicate: Boolean = false,
) {
    fun toJson(): JSONObject = JSONObject().apply {
        put("message_id", messageId)
        put("acknowledgement_id", acknowledgementId)
        put("received_at", Instant.ofEpochMilli(receivedAtMillis).toString())
        put("delivery_state", deliveryState.name)
        put("incident_id", incidentId)
        put("duplicate", duplicate)
    }

    companion object {
        fun fromJson(json: JSONObject): GatewayIngestAck? {
            val messageId = json.optString("message_id", "").trim()
            val ackId = json.optString("acknowledgement_id", "").trim()
            val receivedAtStr = json.optString("received_at", "").trim()
            val deliveryStr = json.optString("delivery_state", "").trim()
            val incidentId = json.optString("incident_id", "").trim()
            if (messageId.isEmpty() || ackId.isEmpty() || receivedAtStr.isEmpty() || incidentId.isEmpty()) {
                return null
            }
            val state = runCatching { GatewayDeliveryState.valueOf(deliveryStr) }.getOrNull() ?: return null
            val receivedAtMillis = runCatching { Instant.parse(receivedAtStr).toEpochMilli() }.getOrNull() ?: return null
            return GatewayIngestAck(
                messageId = messageId,
                acknowledgementId = ackId,
                receivedAtMillis = receivedAtMillis,
                deliveryState = state,
                incidentId = incidentId,
                duplicate = json.optBoolean("duplicate", false),
            )
        }
    }
}

sealed interface GatewayIngestResult {
    data class Accepted(
        val ack: GatewayIngestAck,
        val httpStatus: Int,
    ) : GatewayIngestResult

    data class Rejected(
        val httpStatus: Int,
        val code: String,
        val safeMessage: String,
        val isRetryable: Boolean,
    ) : GatewayIngestResult

    data class NetworkFailure(
        val safeMessage: String,
    ) : GatewayIngestResult
}

internal data class ParsedInnerSosPayload(
    val categoryDisplay: String,
    val description: String,
    val createdAtMillis: Long,
    val location: GatewayIncidentLocation,
    val batteryLevelPercent: Int?,
)

internal object DecryptedSosPayloadParser {
    fun parse(
        plaintextBytes: ByteArray,
        fallbackCategoryCode: Int,
        fallbackCreatedAtMillis: Long,
    ): ParsedInnerSosPayload? {
        val text = try {
            String(plaintextBytes, Charsets.UTF_8)
        } catch (_: Exception) {
            return null
        }
        val json = try {
            JSONObject(text)
        } catch (_: JSONException) {
            return null
        }
        val schemaVersion = json.optInt("schema_version", -1)
        if (schemaVersion != 1) {
            return null
        }
        val rawCategory = json.optString("emergency_category", "")
        val category = EmergencyCategory.fromLabel(rawCategory)
            ?: when (fallbackCategoryCode) {
                EmergencyCategory.MEDICAL.ordinal -> EmergencyCategory.MEDICAL
                EmergencyCategory.FLOOD.ordinal -> EmergencyCategory.FLOOD
                EmergencyCategory.FIRE.ordinal -> EmergencyCategory.FIRE
                else -> EmergencyCategory.OTHER
            }
        val description = json.optString("incident_description", "").trim()
            .ifEmpty { "Emergency SOS (${category.displayLabel})" }
        val createdAt = json.optLong("creation_time", fallbackCreatedAtMillis)

        val locObj = json.optJSONObject("location")
        val location = if (locObj != null && locObj.optString("status") == LocationStatus.AVAILABLE.name) {
            val lat = if (locObj.has("latitude")) locObj.optDouble("latitude", Double.NaN) else Double.NaN
            val lon = if (locObj.has("longitude")) locObj.optDouble("longitude", Double.NaN) else Double.NaN
            if (lat.isFinite() && lat in -90.0..90.0 && lon.isFinite() && lon in -180.0..180.0) {
                val acc = if (locObj.has("accuracy_meters")) {
                    locObj.optDouble("accuracy_meters", Double.NaN).takeIf { it.isFinite() && it >= 0.0 }
                } else {
                    null
                }
                val fixTs = if (locObj.has("fix_timestamp")) {
                    locObj.optLong("fix_timestamp", -1L).takeIf { it >= 0L }
                } else {
                    null
                }
                GatewayIncidentLocation(
                    status = GatewayIncidentLocation.STATUS_AVAILABLE,
                    latitude = lat,
                    longitude = lon,
                    accuracyMeters = acc,
                    timestampMillis = fixTs,
                )
            } else {
                GatewayIncidentLocation.unavailable()
            }
        } else {
            GatewayIncidentLocation.unavailable()
        }

        val battery = if (json.has("battery_level_percent")) {
            json.optInt("battery_level_percent", -1).takeIf { it in 0..100 }
        } else {
            null
        }
        return ParsedInnerSosPayload(
            categoryDisplay = category.displayLabel,
            description = description,
            createdAtMillis = createdAt,
            location = location,
            batteryLevelPercent = battery,
        )
    }

    fun mapPriorityDisplay(priority: DtnPriority): String = when (priority) {
        DtnPriority.CRITICAL -> "Critical"
        DtnPriority.URGENT -> "High"
        DtnPriority.ROUTINE -> "Medium"
    }

    fun buildJsonArray(items: List<JSONObject>): JSONArray = JSONArray().apply {
        items.forEach { put(it) }
    }
}
