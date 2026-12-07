package com.resqnet.app.gateway

import com.resqnet.app.dtn.model.DtnEnvelope
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.withContext
import org.json.JSONException
import org.json.JSONObject
import java.io.IOException
import java.net.HttpURLConnection
import java.net.MalformedURLException
import java.net.URL
import java.util.Base64

/**
 * HTTP client submitting queued `DEC-06` SOS wire envelopes from Android Gateway/relay devices
 * to a RESQNET Gateway backend (`POST /api/v1/incidents/ingest`) and validating structured
 * delivery acknowledgements fail-closed.
 */
class HttpGatewayClient(
    private val gatewayId: String = GatewayIncidentRepository.DEFAULT_GATEWAY_ID,
    private val ioDispatcher: CoroutineDispatcher = Dispatchers.IO,
    private val connectTimeoutMillis: Int = DEFAULT_TIMEOUT_MILLIS,
    private val readTimeoutMillis: Int = DEFAULT_TIMEOUT_MILLIS,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
) {
    suspend fun uploadEnvelope(
        baseUrl: String,
        envelope: DtnEnvelope,
    ): GatewayIngestResult = withContext(ioDispatcher) {
        val endpointUrl = validateEndpointUrl(baseUrl)
            ?: return@withContext GatewayIngestResult.Rejected(
                httpStatus = 400,
                code = "INVALID_GATEWAY_URL",
                safeMessage = "Gateway URL must use http or https without embedded credentials",
                isRetryable = false,
            )

        val ingestRequest = GatewayIngestRequest(
            protocolVersion = envelope.protocolVersion,
            messageId = envelope.messageId,
            gatewayId = gatewayId,
            ingestTimestampMillis = currentTimeMillis(),
            rawWireEnvelopeBase64 = Base64.getEncoder().encodeToString(envelope.rawEnvelopeBytes),
        )
        val payloadBytes = ingestRequest.toJson().toString().toByteArray(Charsets.UTF_8)

        var conn: HttpURLConnection? = null
        try {
            conn = (endpointUrl.openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                doInput = true
                useCaches = false
                connectTimeout = connectTimeoutMillis
                readTimeout = readTimeoutMillis
                setRequestProperty("Content-Type", "application/json; charset=utf-8")
                setRequestProperty("Accept", "application/json")
                setRequestProperty("Idempotency-Key", envelope.messageId)
                setFixedLengthStreamingMode(payloadBytes.size)
            }
            conn.outputStream.use { out ->
                out.write(payloadBytes)
                out.flush()
            }

            val status = conn.responseCode
            val stream = if (status in 200..299) conn.inputStream else conn.errorStream
            val bodyText = stream?.use { s ->
                val buffer = s.readBytes()
                if (buffer.size > MAX_RESPONSE_BYTES) {
                    return@withContext GatewayIngestResult.NetworkFailure("Gateway response exceeded size limit")
                }
                String(buffer, Charsets.UTF_8)
            } ?: ""

            if (status in 200..299) {
                val json = try {
                    JSONObject(bodyText)
                } catch (_: JSONException) {
                    return@withContext GatewayIngestResult.Rejected(
                        httpStatus = status,
                        code = "MALFORMED_ACK",
                        safeMessage = "Gateway returned invalid JSON acknowledgement",
                        isRetryable = true,
                    )
                }
                val ack = GatewayIngestAck.fromJson(json)
                if (ack == null ||
                    ack.messageId != envelope.messageId ||
                    ack.deliveryState != GatewayDeliveryState.DELIVERED_TO_DASHBOARD
                ) {
                    return@withContext GatewayIngestResult.Rejected(
                        httpStatus = status,
                        code = "INCOMPLETE_ACK",
                        safeMessage = "Gateway acknowledgement did not confirm durable registration for this message",
                        isRetryable = true,
                    )
                }
                return@withContext GatewayIngestResult.Accepted(ack = ack, httpStatus = status)
            }

            val errJson = runCatching { JSONObject(bodyText) }.getOrNull()
            val code = errJson?.optString("code", "HTTP_$status")?.takeIf { it.isNotBlank() } ?: "HTTP_$status"
            val msg = errJson?.optString("message", "Gateway rejected envelope (HTTP $status)")
                ?.takeIf { it.isNotBlank() }
                ?: "Gateway rejected envelope (HTTP $status)"
            val retryableFromServer = errJson?.optBoolean("retryable", false) == true
            val isRetryable = retryableFromServer || status == 408 || status == 429 || status >= 500
            GatewayIngestResult.Rejected(
                httpStatus = status,
                code = code,
                safeMessage = msg,
                isRetryable = isRetryable,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (io: IOException) {
            GatewayIngestResult.NetworkFailure(
                safeMessage = "Gateway network error: ${io.javaClass.simpleName}",
            )
        } finally {
            conn?.disconnect()
        }
    }

    private fun validateEndpointUrl(rawBaseUrl: String): URL? {
        val trimmed = rawBaseUrl.trim()
        if (trimmed.isEmpty()) return null
        return try {
            val base = URL(trimmed)
            val proto = base.protocol.lowercase()
            if (proto != "http" && proto != "https") return null
            if (!base.userInfo.isNullOrEmpty()) return null
            URL(base, INGEST_PATH)
        } catch (_: MalformedURLException) {
            null
        }
    }

    companion object {
        const val INGEST_PATH: String = "/api/v1/incidents/ingest"
        private const val DEFAULT_TIMEOUT_MILLIS: Int = 10_000
        private const val MAX_RESPONSE_BYTES: Int = 64 * 1024
    }
}
