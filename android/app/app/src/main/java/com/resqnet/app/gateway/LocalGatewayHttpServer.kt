package com.resqnet.app.gateway

import com.resqnet.app.BuildConfig
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.InboundEnvelopeValidator
import com.resqnet.app.mesh.ingress.InboundValidationResult
import com.resqnet.app.mesh.ingress.WireEnvelopeParseResult
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.DefaultGatewayIngestionSecurityService
import com.resqnet.app.security.integration.DtnEnvelopeGatewayMapper
import com.resqnet.app.security.integration.GatewayDecryptionOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.verification.AuthorizationOutcome
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SignatureOutcome
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.isActive
import kotlinx.coroutines.launch
import org.json.JSONException
import org.json.JSONObject
import java.io.BufferedInputStream
import java.io.ByteArrayOutputStream
import java.io.EOFException
import java.io.IOException
import java.io.InputStream
import java.io.OutputStream
import java.net.InetAddress
import java.net.InetSocketAddress
import java.net.ServerSocket
import java.net.Socket
import java.net.SocketException
import java.net.URLDecoder
import java.util.Base64
import java.util.Locale

sealed interface LocalGatewayProcessResult {
    data class Accepted(
        val httpStatus: Int,
        val ack: GatewayIngestAck,
    ) : LocalGatewayProcessResult

    data class Rejected(
        val httpStatus: Int,
        val code: String,
        val safeMessage: String,
        val isRetryable: Boolean,
    ) : LocalGatewayProcessResult
}

/**
 * Shared RESQNET Gateway cryptographic verification, HPKE/AES-GCM decryption, and durable
 * dashboard registration processor used by both the embedded [LocalGatewayHttpServer] and
 * direct on-device Gateway DTN ingestion.
 */
class LocalGatewayIngestionProcessor(
    val repository: GatewayIncidentRepository,
    private val securityServiceProvider: () -> DefaultGatewayIngestionSecurityService?,
    private val decryptionKeyHandleProvider: () -> DecryptionKeyHandle?,
    private val wireEnvelopeParser: Dec06BinaryWireEnvelopeCodec = Dec06BinaryWireEnvelopeCodec(),
    private val validator: InboundEnvelopeValidator = InboundEnvelopeValidator(),
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
) {
    suspend fun ingestWireEnvelope(
        rawWireBytes: ByteArray,
        expectedMessageId: String? = null,
        expectedProtocolVersion: Int? = null,
    ): LocalGatewayProcessResult {
        if (rawWireBytes.isEmpty()) {
            return LocalGatewayProcessResult.Rejected(
                httpStatus = 400,
                code = "EMPTY_ENVELOPE",
                safeMessage = "Wire envelope payload is empty",
                isRetryable = false,
            )
        }

        val parsed = wireEnvelopeParser.parse(rawWireBytes)
        if (parsed is WireEnvelopeParseResult.Malformed) {
            repository.recordSecurityRejectionEvent(
                eventType = "MALFORMED_ENVELOPE",
                severity = "WARN",
                description = "Rejected malformed wire envelope (${parsed.code})",
                messageId = expectedMessageId,
                signatureState = GatewaySignatureState.UNVERIFIED,
                senderAuthorizationState = GatewaySenderAuthState.UNKNOWN,
                payloadState = GatewayPayloadState.NOT_DECRYPTED,
                replayState = GatewayReplayState.NOT_CHECKED,
                reasonCode = parsed.code.name,
            )
            return LocalGatewayProcessResult.Rejected(
                httpStatus = 400,
                code = parsed.code.name,
                safeMessage = parsed.safeReason,
                isRetryable = false,
            )
        }

        val parsedEnvelope = (parsed as WireEnvelopeParseResult.Parsed).envelope
        if (expectedMessageId != null && expectedMessageId != parsedEnvelope.messageId) {
            return LocalGatewayProcessResult.Rejected(
                httpStatus = 400,
                code = "MESSAGE_ID_MISMATCH",
                safeMessage = "Request message_id does not match signed wire envelope",
                isRetryable = false,
            )
        }
        if (expectedProtocolVersion != null && expectedProtocolVersion != parsedEnvelope.protocolVersion) {
            return LocalGatewayProcessResult.Rejected(
                httpStatus = 400,
                code = "PROTOCOL_VERSION_MISMATCH",
                safeMessage = "Request protocol_version does not match wire envelope",
                isRetryable = false,
            )
        }

        when (val existing = repository.checkDuplicateOrConflict(parsedEnvelope.messageId, rawWireBytes)) {
            is GatewayIncidentRepository.RegistrationOutcome.DuplicateRetry -> {
                return LocalGatewayProcessResult.Accepted(
                    httpStatus = 200,
                    ack = existing.ack,
                )
            }

            is GatewayIncidentRepository.RegistrationOutcome.Conflict -> {
                repository.recordSecurityRejectionEvent(
                    eventType = "CONFLICTING_MESSAGE_ID",
                    severity = "HIGH",
                    description = "Rejected conflicting payload reusing existing message_id ${parsedEnvelope.messageId}",
                    messageId = parsedEnvelope.messageId,
                    signatureState = GatewaySignatureState.UNVERIFIED,
                    senderAuthorizationState = GatewaySenderAuthState.UNKNOWN,
                    payloadState = GatewayPayloadState.NOT_DECRYPTED,
                    replayState = GatewayReplayState.REPLAY_DETECTED,
                    reasonCode = "CONFLICTING_MESSAGE_ID",
                )
                return LocalGatewayProcessResult.Rejected(
                    httpStatus = 409,
                    code = "CONFLICTING_MESSAGE_ID",
                    safeMessage = existing.safeMessage,
                    isRetryable = false,
                )
            }

            is GatewayIncidentRepository.RegistrationOutcome.Registered,
            null,
            -> Unit
        }

        val validationResult = validator.validateAndBuild(parsedEnvelope, rawWireBytes)
        if (validationResult is InboundValidationResult.Invalid) {
            repository.recordSecurityRejectionEvent(
                eventType = "MALFORMED_ENVELOPE",
                severity = "WARN",
                description = "Rejected structurally invalid wire envelope ${parsedEnvelope.messageId}",
                messageId = parsedEnvelope.messageId,
                signatureState = GatewaySignatureState.UNVERIFIED,
                senderAuthorizationState = GatewaySenderAuthState.UNKNOWN,
                payloadState = GatewayPayloadState.NOT_DECRYPTED,
                replayState = GatewayReplayState.NOT_CHECKED,
                reasonCode = validationResult.code.name,
            )
            return LocalGatewayProcessResult.Rejected(
                httpStatus = 400,
                code = validationResult.code.name,
                safeMessage = validationResult.safeReason,
                isRetryable = false,
            )
        }

        val dtnEnvelope: DtnEnvelope = (validationResult as InboundValidationResult.Valid).validated.dtnEnvelope
        val securityService = securityServiceProvider()
        val decryptionKeyHandle = decryptionKeyHandleProvider()
        if (securityService == null || decryptionKeyHandle == null) {
            return LocalGatewayProcessResult.Rejected(
                httpStatus = 503,
                code = "GATEWAY_DECRYPTION_UNPROVISIONED",
                safeMessage = "Gateway decryption key is not provisioned",
                isRetryable = true,
            )
        }

        val decryptRequestOutcome = DtnEnvelopeGatewayMapper.toDec03GatewayDecryptionRequest(
            envelope = dtnEnvelope,
            decryptionKey = decryptionKeyHandle,
            claimedCategory = parsedEnvelope.claimedCategory,
            requestedOperation = parsedEnvelope.requestedOperation,
            rawCredentialEvidence = parsedEnvelope.credentialEvidenceBytes(),
        )
        if (decryptRequestOutcome is SecurityOutcome.Failure) {
            repository.recordSecurityRejectionEvent(
                eventType = "DECRYPTION_FAILED",
                severity = "HIGH",
                description = "Envelope ${dtnEnvelope.messageId} missing valid DEC-03 encapsulation fields",
                messageId = dtnEnvelope.messageId,
                signatureState = GatewaySignatureState.UNVERIFIED,
                senderAuthorizationState = GatewaySenderAuthState.UNKNOWN,
                payloadState = GatewayPayloadState.DECRYPTION_FAILED,
                replayState = GatewayReplayState.NOT_CHECKED,
                reasonCode = decryptRequestOutcome.failure.code.name,
            )
            return LocalGatewayProcessResult.Rejected(
                httpStatus = 422,
                code = decryptRequestOutcome.failure.code.name,
                safeMessage = decryptRequestOutcome.failure.safeMessage,
                isRetryable = false,
            )
        }

        val decryptReq = (decryptRequestOutcome as SecurityOutcome.Success).value
        val attestedResult = securityService.ingestDecryptAndAttest(
            request = decryptReq,
            wipePlaintextAfterAttestation = false,
        )

        return when (val outcome = attestedResult.outcome) {
            is GatewayDecryptionOutcome.Decrypted -> {
                val parsedPayload = outcome.use { dec ->
                    DecryptedSosPayloadParser.parse(
                        plaintextBytes = dec.toByteArray(),
                        fallbackCategoryCode = dtnEnvelope.coarseCategory,
                        fallbackCreatedAtMillis = dtnEnvelope.creationTime,
                    )
                }
                if (parsedPayload == null) {
                    repository.recordSecurityRejectionEvent(
                        eventType = "DECRYPTION_FAILED",
                        severity = "HIGH",
                        description = "Decrypted payload for ${dtnEnvelope.messageId} had invalid SOS schema",
                        messageId = dtnEnvelope.messageId,
                        signatureState = GatewaySignatureState.SIGNATURE_VERIFIED,
                        senderAuthorizationState = GatewaySenderAuthState.SENDER_AUTHORIZED,
                        payloadState = GatewayPayloadState.DECRYPTION_FAILED,
                        replayState = GatewayReplayState.CLEAR,
                        reasonCode = "INVALID_INNER_PAYLOAD_JSON",
                    )
                    return LocalGatewayProcessResult.Rejected(
                        httpStatus = 422,
                        code = "INVALID_INNER_PAYLOAD_JSON",
                        safeMessage = "Decrypted payload does not match RESQNET SOS schema v1",
                        isRetryable = false,
                    )
                }

                val now = currentTimeMillis()
                val incident = GatewayDashboardIncident(
                    incidentId = "inc-${dtnEnvelope.messageId}",
                    messageId = dtnEnvelope.messageId,
                    createdAtMillis = parsedPayload.createdAtMillis,
                    receivedAtMillis = now,
                    updatedAtMillis = now,
                    categoryDisplay = parsedPayload.categoryDisplay,
                    priorityDisplay = DecryptedSosPayloadParser.mapPriorityDisplay(dtnEnvelope.priority),
                    description = parsedPayload.description,
                    location = parsedPayload.location,
                    deliveryState = GatewayDeliveryState.DELIVERED_TO_DASHBOARD,
                    security = GatewaySecurityStatus(
                        signatureState = GatewaySignatureState.SIGNATURE_VERIFIED,
                        senderAuthorizationState = GatewaySenderAuthState.SENDER_AUTHORIZED,
                        payloadState = GatewayPayloadState.DECRYPTED_SUCCESS,
                        replayState = GatewayReplayState.CLEAR,
                        verifiedAtMillis = now,
                    ),
                    batteryLevelPercent = parsedPayload.batteryLevelPercent,
                    recipientKeyId = dtnEnvelope.recipientKeyId,
                )

                when (val reg = repository.registerVerifiedIncident(incident, rawWireBytes)) {
                    is GatewayIncidentRepository.RegistrationOutcome.Registered ->
                        LocalGatewayProcessResult.Accepted(httpStatus = 201, ack = reg.ack)

                    is GatewayIncidentRepository.RegistrationOutcome.DuplicateRetry ->
                        LocalGatewayProcessResult.Accepted(httpStatus = 200, ack = reg.ack)

                    is GatewayIncidentRepository.RegistrationOutcome.Conflict ->
                        LocalGatewayProcessResult.Rejected(
                            httpStatus = 409,
                            code = "CONFLICTING_MESSAGE_ID",
                            safeMessage = reg.safeMessage,
                            isRetryable = false,
                        )
                }
            }

            is GatewayDecryptionOutcome.Rejected -> {
                recordOutcomeFailure(dtnEnvelope.messageId, outcome)
            }
        }
    }

    private fun recordOutcomeFailure(
        messageId: String,
        outcome: GatewayDecryptionOutcome,
    ): LocalGatewayProcessResult.Rejected {
        val report = outcome.securityReport
        val failureCode = report.failureCode ?: SecurityFailureCode.DECRYPTION_FAILED
        val sigState = when (report.signatureOutcome) {
            SignatureOutcome.SIGNATURE_VERIFIED -> GatewaySignatureState.SIGNATURE_VERIFIED
            SignatureOutcome.SIGNATURE_INVALID -> GatewaySignatureState.SIGNATURE_INVALID
            SignatureOutcome.UNVERIFIED -> GatewaySignatureState.UNVERIFIED
        }
        val authState = when (report.authorizationOutcome) {
            AuthorizationOutcome.SENDER_AUTHORIZED -> GatewaySenderAuthState.SENDER_AUTHORIZED
            AuthorizationOutcome.UNAUTHORIZED_SENDER -> GatewaySenderAuthState.UNAUTHORIZED_SENDER
            AuthorizationOutcome.NOT_EVALUATED -> GatewaySenderAuthState.UNKNOWN
        }
        val payloadState = when (report.payloadDecryptionOutcome) {
            PayloadDecryptionOutcome.DECRYPTED_SUCCESS -> GatewayPayloadState.DECRYPTED_SUCCESS
            PayloadDecryptionOutcome.DECRYPTION_FAILED -> GatewayPayloadState.DECRYPTION_FAILED
            PayloadDecryptionOutcome.NOT_ATTEMPTED -> GatewayPayloadState.NOT_DECRYPTED
        }
        val replayState = when (report.replayOutcome) {
            ReplayOutcome.CLEAR -> GatewayReplayState.CLEAR
            ReplayOutcome.REPLAY_DETECTED -> GatewayReplayState.REPLAY_DETECTED
            ReplayOutcome.NOT_CHECKED -> GatewayReplayState.NOT_CHECKED
        }

        val eventType = when {
            sigState == GatewaySignatureState.SIGNATURE_INVALID -> "SIGNATURE_FAILED"
            replayState == GatewayReplayState.REPLAY_DETECTED -> "REPLAY_REJECTED"
            authState == GatewaySenderAuthState.UNAUTHORIZED_SENDER -> "UNTRUSTED_SENDER_REJECTED"
            else -> "DECRYPTION_FAILED"
        }
        val safeMsg = report.sanitizedMessage ?: "Gateway cryptographic verification failed ($failureCode)"
        repository.recordSecurityRejectionEvent(
            eventType = eventType,
            severity = "HIGH",
            description = "Rejected envelope $messageId: $eventType ($failureCode)",
            messageId = messageId,
            signatureState = sigState,
            senderAuthorizationState = authState,
            payloadState = payloadState,
            replayState = replayState,
            reasonCode = failureCode.name,
        )
        val retryable = failureCode == SecurityFailureCode.KEY_NOT_FOUND ||
            failureCode == SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE
        return LocalGatewayProcessResult.Rejected(
            httpStatus = if (retryable) 503 else 422,
            code = failureCode.name,
            safeMessage = safeMsg,
            isRetryable = retryable,
        )
    }
}

/**
 * Lightweight embedded HTTP/1.1 Gateway server bound over [ServerSocket] so both nearby Android
 * devices (relay -> gateway upload) and the local React Dashboard (`GET /api/v1/dashboard`)
 * can communicate over real HTTP/JSON without external server dependencies.
 */
class LocalGatewayHttpServer(
    private val processor: LocalGatewayIngestionProcessor,
    private val coroutineScope: CoroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.IO),
    private val pendingQueueCountProvider: (() -> Int)? = null,
    private val debugSharedDemoPackageProvider: (suspend () -> String?)? = null,
    private val allowedCorsOrigin: String = "*",
) {
    private val lock = Any()
    private var serverSocket: ServerSocket? = null
    private var acceptJob: Job? = null
    private var boundLanExposed: Boolean = false

    fun isRunning(): Boolean = synchronized(lock) {
        serverSocket?.isClosed == false && acceptJob?.isActive == true
    }

    fun boundPort(): Int? = synchronized(lock) {
        serverSocket?.takeIf { !it.isClosed }?.localPort
    }

    fun isLanExposed(): Boolean = synchronized(lock) {
        isRunning() && boundLanExposed
    }

    fun start(
        bindAddress: InetAddress = InetAddress.getLoopbackAddress(),
        port: Int = DEFAULT_GATEWAY_PORT,
    ): Int {
        synchronized(lock) {
            if (isRunning()) {
                return serverSocket!!.localPort
            }
            val socket = ServerSocket().apply {
                reuseAddress = true
                bind(InetSocketAddress(bindAddress, port), 32)
            }
            serverSocket = socket
            boundLanExposed = !bindAddress.isLoopbackAddress
            processor.repository.setServerRunning(true)
            acceptJob = coroutineScope.launch(Dispatchers.IO) {
                try {
                    while (isActive && !socket.isClosed) {
                        val client = try {
                            socket.accept()
                        } catch (_: SocketException) {
                            break
                        } catch (_: IOException) {
                            break
                        }
                        launch(Dispatchers.IO) {
                            handleClientSocket(client)
                        }
                    }
                } finally {
                    processor.repository.setServerRunning(false)
                }
            }
            return socket.localPort
        }
    }

    fun stop() {
        val jobToCancel: Job?
        val socketToClose: ServerSocket?
        synchronized(lock) {
            jobToCancel = acceptJob
            socketToClose = serverSocket
            acceptJob = null
            serverSocket = null
            boundLanExposed = false
        }
        processor.repository.setServerRunning(false)
        jobToCancel?.cancel()
        try {
            socketToClose?.close()
        } catch (_: IOException) {
        }
    }

    private suspend fun handleClientSocket(client: Socket) {
        client.use { socket ->
            try {
                socket.soTimeout = CLIENT_TIMEOUT_MILLIS
                val input = BufferedInputStream(socket.getInputStream())
                val output = socket.getOutputStream()

                val request = readHttpRequest(input)
                if (request == null) {
                    writeJsonResponse(output, 400, errorJson("BAD_REQUEST", "Malformed HTTP request"))
                    return
                }
                if (request.payloadTooLarge) {
                    writeJsonResponse(output, 413, errorJson("PAYLOAD_TOO_LARGE", "Request body exceeds $MAX_BODY_BYTES bytes"))
                    return
                }
                val path = request.target.substringBefore('?')

                if (request.method == "OPTIONS") {
                    writeNoContentCors(output)
                    return
                }

                when {
                    request.method == "GET" && path == "/api/v1/dashboard" -> {
                        writeJsonResponse(output, 200, processor.repository.buildDashboardPayloadJson())
                    }

                    request.method == "GET" && path == "/api/v1/incidents" -> {
                        writeJsonResponse(output, 200, processor.repository.buildContractIncidentsJson())
                    }

                    request.method == "GET" && path == "/api/v1/gateways/status" -> {
                        writeJsonResponse(
                            output,
                            200,
                            processor.repository.buildContractGatewayStatusJson(pendingQueueCountProvider?.invoke()),
                        )
                    }

                    request.method == "GET" && path == "/api/v1/security-events" -> {
                        writeJsonResponse(output, 200, processor.repository.buildContractSecurityEventsJson())
                    }

                    request.method == "GET" && path == DEMO_GATEWAY_KEY_BUNDLE_PATH -> {
                        if (!BuildConfig.DEBUG || debugSharedDemoPackageProvider == null) {
                            writeJsonResponse(output, 404, errorJson("NOT_FOUND", "Unknown RESQNET gateway endpoint"))
                        } else {
                            val encodedBundle = debugSharedDemoPackageProvider.invoke()
                            if (encodedBundle.isNullOrBlank()) {
                                writeJsonResponse(
                                    output,
                                    404,
                                    errorJson(
                                        "DEMO_BUNDLE_NOT_READY",
                                        "No exported debug gateway key bundle available on this Gateway",
                                    ),
                                )
                            } else {
                                writeRawJsonTextResponse(output, 200, encodedBundle)
                            }
                        }
                    }

                    request.method == "POST" && isAcknowledgePath(path) -> {
                        val pathMessageId = extractAckPathMessageId(path)
                        val bodyJson = if (request.body.isEmpty()) {
                            JSONObject()
                        } else {
                            try {
                                JSONObject(String(request.body, Charsets.UTF_8))
                            } catch (_: JSONException) {
                                writeJsonResponse(
                                    output,
                                    400,
                                    errorJson("INVALID_JSON", "Acknowledge body must be a valid JSON object"),
                                )
                                return
                            }
                        }
                        val effectiveMessageId = (pathMessageId ?: bodyJson.optString("message_id", "")).trim()
                        val dispatcherId = bodyJson.optString("dispatcher_id", GatewayIncidentRepository.DEFAULT_DISPATCHER_ID)
                        val note = bodyJson.optString("note", "").takeIf { it.isNotBlank() }
                        when (
                            val ackOutcome = processor.repository.acknowledgeIncident(
                                messageId = effectiveMessageId,
                                dispatcherId = dispatcherId,
                                note = note,
                            )
                        ) {
                            is GatewayIncidentRepository.DispatcherAckOutcome.Acknowledged -> {
                                writeJsonResponse(output, ackOutcome.httpStatus, ackOutcome.response.toJson())
                            }

                            is GatewayIncidentRepository.DispatcherAckOutcome.NotFound -> {
                                writeJsonResponse(
                                    output,
                                    404,
                                    errorJson("INCIDENT_NOT_FOUND", ackOutcome.safeMessage),
                                )
                            }

                            is GatewayIncidentRepository.DispatcherAckOutcome.InvalidRequest -> {
                                writeJsonResponse(
                                    output,
                                    400,
                                    errorJson("INVALID_ACK_REQUEST", ackOutcome.safeMessage),
                                )
                            }
                        }
                    }

                    request.method == "POST" && (path == "/api/v1/incidents/ingest" || path == "/api/v1/sos/envelope") -> {
                        val bodyJson = try {
                            JSONObject(String(request.body, Charsets.UTF_8))
                        } catch (_: JSONException) {
                            writeJsonResponse(output, 400, errorJson("INVALID_JSON", "Request body must be a valid JSON object"))
                            return
                        }
                        val ingestReq = GatewayIngestRequest.fromJson(bodyJson)
                        if (ingestReq == null) {
                            writeJsonResponse(output, 400, errorJson("INVALID_SCHEMA", "Missing required ingest request fields"))
                            return
                        }
                        val rawBytes = try {
                            Base64.getDecoder().decode(ingestReq.rawWireEnvelopeBase64)
                        } catch (_: IllegalArgumentException) {
                            writeJsonResponse(output, 400, errorJson("INVALID_BASE64", "Invalid base64 wire envelope encoding"))
                            return
                        }
                        when (
                            val res = processor.ingestWireEnvelope(
                                rawWireBytes = rawBytes,
                                expectedMessageId = ingestReq.messageId,
                                expectedProtocolVersion = ingestReq.protocolVersion,
                            )
                        ) {
                            is LocalGatewayProcessResult.Accepted -> {
                                writeJsonResponse(output, res.httpStatus, res.ack.toJson())
                            }

                            is LocalGatewayProcessResult.Rejected -> {
                                writeJsonResponse(
                                    output,
                                    res.httpStatus,
                                    errorJson(res.code, res.safeMessage, res.isRetryable),
                                )
                            }
                        }
                    }

                    else -> {
                        writeJsonResponse(output, 404, errorJson("NOT_FOUND", "Unknown RESQNET gateway endpoint"))
                    }
                }
            } catch (cancelled: CancellationException) {
                throw cancelled
            } catch (_: IOException) {
            }
        }
    }

    private fun isAcknowledgePath(path: String): Boolean =
        path == "/api/v1/incidents/acknowledge" ||
            (path.startsWith("/api/v1/incidents/") && path.endsWith("/acknowledge"))

    private fun extractAckPathMessageId(path: String): String? {
        if (!path.startsWith("/api/v1/incidents/") || !path.endsWith("/acknowledge")) return null
        val middle = path.removePrefix("/api/v1/incidents/").removeSuffix("/acknowledge").trim('/')
        if (middle.isEmpty() || middle.contains('/')) return null
        return runCatching { URLDecoder.decode(middle, "UTF-8") }.getOrNull()
    }

    private data class ParsedHttpRequest(
        val method: String,
        val target: String,
        val body: ByteArray,
        val payloadTooLarge: Boolean = false,
    )

    private fun readHttpRequest(input: InputStream): ParsedHttpRequest? {
        val headerBytes = readHeaderBlock(input) ?: return null
        val headerText = String(headerBytes, Charsets.ISO_8859_1)
        val lines = headerText.split("\r\n")
        if (lines.isEmpty()) return null
        val requestParts = lines[0].trim().split(' ')
        if (requestParts.size < 2) return null
        val method = requestParts[0].uppercase(Locale.US)
        val target = requestParts[1]

        var contentLength = 0
        for (i in 1 until lines.size) {
            val line = lines[i]
            if (line.isBlank()) continue
            val colonIdx = line.indexOf(':')
            if (colonIdx <= 0) continue
            val name = line.substring(0, colonIdx).trim().lowercase(Locale.US)
            val value = line.substring(colonIdx + 1).trim()
            if (name == "content-length") {
                val parsedLen = value.toIntOrNull() ?: return null
                if (parsedLen < 0) return null
                if (parsedLen > MAX_BODY_BYTES) {
                    return ParsedHttpRequest(method, target, ByteArray(0), payloadTooLarge = true)
                }
                contentLength = parsedLen
            } else if (name == "transfer-encoding" && value.contains("chunked", ignoreCase = true)) {
                return null
            }
        }

        val body = if (contentLength > 0) {
            val buf = ByteArray(contentLength)
            var offset = 0
            while (offset < contentLength) {
                val read = input.read(buf, offset, contentLength - offset)
                if (read < 0) throw EOFException("Truncated HTTP body")
                offset += read
            }
            buf
        } else {
            ByteArray(0)
        }
        return ParsedHttpRequest(method = method, target = target, body = body)
    }

    private fun readHeaderBlock(input: InputStream): ByteArray? {
        val out = ByteArrayOutputStream(512)
        var state = 0
        while (out.size() < MAX_HEADER_BYTES) {
            val b = input.read()
            if (b < 0) return null
            out.write(b)
            state = when (state) {
                0 -> if (b == '\r'.code) 1 else 0
                1 -> if (b == '\n'.code) 2 else if (b == '\r'.code) 1 else 0
                2 -> if (b == '\r'.code) 3 else 0
                3 -> if (b == '\n'.code) return out.toByteArray() else if (b == '\r'.code) 1 else 0
                else -> 0
            }
        }
        return null
    }

    private fun writeNoContentCors(output: OutputStream) {
        val resp = buildString {
            append("HTTP/1.1 204 No Content\r\n")
            appendCorsHeaders()
            append("Content-Length: 0\r\n")
            append("Connection: close\r\n\r\n")
        }
        output.write(resp.toByteArray(Charsets.US_ASCII))
        output.flush()
    }

    private fun writeJsonResponse(output: OutputStream, status: Int, body: JSONObject) {
        writeRawJsonTextResponse(output, status, body.toString())
    }

    private fun writeRawJsonTextResponse(output: OutputStream, status: Int, jsonText: String) {
        val bodyBytes = jsonText.toByteArray(Charsets.UTF_8)
        val reason = when (status) {
            200 -> "OK"
            201 -> "Created"
            400 -> "Bad Request"
            404 -> "Not Found"
            409 -> "Conflict"
            413 -> "Payload Too Large"
            422 -> "Unprocessable Entity"
            503 -> "Service Unavailable"
            else -> "Internal Server Error"
        }
        val headers = buildString {
            append("HTTP/1.1 ").append(status).append(' ').append(reason).append("\r\n")
            appendCorsHeaders()
            append("Content-Type: application/json; charset=utf-8\r\n")
            append("Content-Length: ").append(bodyBytes.size).append("\r\n")
            append("Connection: close\r\n\r\n")
        }
        output.write(headers.toByteArray(Charsets.US_ASCII))
        output.write(bodyBytes)
        output.flush()
    }

    private fun StringBuilder.appendCorsHeaders() {
        val safeOrigin = allowedCorsOrigin.replace("\r", "").replace("\n", "").trim().ifEmpty { "*" }
        append("Access-Control-Allow-Origin: ").append(safeOrigin).append("\r\n")
        append("Access-Control-Allow-Methods: GET, POST, OPTIONS\r\n")
        append("Access-Control-Allow-Headers: Content-Type, Authorization, Idempotency-Key\r\n")
        append("Access-Control-Allow-Private-Network: true\r\n")
        append("Cache-Control: no-store\r\n")
    }

    private fun errorJson(code: String, safeMessage: String, isRetryable: Boolean = false): JSONObject =
        JSONObject().apply {
            put("code", code)
            put("message", safeMessage)
            put("retryable", isRetryable)
        }

    companion object {
        const val DEFAULT_GATEWAY_PORT: Int = 8080
        const val DEMO_GATEWAY_KEY_BUNDLE_PATH: String = "/api/v1/demo/gateway-key-bundle"
        private const val CLIENT_TIMEOUT_MILLIS: Int = 10_000
        private const val MAX_HEADER_BYTES: Int = 16 * 1024
        private const val MAX_BODY_BYTES: Int = 64 * 1024
    }
}
