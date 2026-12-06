package com.resqnet.app.mesh.ingress

/**
 * Configuration bounds for [TransportFrameReassembler].
 *
 * `DEC-07` (final maximum packet size and BLE MTU limits across physical inventory devices)
 * remains OPEN; callers must supply explicit approved transport bounds rather than relying
 * on unbounded reassembly buffers.
 */
data class FrameReassemblyConfig(
    val maxEnvelopeBytes: Int = DEFAULT_MAX_ENVELOPE_BYTES,
    val maxChunksPerMessage: Int = DEFAULT_MAX_CHUNKS_PER_MESSAGE,
    val maxConcurrentSessions: Int = DEFAULT_MAX_CONCURRENT_SESSIONS,
    val sessionTimeoutMillis: Long = DEFAULT_SESSION_TIMEOUT_MILLIS,
) {
    init {
        require(maxEnvelopeBytes > 0) { "maxEnvelopeBytes must be > 0" }
        require(maxChunksPerMessage > 0) { "maxChunksPerMessage must be > 0" }
        require(maxConcurrentSessions > 0) { "maxConcurrentSessions must be > 0" }
        require(sessionTimeoutMillis > 0L) { "sessionTimeoutMillis must be > 0" }
    }

    companion object {
        const val DEFAULT_MAX_ENVELOPE_BYTES: Int = 16 * 1024
        const val DEFAULT_MAX_CHUNKS_PER_MESSAGE: Int = 512
        const val DEFAULT_MAX_CONCURRENT_SESSIONS: Int = 16
        const val DEFAULT_SESSION_TIMEOUT_MILLIS: Long = 30_000L
    }
}

/**
 * Proposed 10-byte RESQNET transport framing header (`docs/wire-protocol-v1.md` Section 6.2):
 * `MAGIC (2B = 0x5251 "RQ") | TOTAL_LENGTH (4B BE) | CHUNK_INDEX (2B BE) | TOTAL_CHUNKS (2B BE)`
 */
data class TransportFrameHeader(
    val totalLength: Int,
    val chunkIndex: Int,
    val totalChunks: Int,
) {
    companion object {
        const val HEADER_SIZE_BYTES: Int = 10
        const val MAGIC_HIGH: Byte = 0x52.toByte()
        const val MAGIC_LOW: Byte = 0x51.toByte()

        fun encodeFrame(
            totalLength: Int,
            chunkIndex: Int,
            totalChunks: Int,
            chunkData: ByteArray,
        ): ByteArray {
            require(totalLength > 0) { "totalLength must be > 0" }
            require(totalChunks in 1..65_535) { "totalChunks must fit unsigned 16-bit positive range" }
            require(chunkIndex in 0 until totalChunks) { "chunkIndex out of bounds" }
            require(chunkData.isNotEmpty()) { "chunkData must not be empty" }

            return ByteArray(HEADER_SIZE_BYTES + chunkData.size).apply {
                this[0] = MAGIC_HIGH
                this[1] = MAGIC_LOW
                this[2] = ((totalLength ushr 24) and 0xFF).toByte()
                this[3] = ((totalLength ushr 16) and 0xFF).toByte()
                this[4] = ((totalLength ushr 8) and 0xFF).toByte()
                this[5] = (totalLength and 0xFF).toByte()
                this[6] = ((chunkIndex ushr 8) and 0xFF).toByte()
                this[7] = (chunkIndex and 0xFF).toByte()
                this[8] = ((totalChunks ushr 8) and 0xFF).toByte()
                this[9] = (totalChunks and 0xFF).toByte()
                chunkData.copyInto(destination = this, destinationOffset = HEADER_SIZE_BYTES)
            }
        }
    }
}

enum class FrameRejectionCode {
    TRUNCATED_HEADER,
    INVALID_MAGIC,
    OVERSIZED_OR_INVALID_LENGTH,
    INVALID_CHUNK_METADATA,
    TRUNCATED_OR_EMPTY_CHUNK,
    CONFLICTING_FRAGMENT,
    REASSEMBLY_LENGTH_MISMATCH,
    SESSION_LIMIT_REACHED,
}

sealed interface FrameProcessResult {
    data class AwaitingMoreChunks(
        val receivedChunks: Int,
        val totalChunks: Int,
    ) : FrameProcessResult

    data class CompleteMessage(
        val rawEnvelopeBytes: ByteArray,
    ) : FrameProcessResult

    data class Rejected(
        val code: FrameRejectionCode,
        val safeReason: String,
    ) : FrameProcessResult
}

/**
 * Validates RESQNET transport frame headers (`0x5251`) and reassembles fragmented BLE/Wi-Fi
 * Direct packets inside bounded per-session memory.
 *
 * Discards partial state immediately on conflicting chunks, length mismatches, timeouts, or peer
 * disconnect, and never treats transport session identifiers as sender identity.
 */
class TransportFrameReassembler(
    private val config: FrameReassemblyConfig = FrameReassemblyConfig(),
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
) {
    private data class ReassemblySession(
        val totalLength: Int,
        val totalChunks: Int,
        val chunks: MutableMap<Int, ByteArray> = HashMap(),
        var accumulatedBytes: Int = 0,
        var startedAtMillis: Long,
    )

    private val lock = Any()
    private val sessions = HashMap<String, ReassemblySession>()

    fun onChunkReceived(
        peerSessionKey: String,
        rawFrame: ByteArray,
    ): FrameProcessResult {
        if (peerSessionKey.isBlank()) {
            return FrameProcessResult.Rejected(
                code = FrameRejectionCode.INVALID_CHUNK_METADATA,
                safeReason = "Transport peer session key must not be blank",
            )
        }
        if (rawFrame.size < TransportFrameHeader.HEADER_SIZE_BYTES) {
            return FrameProcessResult.Rejected(
                code = FrameRejectionCode.TRUNCATED_HEADER,
                safeReason = "Transport frame shorter than 10-byte framing header",
            )
        }
        if (rawFrame[0] != TransportFrameHeader.MAGIC_HIGH || rawFrame[1] != TransportFrameHeader.MAGIC_LOW) {
            return FrameProcessResult.Rejected(
                code = FrameRejectionCode.INVALID_MAGIC,
                safeReason = "Invalid transport frame magic bytes",
            )
        }

        val totalLength =
            ((rawFrame[2].toInt() and 0xFF) shl 24) or
                ((rawFrame[3].toInt() and 0xFF) shl 16) or
                ((rawFrame[4].toInt() and 0xFF) shl 8) or
                (rawFrame[5].toInt() and 0xFF)
        if (totalLength <= 0 || totalLength > config.maxEnvelopeBytes) {
            return FrameProcessResult.Rejected(
                code = FrameRejectionCode.OVERSIZED_OR_INVALID_LENGTH,
                safeReason = "Envelope totalLength out of supported bounds",
            )
        }

        val chunkIndex = ((rawFrame[6].toInt() and 0xFF) shl 8) or (rawFrame[7].toInt() and 0xFF)
        val totalChunks = ((rawFrame[8].toInt() and 0xFF) shl 8) or (rawFrame[9].toInt() and 0xFF)
        if (totalChunks <= 0 ||
            totalChunks > config.maxChunksPerMessage ||
            totalChunks > totalLength ||
            chunkIndex < 0 ||
            chunkIndex >= totalChunks
        ) {
            return FrameProcessResult.Rejected(
                code = FrameRejectionCode.INVALID_CHUNK_METADATA,
                safeReason = "Invalid chunk index or chunk count",
            )
        }

        val chunkPayloadSize = rawFrame.size - TransportFrameHeader.HEADER_SIZE_BYTES
        if (chunkPayloadSize <= 0 || chunkPayloadSize > totalLength) {
            return FrameProcessResult.Rejected(
                code = FrameRejectionCode.TRUNCATED_OR_EMPTY_CHUNK,
                safeReason = "Chunk payload is empty or exceeds declared envelope length",
            )
        }

        val chunkPayload = rawFrame.copyOfRange(TransportFrameHeader.HEADER_SIZE_BYTES, rawFrame.size)
        val now = currentTimeMillis()
        if (totalChunks == 1) {
            if (chunkPayload.size != totalLength) {
                return FrameProcessResult.Rejected(
                    code = FrameRejectionCode.TRUNCATED_OR_EMPTY_CHUNK,
                    safeReason = "Single-chunk frame payload length does not match totalLength",
                )
            }
            synchronized(lock) {
                purgeExpiredLocked(now)
                sessions.remove(peerSessionKey)
            }
            return FrameProcessResult.CompleteMessage(chunkPayload)
        }

        return synchronized(lock) {
            purgeExpiredLocked(now)

            val existingSession = sessions[peerSessionKey]
            val session = if (existingSession == null) {
                if (sessions.size >= config.maxConcurrentSessions) {
                    return@synchronized FrameProcessResult.Rejected(
                        code = FrameRejectionCode.SESSION_LIMIT_REACHED,
                        safeReason = "Concurrent fragment reassembly capacity reached",
                    )
                }
                ReassemblySession(
                    totalLength = totalLength,
                    totalChunks = totalChunks,
                    startedAtMillis = now,
                ).also { sessions[peerSessionKey] = it }
            } else {
                if (existingSession.totalLength != totalLength ||
                    existingSession.totalChunks != totalChunks
                ) {
                    sessions.remove(peerSessionKey)
                    return@synchronized FrameProcessResult.Rejected(
                        code = FrameRejectionCode.CONFLICTING_FRAGMENT,
                        safeReason = "Fragment metadata conflicts with active incomplete message",
                    )
                }
                existingSession
            }

            val previousChunk = session.chunks[chunkIndex]
            if (previousChunk != null) {
                if (previousChunk.contentEquals(chunkPayload)) {
                    return@synchronized FrameProcessResult.AwaitingMoreChunks(
                        receivedChunks = session.chunks.size,
                        totalChunks = session.totalChunks,
                    )
                }
                sessions.remove(peerSessionKey)
                return@synchronized FrameProcessResult.Rejected(
                    code = FrameRejectionCode.CONFLICTING_FRAGMENT,
                    safeReason = "Duplicate chunk index received with conflicting payload",
                )
            }

            val nextAccumulatedBytes = session.accumulatedBytes + chunkPayload.size
            val nextChunkCount = session.chunks.size + 1
            val remainingChunks = session.totalChunks - nextChunkCount
            val remainingBytes = session.totalLength - nextAccumulatedBytes
            if (nextAccumulatedBytes > session.totalLength || remainingBytes < remainingChunks) {
                sessions.remove(peerSessionKey)
                return@synchronized FrameProcessResult.Rejected(
                    code = FrameRejectionCode.REASSEMBLY_LENGTH_MISMATCH,
                    safeReason = "Accumulated chunk payload incompatible with declared totalLength and chunk count",
                )
            }

            session.chunks[chunkIndex] = chunkPayload
            session.accumulatedBytes = nextAccumulatedBytes

            if (session.chunks.size < session.totalChunks) {
                return@synchronized FrameProcessResult.AwaitingMoreChunks(
                    receivedChunks = session.chunks.size,
                    totalChunks = session.totalChunks,
                )
            }

            sessions.remove(peerSessionKey)
            if (session.accumulatedBytes != session.totalLength) {
                return@synchronized FrameProcessResult.Rejected(
                    code = FrameRejectionCode.REASSEMBLY_LENGTH_MISMATCH,
                    safeReason = "Reassembled byte length does not match declared totalLength",
                )
            }

            val assembled = ByteArray(session.totalLength)
            var offset = 0
            for (index in 0 until session.totalChunks) {
                val part = session.chunks[index]
                    ?: return@synchronized FrameProcessResult.Rejected(
                        code = FrameRejectionCode.REASSEMBLY_LENGTH_MISMATCH,
                        safeReason = "Missing chunk during message reassembly",
                    )
                part.copyInto(destination = assembled, destinationOffset = offset)
                offset += part.size
            }
            FrameProcessResult.CompleteMessage(assembled)
        }
    }

    fun onPeerDisconnected(peerSessionKey: String) {
        synchronized(lock) {
            sessions.remove(peerSessionKey)
        }
    }

    fun clearAll() {
        synchronized(lock) {
            sessions.clear()
        }
    }

    fun activeSessionCount(): Int = synchronized(lock) {
        purgeExpiredLocked(currentTimeMillis())
        sessions.size
    }

    private fun purgeExpiredLocked(nowMillis: Long) {
        if (nowMillis < 0L) return
        val iterator = sessions.entries.iterator()
        while (iterator.hasNext()) {
            val session = iterator.next().value
            if (nowMillis - session.startedAtMillis >= config.sessionTimeoutMillis) {
                iterator.remove()
            }
        }
    }
}

/**
 * Splits a serialized `DEC-06` envelope byte array into bounded `0x5251` (`"RQ"`) frames suitable
 * for sequential BLE GATT / transport transmission and reassembly by [TransportFrameReassembler].
 */
object TransportFrameChunker {
    const val DEFAULT_MAX_FRAME_BYTES: Int = 512
    const val DEFAULT_ATT_HEADER_BYTES: Int = 3
    const val MIN_FRAME_BYTES: Int = TransportFrameHeader.HEADER_SIZE_BYTES + 1

    /**
     * Computes the maximum bounded transport frame size that fits inside a single ATT write
     * under [attMtu], clamped to [configuredMaxFrameBytes].
     */
    fun maxFrameBytesForAttMtu(
        attMtu: Int,
        configuredMaxFrameBytes: Int = DEFAULT_MAX_FRAME_BYTES,
        attHeaderBytes: Int = DEFAULT_ATT_HEADER_BYTES,
    ): Int {
        require(attMtu >= MIN_FRAME_BYTES + attHeaderBytes) {
            "attMtu ($attMtu) is too small to carry a $MIN_FRAME_BYTES-byte transport frame"
        }
        require(configuredMaxFrameBytes >= MIN_FRAME_BYTES) {
            "configuredMaxFrameBytes ($configuredMaxFrameBytes) must be >= $MIN_FRAME_BYTES"
        }
        return minOf(configuredMaxFrameBytes, attMtu - attHeaderBytes)
    }

    fun chunkEnvelope(
        rawEnvelopeBytes: ByteArray,
        maxFrameBytes: Int = DEFAULT_MAX_FRAME_BYTES,
        config: FrameReassemblyConfig = FrameReassemblyConfig(),
    ): List<ByteArray> {
        require(rawEnvelopeBytes.isNotEmpty()) { "rawEnvelopeBytes must not be empty" }
        require(rawEnvelopeBytes.size <= config.maxEnvelopeBytes) {
            "rawEnvelopeBytes (${rawEnvelopeBytes.size}) exceeds maxEnvelopeBytes (${config.maxEnvelopeBytes})"
        }
        require(maxFrameBytes > TransportFrameHeader.HEADER_SIZE_BYTES) {
            "maxFrameBytes must exceed ${TransportFrameHeader.HEADER_SIZE_BYTES}-byte header"
        }

        val maxChunkPayloadBytes = maxFrameBytes - TransportFrameHeader.HEADER_SIZE_BYTES
        val totalChunks = (rawEnvelopeBytes.size + maxChunkPayloadBytes - 1) / maxChunkPayloadBytes
        require(totalChunks in 1..65_535 && totalChunks <= config.maxChunksPerMessage) {
            "Chunk count ($totalChunks) exceeds configured transport bounds"
        }

        val frames = ArrayList<ByteArray>(totalChunks)
        var offset = 0
        for (chunkIndex in 0 until totalChunks) {
            val end = minOf(offset + maxChunkPayloadBytes, rawEnvelopeBytes.size)
            val chunkSlice = rawEnvelopeBytes.copyOfRange(offset, end)
            frames.add(
                TransportFrameHeader.encodeFrame(
                    totalLength = rawEnvelopeBytes.size,
                    chunkIndex = chunkIndex,
                    totalChunks = totalChunks,
                    chunkData = chunkSlice,
                ),
            )
            offset = end
        }
        return frames
    }
}
