package com.resqnet.app.mesh.ingress

import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test

class TransportFrameChunkerAndReassemblerTest {

    @Test
    fun maxFrameBytesForAttMtuClampsCorrectlyAndRejectsTooSmallMtu() {
        assertEquals(20, TransportFrameChunker.maxFrameBytesForAttMtu(attMtu = 23))
        assertEquals(182, TransportFrameChunker.maxFrameBytesForAttMtu(attMtu = 185))
        assertEquals(244, TransportFrameChunker.maxFrameBytesForAttMtu(attMtu = 247))
        assertEquals(512, TransportFrameChunker.maxFrameBytesForAttMtu(attMtu = 517))
        assertEquals(128, TransportFrameChunker.maxFrameBytesForAttMtu(attMtu = 517, configuredMaxFrameBytes = 128))

        var rejectedTooSmall = false
        try {
            TransportFrameChunker.maxFrameBytesForAttMtu(attMtu = 13)
        } catch (_: IllegalArgumentException) {
            rejectedTooSmall = true
        }
        assertTrue(rejectedTooSmall)
    }

    @Test
    fun outOfOrderMultiChunkAndMinimumMtuRoundTripReassembleExactBytes() {
        val payload = ByteArray(625) { ((it * 31) % 253).toByte() }
        val minMtuFrameLimit = TransportFrameChunker.maxFrameBytesForAttMtu(attMtu = 23)
        val frames = TransportFrameChunker.chunkEnvelope(
            rawEnvelopeBytes = payload,
            maxFrameBytes = minMtuFrameLimit,
            config = FrameReassemblyConfig(maxEnvelopeBytes = 1024, maxChunksPerMessage = 100),
        )
        assertTrue(frames.all { it.size <= 20 })
        assertEquals(63, frames.size)

        var clock = 1_000L
        val reassembler = TransportFrameReassembler(
            config = FrameReassemblyConfig(maxEnvelopeBytes = 1024, maxChunksPerMessage = 100),
            currentTimeMillis = { clock },
        )

        // Deliver out of order: odd indices first, duplicate retry of chunk 1, then even indices.
        val oddFrames = frames.indices.filter { it % 2 == 1 }
        val evenFrames = frames.indices.filter { it % 2 == 0 }
        for (idx in oddFrames) {
            val res = reassembler.onChunkReceived("peer-ooo", frames[idx])
            assertTrue(res is FrameProcessResult.AwaitingMoreChunks)
        }
        val dupRetry = reassembler.onChunkReceived("peer-ooo", frames[1])
        assertTrue(dupRetry is FrameProcessResult.AwaitingMoreChunks)

        var completed: ByteArray? = null
        for ((pos, idx) in evenFrames.withIndex()) {
            val res = reassembler.onChunkReceived("peer-ooo", frames[idx])
            if (pos < evenFrames.lastIndex) {
                assertTrue(res is FrameProcessResult.AwaitingMoreChunks)
            } else {
                assertTrue(res is FrameProcessResult.CompleteMessage)
                completed = (res as FrameProcessResult.CompleteMessage).rawEnvelopeBytes
            }
        }
        assertArrayEquals(payload, completed)
        assertEquals(0, reassembler.activeSessionCount())
    }

    @Test
    fun rejectsOversizedEnvelopesChunkOverflowConcurrentSessionLimitAndEarlyLengthMismatch() {
        val config = FrameReassemblyConfig(
            maxEnvelopeBytes = 100,
            maxChunksPerMessage = 4,
            maxConcurrentSessions = 2,
            sessionTimeoutMillis = 5_000L,
        )
        // Exact boundary succeeds; +1 byte fails
        val exactFrames = TransportFrameChunker.chunkEnvelope(ByteArray(100) { 1 }, maxFrameBytes = 35, config = config)
        assertEquals(4, exactFrames.size)

        var overSizeRejected = false
        try {
            TransportFrameChunker.chunkEnvelope(ByteArray(101) { 1 }, maxFrameBytes = 35, config = config)
        } catch (_: IllegalArgumentException) {
            overSizeRejected = true
        }
        assertTrue(overSizeRejected)

        var chunkLimitRejected = false
        try {
            TransportFrameChunker.chunkEnvelope(ByteArray(100) { 1 }, maxFrameBytes = 20, config = config)
        } catch (_: IllegalArgumentException) {
            chunkLimitRejected = true
        }
        assertTrue(chunkLimitRejected)

        var now = 10_000L
        val reassembler = TransportFrameReassembler(config = config, currentTimeMillis = { now })

        // Early length mismatch: totalLength=10, totalChunks=3, chunk 0 carries 9 bytes -> remaining 1 byte < 2 chunks
        val impossibleChunk = TransportFrameHeader.encodeFrame(
            totalLength = 10,
            chunkIndex = 0,
            totalChunks = 3,
            chunkData = ByteArray(9) { 0x42 },
        )
        val mismatchResult = reassembler.onChunkReceived("peer-mismatch", impossibleChunk)
        assertTrue(mismatchResult is FrameProcessResult.Rejected)
        assertEquals(FrameRejectionCode.REASSEMBLY_LENGTH_MISMATCH, (mismatchResult as FrameProcessResult.Rejected).code)
        assertEquals(0, reassembler.activeSessionCount())

        // Session limit reached when 2 concurrent peers hold partial transfers
        val validChunk = TransportFrameHeader.encodeFrame(40, 0, 2, ByteArray(20) { 1 })
        assertTrue(reassembler.onChunkReceived("p1", validChunk) is FrameProcessResult.AwaitingMoreChunks)
        assertTrue(reassembler.onChunkReceived("p2", validChunk) is FrameProcessResult.AwaitingMoreChunks)
        val limitHit = reassembler.onChunkReceived("p3", validChunk)
        assertTrue(limitHit is FrameProcessResult.Rejected)
        assertEquals(FrameRejectionCode.SESSION_LIMIT_REACHED, (limitHit as FrameProcessResult.Rejected).code)

        // Expiry frees slots
        now += 5_000L
        assertTrue(reassembler.onChunkReceived("p3", validChunk) is FrameProcessResult.AwaitingMoreChunks)
        assertEquals(1, reassembler.activeSessionCount())
        reassembler.clearAll()
        assertEquals(0, reassembler.activeSessionCount())
    }
}
