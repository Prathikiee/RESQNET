package com.resqnet.app.mesh.ingress

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class MeshToDtnIngressBridgeTest {

    private lateinit var database: DtnDatabase
    private lateinit var secureDtnIngress: SecureDtnIngress
    private val keyPair = TinkEd25519Support.generateRawKeyPair()
    private val emittedLogs = mutableListOf<String>()

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext(),
            DtnDatabase::class.java,
        ).allowMainThreadQueries().build()

        val replayStore = FailClosedReplayRecordStoreAdapter(
            RoomReplayRecordStore(database, database.dedupDao()),
        )
        val coordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 20_000L }),
        )
        secureDtnIngress = SecureDtnIngress(
            database = database,
            securityPort = CoordinatorMeshIncomingSecurityPort(coordinator),
        )
    }

    @After
    fun tearDown() {
        database.close()
        keyPair.privateSeedBytes.fill(0)
    }

    @Test
    fun validSingleFrameAndFragmentedReassemblyVerifyAndPersistWithoutExposingSecrets() = runBlocking {
        val bridge = createBridge(maxEnvelopeBytes = 4096)
        val singleBytes = encodeTestWireEnvelope(messageId = "msg-single-1", claimedCategory = SenderCategory.ANONYMOUS_CITIZEN)
        val singleFrame = TransportFrameHeader.encodeFrame(
            totalLength = singleBytes.size,
            chunkIndex = 0,
            totalChunks = 1,
            chunkData = singleBytes,
        )

        val singleOutcome = bridge.onIncomingFrameChunk("session-1", singleFrame)
        assertTrue(singleOutcome is MeshIngressOutcome.Enqueued)
        val saved = database.envelopeDao().getEnvelopeById("msg-single-1")!!
        assertArrayEquals(singleBytes, saved.rawEnvelopeBytes)
        assertEquals(1, database.envelopeDao().countEnvelopes())
        assertEquals(1, database.dedupDao().countRecords())
        assertTrue(emittedLogs.none { it.contains("TOP_SECRET_GPS") })

        // Fragmented message arriving out of order with idempotent duplicate retry of chunk 0
        val fragBytes = encodeTestWireEnvelope(messageId = "msg-frag-1")
        val split = fragBytes.size / 2
        val chunk0 = TransportFrameHeader.encodeFrame(fragBytes.size, 0, 2, fragBytes.copyOfRange(0, split))
        val chunk1 = TransportFrameHeader.encodeFrame(fragBytes.size, 1, 2, fragBytes.copyOfRange(split, fragBytes.size))

        val awaiting1 = bridge.onIncomingFrameChunk("session-2", chunk1)
        assertTrue(awaiting1 is MeshIngressOutcome.AwaitingMoreChunks)
        val awaiting0 = bridge.onIncomingFrameChunk("session-2", chunk0)
        assertTrue(awaiting0 is MeshIngressOutcome.Enqueued)
        assertEquals(2, database.envelopeDao().countEnvelopes())
    }

    @Test
    fun rejectsMalformedFramingOversizedTruncatedAndConflictingFragments() = runBlocking {
        var now = 1_000L
        val reassembler = TransportFrameReassembler(
            config = FrameReassemblyConfig(
                maxEnvelopeBytes = 512,
                maxChunksPerMessage = 16,
                maxConcurrentSessions = 2,
                sessionTimeoutMillis = 5_000L,
            ),
            currentTimeMillis = { now },
        )
        val bridge = createBridge(maxEnvelopeBytes = 512, reassembler = reassembler)

        // Truncated header
        val truncatedHeader = bridge.onIncomingFrameChunk("s-trunc", byteArrayOf(0x52, 0x51, 0x00))
        assertTrue(truncatedHeader is MeshIngressOutcome.Rejected)
        assertEquals(MeshIngressStage.FRAME_REASSEMBLY, (truncatedHeader as MeshIngressOutcome.Rejected).stage)

        // Bad magic
        val badMagic = TransportFrameHeader.encodeFrame(10, 0, 1, ByteArray(10) { 1 }).apply { this[0] = 0x00 }
        assertTrue(bridge.onIncomingFrameChunk("s-magic", badMagic) is MeshIngressOutcome.Rejected)

        // Oversized packet > 512B
        val oversized = TransportFrameHeader.encodeFrame(513, 0, 1, ByteArray(513) { 2 })
        assertTrue(bridge.onIncomingFrameChunk("s-over", oversized) is MeshIngressOutcome.Rejected)

        // Truncated single-chunk payload length != declared totalLength
        val truncatedSingle = TransportFrameHeader.encodeFrame(100, 0, 1, ByteArray(40) { 3 })
        assertTrue(bridge.onIncomingFrameChunk("s-short", truncatedSingle) is MeshIngressOutcome.Rejected)

        // Conflicting duplicate chunk aborts incomplete reassembly
        val validPart0 = TransportFrameHeader.encodeFrame(200, 0, 2, ByteArray(100) { 0x0A })
        val conflictingPart0 = TransportFrameHeader.encodeFrame(200, 0, 2, ByteArray(100) { 0x0B })
        assertTrue(bridge.onIncomingFrameChunk("s-conflict", validPart0) is MeshIngressOutcome.AwaitingMoreChunks)
        assertTrue(bridge.onIncomingFrameChunk("s-conflict", conflictingPart0) is MeshIngressOutcome.Rejected)
        assertEquals(0, reassembler.activeSessionCount())

        // Disconnect and timeout purge incomplete buffers
        assertTrue(bridge.onIncomingFrameChunk("s-disc", validPart0) is MeshIngressOutcome.AwaitingMoreChunks)
        bridge.onPeerDisconnected("s-disc")
        assertEquals(0, reassembler.activeSessionCount())

        assertTrue(bridge.onIncomingFrameChunk("s-exp", validPart0) is MeshIngressOutcome.AwaitingMoreChunks)
        now += 6_000L
        assertEquals(0, reassembler.activeSessionCount())
        assertEquals(0, database.envelopeDao().countEnvelopes())
    }

    @Test
    fun rejectsUnsupportedVersionMissingFieldsAndInvalidCryptographicFieldSizesBeforeSecurityStage() = runBlocking {
        val bridge = createBridge(maxEnvelopeBytes = 4096)

        val badInputs = listOf(
            encodeTestWireEnvelope(protocolVersion = 2),
            encodeTestWireEnvelope(messageId = "   "),
            encodeTestWireEnvelope(creationTime = 20_000L, ttlExpiry = 20_000L),
            encodeTestWireEnvelope(priority = 9),
            encodeTestWireEnvelope(publicKeyOverride = ByteArray(31) { 1 }),
            encodeTestWireEnvelope(signatureOverride = ByteArray(63) { 2 }),
            encodeTestWireEnvelope(nonceOverride = ByteArray(11) { 3 }),
            encodeTestWireEnvelope(authTagOverride = ByteArray(15) { 4 }),
            encodeTestWireEnvelope(encryptedPayloadOverride = ByteArray(0)),
            encodeTestWireEnvelope(canonicalSignedOverride = ByteArray(0)),
        )

        for (raw in badInputs) {
            val outcome = bridge.onCompleteEnvelopeBytes(raw)
            assertTrue("Expected STRUCTURAL_VALIDATION rejection", outcome is MeshIngressOutcome.Rejected)
            assertEquals(MeshIngressStage.STRUCTURAL_VALIDATION, (outcome as MeshIngressOutcome.Rejected).stage)
        }

        // Malformed wire encoding failing WireEnvelopeParser
        val malformedWire = bridge.onCompleteEnvelopeBytes("NOT_VALID_WIRE_BYTES".encodeToByteArray())
        assertTrue(malformedWire is MeshIngressOutcome.Rejected)
        assertEquals(MeshIngressStage.WIRE_PARSING, (malformedWire as MeshIngressOutcome.Rejected).stage)
        assertEquals(0, database.envelopeDao().countEnvelopes())
        assertEquals(0, database.dedupDao().countRecords())
    }

    @Test
    fun securityRejectionDuplicatePacketAndCancellationBehaveFailClosed() = runBlocking {
        val bridge = createBridge(maxEnvelopeBytes = 4096)

        // 1. Invalid Ed25519 signature (64B) rejected at SECURITY_VERIFICATION before DB persistence or replay reservation
        val forgedRaw = encodeTestWireEnvelope(messageId = "forged-1", corruptSignature = true)
        val forgedOutcome = bridge.onCompleteEnvelopeBytes(forgedRaw)
        assertTrue(forgedOutcome is MeshIngressOutcome.Rejected)
        assertEquals(MeshIngressStage.SECURITY_VERIFICATION, (forgedOutcome as MeshIngressOutcome.Rejected).stage)
        assertEquals(0, database.envelopeDao().countEnvelopes())
        assertEquals(0, database.dedupDao().countRecords())

        // 2. Unauthorized responder-only escalation rejected before DB persistence or replay reservation
        val escalationRaw = encodeTestWireEnvelope(
            messageId = "esc-1",
            claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
            requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
        )
        val escOutcome = bridge.onCompleteEnvelopeBytes(escalationRaw)
        assertTrue(escOutcome is MeshIngressOutcome.Rejected)
        assertEquals(MeshIngressStage.SECURITY_VERIFICATION, (escOutcome as MeshIngressOutcome.Rejected).stage)
        assertEquals(0, database.envelopeDao().countEnvelopes())
        assertEquals(0, database.dedupDao().countRecords())

        // 3. Valid envelope accepted once, duplicate packet rejected as REPLAY_DETECTED
        val validRaw = encodeTestWireEnvelope(messageId = "dup-1")
        val first = bridge.onCompleteEnvelopeBytes(validRaw)
        assertTrue(first is MeshIngressOutcome.Enqueued)
        val second = bridge.onCompleteEnvelopeBytes(validRaw)
        assertTrue(second is MeshIngressOutcome.Rejected)
        val dupRejected = second as MeshIngressOutcome.Rejected
        assertEquals(MeshIngressStage.SECURITY_VERIFICATION, dupRejected.stage)
        assertEquals(ReplayOutcome.REPLAY_DETECTED, dupRejected.decision?.verificationOutcome?.replayOutcome)
        assertEquals(1, database.envelopeDao().countEnvelopes())
        assertEquals(1, database.dedupDao().countRecords())

        // 4. CancellationException inside parser propagates cleanly
        val cancellingBridge = MeshToDtnIngressBridge(
            secureDtnIngress = secureDtnIngress,
            wireEnvelopeParser = WireEnvelopeParser { throw CancellationException("Parser cancelled") },
            ioDispatcher = Dispatchers.Unconfined,
        )
        var cancelledPropagated = false
        try {
            cancellingBridge.onCompleteEnvelopeBytes(byteArrayOf(1, 2, 3))
        } catch (_: CancellationException) {
            cancelledPropagated = true
        }
        assertTrue(cancelledPropagated)
    }

    private fun createBridge(
        maxEnvelopeBytes: Int,
        reassembler: TransportFrameReassembler = TransportFrameReassembler(
            FrameReassemblyConfig(maxEnvelopeBytes = maxEnvelopeBytes),
        ),
    ): MeshToDtnIngressBridge = MeshToDtnIngressBridge(
        secureDtnIngress = secureDtnIngress,
        wireEnvelopeParser = TestBinaryWireEnvelopeParser(),
        frameReassembler = reassembler,
        validator = InboundEnvelopeValidator(maxEnvelopeBytes = maxEnvelopeBytes),
        ioDispatcher = Dispatchers.Unconfined,
        safeLogger = { emittedLogs.add(it) },
    )

    private fun encodeTestWireEnvelope(
        protocolVersion: Int = 1,
        messageId: String = "msg-${System.nanoTime()}",
        creationTime: Long = 19_000L,
        ttlExpiry: Long = 60_000L,
        priority: Int = 2,
        coarseCategory: Int = 0,
        locationFlag: Int = 0,
        publicKeyOverride: ByteArray? = null,
        signatureOverride: ByteArray? = null,
        nonceOverride: ByteArray? = null,
        authTagOverride: ByteArray? = null,
        encryptedPayloadOverride: ByteArray? = null,
        canonicalSignedOverride: ByteArray? = null,
        claimedCategory: SenderCategory = SenderCategory.ANONYMOUS_CITIZEN,
        requestedOperation: SecurityOperation = SecurityOperation.SEND_SOS,
        corruptSignature: Boolean = false,
    ): ByteArray {
        val pubBytes = publicKeyOverride ?: keyPair.rawPublicKeyBytes
        val nonce = nonceOverride ?: ByteArray(12) { 0x11 }
        val tag = authTagOverride ?: ByteArray(16) { 0x22 }
        val ciphertext = encryptedPayloadOverride ?: "CIPHERTEXT_TOP_SECRET_GPS".encodeToByteArray()
        val canonicalSigned = canonicalSignedOverride ?: run {
            val encoded = Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                CanonicalSignedEnvelopeInput(
                    header = CanonicalHeaderMetadata(
                        protocolVersion = protocolVersion,
                        messageId = messageId,
                        senderPublicKey = pubBytes,
                        creationTimeMillis = creationTime,
                        ttlExpiryMillis = ttlExpiry,
                        priority = priority,
                        coarseCategory = coarseCategory,
                        locationFlag = locationFlag,
                        recipientKeyId = null,
                    ),
                    encapsulatedDek = null,
                    nonceIv = nonce,
                    authTag = tag,
                    encryptedPayload = ciphertext,
                ),
            )
            if (encoded is SecurityOutcome.Success) {
                encoded.value
            } else {
                "BAD-TEST-VECTOR".encodeToByteArray()
            }
        }
        val sig = signatureOverride ?: TinkEd25519Support.signRaw(
            keyPair.privateSeedBytes,
            keyPair.rawPublicKeyBytes,
            if (canonicalSigned.isEmpty()) byteArrayOf(0) else canonicalSigned,
        ).also { bytes ->
            if (corruptSignature) {
                bytes[0] = (bytes[0].toInt() xor 0xFF).toByte()
            }
        }
        val out = ByteArrayOutputStream()
        DataOutputStream(out).use { d ->
            d.writeInt(TEST_WIRE_MAGIC)
            d.writeInt(protocolVersion)
            d.writeUTF(messageId)
            writeBytes(d, pubBytes)
            d.writeLong(creationTime)
            d.writeLong(ttlExpiry)
            d.writeInt(priority)
            d.writeInt(coarseCategory)
            d.writeInt(locationFlag)
            writeBytes(d, nonce)
            writeBytes(d, tag)
            writeBytes(d, sig)
            writeBytes(d, ciphertext)
            writeBytes(d, canonicalSigned)
            d.writeUTF(claimedCategory.name)
            d.writeUTF(requestedOperation.name)
        }
        return out.toByteArray()
    }

    private fun writeBytes(d: DataOutputStream, bytes: ByteArray) {
        d.writeInt(bytes.size)
        d.write(bytes)
    }

    /**
     * Local test-only codec bridging unit-test fixtures until `DEC-03` and `DEC-06` are ratified.
     */
    private class TestBinaryWireEnvelopeParser : WireEnvelopeParser {
        override fun parse(rawEnvelopeBytes: ByteArray): WireEnvelopeParseResult {
            return try {
                DataInputStream(ByteArrayInputStream(rawEnvelopeBytes)).use { d ->
                    val magic = d.readInt()
                    if (magic != TEST_WIRE_MAGIC) {
                        return WireEnvelopeParseResult.Malformed(
                            code = WireParseFailureCode.MALFORMED_WIRE_FORMAT,
                            safeReason = "Invalid test wire envelope magic",
                        )
                    }
                    val version = d.readInt()
                    val msgId = d.readUTF()
                    val pubKey = readBytes(d)
                    val created = d.readLong()
                    val expiry = d.readLong()
                    val priority = d.readInt()
                    val category = d.readInt()
                    val locFlag = d.readInt()
                    val nonce = readBytes(d)
                    val tag = readBytes(d)
                    val sig = readBytes(d)
                    val ciphertext = readBytes(d)
                    val canonical = readBytes(d)
                    val claimedCategory = SenderCategory.valueOf(d.readUTF())
                    val requestedOp = SecurityOperation.valueOf(d.readUTF())
                    if (d.available() != 0) {
                        return WireEnvelopeParseResult.Malformed(
                            code = WireParseFailureCode.MALFORMED_WIRE_FORMAT,
                            safeReason = "Trailing wire bytes",
                        )
                    }
                    WireEnvelopeParseResult.Parsed(
                        ParsedWireEnvelope(
                            protocolVersion = version,
                            messageId = msgId,
                            senderPublicKeyBytes = pubKey,
                            creationTimeMillis = created,
                            ttlExpiryMillis = expiry,
                            priorityRaw = priority,
                            coarseCategory = category,
                            locationFlag = locFlag,
                            nonceIv = nonce,
                            authTag = tag,
                            signature = sig,
                            encryptedPayload = ciphertext,
                            canonicalSignedBytes = canonical,
                            claimedCategory = claimedCategory,
                            requestedOperation = requestedOp,
                        ),
                    )
                }
            } catch (_: Exception) {
                WireEnvelopeParseResult.Malformed(
                    code = WireParseFailureCode.MALFORMED_WIRE_FORMAT,
                    safeReason = "Malformed test wire envelope",
                )
            }
        }

        private fun readBytes(d: DataInputStream): ByteArray {
            val len = d.readInt()
            if (len < 0 || len > 1024 * 1024) throw IllegalArgumentException("Bad field length")
            return ByteArray(len).also { d.readFully(it) }
        }
    }

    private companion object {
        const val TEST_WIRE_MAGIC: Int = 0x52515431
    }
}
