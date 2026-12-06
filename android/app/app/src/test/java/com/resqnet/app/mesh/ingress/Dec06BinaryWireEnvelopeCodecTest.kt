package com.resqnet.app.mesh.ingress

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalLocationFlag
import com.resqnet.app.security.crypto.CanonicalPriority
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.PlaintextPayload
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.CoordinatorGatewayDecryptionPort
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.Dec03GatewayDecryptionRequest
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.integration.GatewayDecryptionOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.InMemoryHpkeKeyRecordStore
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.nio.ByteBuffer
import java.nio.ByteOrder
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class Dec06BinaryWireEnvelopeCodecTest {

    private lateinit var database: DtnDatabase
    private val wireCodec = Dec06BinaryWireEnvelopeCodec(maxEnvelopeBytes = 16_384)
    private val verifier = TinkEd25519SignatureVerifier()
    private val aeadCipher = TinkAesGcmPayloadCipher()
    private val dekGenerator = SecureRandomDekGenerator()

    @Before
    fun setUp() {
        database = Room.inMemoryDatabaseBuilder(
            ApplicationProvider.getApplicationContext(),
            DtnDatabase::class.java,
        )
            .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
            .allowMainThreadQueries()
            .build()
    }

    @After
    fun tearDown() {
        database.close()
    }

    @Test
    fun roundTripWireEnvelopePreservesAllSecurityFieldsThroughBridgeAndGateway() = runBlocking {
        val senderKeys = TinkEd25519Support.generateRawKeyPair()
        val keyProtection = InMemoryAesProtectionProvider()
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)

        try {
            val gwKeyId = KeyId("gw-east-01")
            val gwHandle = DecryptionKeyHandle(KeyAlias("gw.east.01"), keyId = gwKeyId)
            val gwPub = (hpkeManager.getOrCreateRecipientKey(gwHandle) as SecurityOutcome.Success).value.publicKey!!

            val header = CanonicalHeaderMetadata.fromSecurityTypes(
                protocolVersion = 1,
                messageId = "wire-dec06-001",
                senderPublicKey = SigningPublicKey(senderKeys.rawPublicKeyBytes),
                creationTimeMillis = 19_000L,
                ttlExpiryMillis = 90_000L,
                priority = CanonicalPriority.CRITICAL,
                coarseCategory = 0,
                locationFlag = CanonicalLocationFlag.AVAILABLE,
                recipientKeyId = gwKeyId,
            )
            val aad = (Dec03CanonicalCodec.encodeAssociatedDataValue(header) as SecurityOutcome.Success).value
            val secretPlaintext = "SECRET_MEDICAL_SOS_COORDS".encodeToByteArray()

            val (sealedPayload, encapDek) = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
                (aeadCipher.encrypt(dek, PlaintextPayload(secretPlaintext), aad) as SecurityOutcome.Success).value to
                    (hpkeCipher.encapsulateDek(gwPub, dek) as SecurityOutcome.Success).value
            }
            val canonicalSigned = (
                Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                    CanonicalSignedEnvelopeInput.fromSealedPayload(header, sealedPayload, encapDek),
                ) as SecurityOutcome.Success
                ).value
            val signature = TinkEd25519Support.signRaw(
                senderKeys.privateSeedBytes,
                senderKeys.rawPublicKeyBytes,
                canonicalSigned,
            )

            val parsedInput = ParsedWireEnvelope(
                protocolVersion = 1,
                messageId = header.messageId,
                senderPublicKeyBytes = header.senderPublicKeyBytes(),
                creationTimeMillis = header.creationTimeMillis,
                ttlExpiryMillis = header.ttlExpiryMillis,
                priorityRaw = header.priority,
                coarseCategory = header.coarseCategory,
                locationFlag = header.locationFlag,
                nonceIv = sealedPayload.nonceBytes(),
                authTag = sealedPayload.authenticationTagBytes(),
                signature = signature,
                encryptedPayload = sealedPayload.ciphertextBytes(),
                canonicalSignedBytes = canonicalSigned,
                claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
                recipientKeyId = gwKeyId.value,
                encapsulatedDek = encapDek.toByteArray(),
            )
            val encodedWire = (wireCodec.encode(parsedInput) as SecurityOutcome.Success).value

            // Fragment across 2 frames and ingest via production MeshToDtnIngressBridge + Dec06BinaryWireEnvelopeCodec
            val replayStore = FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(database, database.dedupDao()))
            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 20_000L }),
            )
            val ingress = SecureDtnIngress(database, CoordinatorMeshIncomingSecurityPort(coordinator))
            val bridge = MeshToDtnIngressBridge(
                secureDtnIngress = ingress,
                wireEnvelopeParser = wireCodec,
                frameReassembler = TransportFrameReassembler(FrameReassemblyConfig(maxEnvelopeBytes = 16_384)),
                validator = InboundEnvelopeValidator(maxEnvelopeBytes = 16_384),
            )

            val split = encodedWire.size / 2
            val chunk0 = TransportFrameHeader.encodeFrame(encodedWire.size, 0, 2, encodedWire.copyOfRange(0, split))
            val chunk1 = TransportFrameHeader.encodeFrame(encodedWire.size, 1, 2, encodedWire.copyOfRange(split, encodedWire.size))

            assertTrue(bridge.onIncomingFrameChunk("peer-1", chunk0) is MeshIngressOutcome.AwaitingMoreChunks)
            val outcome = bridge.onIncomingFrameChunk("peer-1", chunk1)
            assertTrue(outcome is MeshIngressOutcome.Enqueued)

            // Verify Room v3 stored recipient_key_id and encapsulated_dek cleanly
            val persisted = database.envelopeDao().getEnvelopeById("wire-dec06-001")!!
            assertEquals("gw-east-01", persisted.recipientKeyId)
            assertArrayEquals(encapDek.toByteArray(), persisted.encapsulatedDek)
            assertArrayEquals(encodedWire, persisted.rawEnvelopeBytes)

            // Duplicate submission rejected as REPLAY_DETECTED
            val dup = bridge.onCompleteEnvelopeBytes(encodedWire)
            assertTrue(dup is MeshIngressOutcome.Rejected)
            assertEquals(ReplayOutcome.REPLAY_DETECTED, (dup as MeshIngressOutcome.Rejected).decision?.verificationOutcome?.replayOutcome)

            // Gateway decryption over wire-decoded fields recovers plaintext and rejects wrong recipient / tampered AAD
            val gatewayPort = CoordinatorGatewayDecryptionPort(
                coordinator = SecurityVerificationCoordinator(
                    signatureVerifier = verifier,
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { 20_000L }),
                ),
                hpkeDekCipher = hpkeCipher,
                payloadCipher = aeadCipher,
            )
            val parsedAgain = (wireCodec.parse(persisted.rawEnvelopeBytes) as WireEnvelopeParseResult.Parsed).envelope
            val gwRes = gatewayPort.verifyAndDecryptDec03(
                Dec03GatewayDecryptionRequest(
                    header = CanonicalHeaderMetadata(
                        protocolVersion = parsedAgain.protocolVersion,
                        messageId = parsedAgain.messageId,
                        senderPublicKey = parsedAgain.senderPublicKeyBytes(),
                        creationTimeMillis = parsedAgain.creationTimeMillis,
                        ttlExpiryMillis = parsedAgain.ttlExpiryMillis,
                        priority = parsedAgain.priorityRaw,
                        coarseCategory = parsedAgain.coarseCategory,
                        locationFlag = parsedAgain.locationFlag,
                        recipientKeyId = parsedAgain.recipientKeyId,
                    ),
                    signature = SignatureBytes(parsedAgain.signatureBytes()),
                    claimedCategory = parsedAgain.claimedCategory,
                    requestedOperation = parsedAgain.requestedOperation,
                    decryptionKey = gwHandle,
                    encapsulatedDek = encapDek,
                    sealedPayload = sealedPayload,
                    receivedCanonicalSignedBytes = parsedAgain.canonicalSignedBytes(),
                ),
            )
            assertTrue(gwRes is GatewayDecryptionOutcome.Decrypted)
            (gwRes as GatewayDecryptionOutcome.Decrypted).use { plain ->
                assertArrayEquals(secretPlaintext, plain.toByteArray())
            }

            // Tampered signature byte on wire fails at SECURITY_VERIFICATION before DB persistence
            val forgedWire = encodedWire.copyOf().apply {
                val idx = size - 15
                this[idx] = (this[idx].toInt() xor 0xFF).toByte()
            }
            val parsedForged = wireCodec.parse(forgedWire)
            if (parsedForged is WireEnvelopeParseResult.Parsed) {
                val forgedOutcome = bridge.onCompleteEnvelopeBytes(forgedWire)
                assertTrue(forgedOutcome is MeshIngressOutcome.Rejected)
                assertEquals(1, database.envelopeDao().countEnvelopes())
            }
        } finally {
            senderKeys.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun rejectsMalformedTruncatedTrailingUnsupportedVersionAndInconsistentCanonicalBytes() {
        val senderKeys = TinkEd25519Support.generateRawKeyPair()
        try {
            val header = CanonicalHeaderMetadata(
                protocolVersion = 1,
                messageId = "wire-neg-1",
                senderPublicKey = senderKeys.rawPublicKeyBytes,
                creationTimeMillis = 10_000L,
                ttlExpiryMillis = 50_000L,
                priority = 1,
                coarseCategory = 0,
                locationFlag = 0,
                recipientKeyId = "gw-1",
            )
            val encapDek = ByteArray(80) { 0x11 }
            val nonce = ByteArray(12) { 0x22 }
            val tag = ByteArray(16) { 0x33 }
            val ct = byteArrayOf(1, 2, 3, 4)
            val canonical = (
                Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                    CanonicalSignedEnvelopeInput(header, encapDek, nonce, tag, ct),
                ) as SecurityOutcome.Success
                ).value
            val sig = TinkEd25519Support.signRaw(senderKeys.privateSeedBytes, senderKeys.rawPublicKeyBytes, canonical)

            val parsed = ParsedWireEnvelope(
                protocolVersion = 1,
                messageId = "wire-neg-1",
                senderPublicKeyBytes = senderKeys.rawPublicKeyBytes,
                creationTimeMillis = 10_000L,
                ttlExpiryMillis = 50_000L,
                priorityRaw = 1,
                coarseCategory = 0,
                locationFlag = 0,
                nonceIv = nonce,
                authTag = tag,
                signature = sig,
                encryptedPayload = ct,
                canonicalSignedBytes = canonical,
                recipientKeyId = "gw-1",
                encapsulatedDek = encapDek,
            )
            val validWire = (wireCodec.encode(parsed) as SecurityOutcome.Success).value

            // Empty / bad magic / truncated / trailing bytes
            assertTrue(wireCodec.parse(ByteArray(0)) is WireEnvelopeParseResult.Malformed)
            assertTrue(wireCodec.parse(validWire.copyOf().apply { this[0] = 0x00 }) is WireEnvelopeParseResult.Malformed)
            assertTrue(wireCodec.parse(validWire.copyOf(validWire.size - 1)) is WireEnvelopeParseResult.Malformed)
            assertTrue(wireCodec.parse(validWire + byteArrayOf(0x00)) is WireEnvelopeParseResult.Malformed)

            // Unsupported version -> UNSUPPORTED_VERSION
            val badVersion = validWire.copyOf().apply {
                ByteBuffer.wrap(this, 4, 2).order(ByteOrder.BIG_ENDIAN).putShort(2)
            }
            val verRes = wireCodec.parse(badVersion) as WireEnvelopeParseResult.Malformed
            assertEquals(WireParseFailureCode.UNSUPPORTED_VERSION, verRes.code)

            // InboundEnvelopeValidator rejects mismatched/opaque canonicalSignedBytes against ParsedWireEnvelope
            val mismatchedCanonical = parsed.copyWithCanonical("OPAQUE-MISMATCH".encodeToByteArray())
            val validator = InboundEnvelopeValidator()
            val invalidRes = validator.validateAndBuild(mismatchedCanonical, validWire)
            assertTrue(invalidRes is InboundValidationResult.Invalid)
        } finally {
            senderKeys.privateSeedBytes.fill(0)
        }
    }

    private fun ParsedWireEnvelope.copyWithCanonical(newCanonical: ByteArray): ParsedWireEnvelope =
        ParsedWireEnvelope(
            protocolVersion = protocolVersion,
            messageId = messageId,
            senderPublicKeyBytes = senderPublicKeyBytes(),
            creationTimeMillis = creationTimeMillis,
            ttlExpiryMillis = ttlExpiryMillis,
            priorityRaw = priorityRaw,
            coarseCategory = coarseCategory,
            locationFlag = locationFlag,
            nonceIv = nonceIvBytes(),
            authTag = authTagBytes(),
            signature = signatureBytes(),
            encryptedPayload = encryptedPayloadBytes(),
            canonicalSignedBytes = newCanonical,
            claimedCategory = claimedCategory,
            requestedOperation = requestedOperation,
            rawCredentialEvidence = credentialEvidenceBytes(),
            recipientKeyId = recipientKeyId,
            encapsulatedDek = encapsulatedDekBytes(),
        )

    private class InMemoryAesProtectionProvider : KeyProtectionProvider {
        private val keys = ConcurrentHashMap<String, SecretKey>()
        private val random = SecureRandom()

        override fun supportedProtectionLevels(role: KeyRole): Set<KeyProtectionLevel> =
            setOf(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE)

        override suspend fun protectKeyMaterial(
            wrappingKey: WrappingKeyHandle,
            keyMaterial: SecretKeyMaterial,
        ): SecurityOutcome<ProtectedKeyBlob> {
            val key = keys.computeIfAbsent(wrappingKey.alias.value) {
                KeyGenerator.getInstance("AES").apply { init(256, random) }.generateKey()
            }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val iv = ByteArray(12).also { random.nextBytes(it) }
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
            return SecurityOutcome.Success(
                ProtectedKeyBlob(
                    ciphertext = keyMaterial.useBytes { cipher.doFinal(it) },
                    metadata = iv,
                ),
            )
        }

        override suspend fun unprotectKeyMaterial(
            wrappingKey: WrappingKeyHandle,
            protectedBlob: ProtectedKeyBlob,
        ): SecurityOutcome<SecretKeyMaterial> {
            val key = keys.getValue(wrappingKey.alias.value)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, protectedBlob.toMetadataByteArray()))
            return SecurityOutcome.Success(
                SecretKeyMaterial.takeOwnership(cipher.doFinal(protectedBlob.toCiphertextByteArray())),
            )
        }

        override suspend fun deleteWrappingKey(wrappingKey: WrappingKeyHandle): SecurityOutcome<Unit> {
            keys.remove(wrappingKey.alias.value)
            return SecurityOutcome.Success(Unit)
        }
    }
}
