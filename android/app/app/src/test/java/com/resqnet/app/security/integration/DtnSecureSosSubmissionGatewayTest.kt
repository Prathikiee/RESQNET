package com.resqnet.app.security.integration

import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.gateway.DecryptedSosPayloadParser
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.DekPayloadCipher
import com.resqnet.app.security.crypto.MessageSigner
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.RecipientEncryptionKeyDescriptor
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import com.resqnet.app.security.keystore.InMemoryHpkeKeyRecordStore
import com.resqnet.app.security.keystore.InMemorySigningKeyRecordStore
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [34])
class DtnSecureSosSubmissionGatewayTest {

    private lateinit var senderDb: DtnDatabase
    private lateinit var peerDb: DtnDatabase
    private val verifier = TinkEd25519SignatureVerifier()
    private val aeadCipher = TinkAesGcmPayloadCipher()
    private val dekGenerator = SecureRandomDekGenerator()

    @Before
    fun setUp() {
        val context = ApplicationProvider.getApplicationContext<android.content.Context>()
        senderDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
            .allowMainThreadQueries()
            .build()
        peerDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)
            .allowMainThreadQueries()
            .build()
    }

    @After
    fun tearDown() {
        senderDb.close()
        peerDb.close()
    }

    @Test
    fun submitSealsEncryptsSignsQueuesOfflineAndSurvivesMeshRelayToGatewayDecryption() = runBlocking {
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)

        val gatewayKeyId = KeyId("gw-prod-east")
        val gatewayHandle = DecryptionKeyHandle(KeyAlias("gw.prod.east"), keyId = gatewayKeyId)
        val gatewayPub = (hpkeManager.getOrCreateRecipientKey(gatewayHandle) as SecurityOutcome.Success).value.publicKey!!
        val keyProvider = ProvisionedRecipientEncryptionKeyProvider(
            listOf(RecipientEncryptionKeyDescriptor(gatewayKeyId, gatewayPub)),
        )

        val now = 2_000_000L
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        val sealer = OutboundSosSecuritySealer(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            encryptionKeyProvider = keyProvider,
            dekGenerator = dekGenerator,
            payloadCipher = aeadCipher,
            hpkeDekCipher = hpkeCipher,
        )
        val gateway = DtnSecureSosSubmissionGateway(
            sealer = sealer,
            dtnQueueManager = senderQueue,
            ioDispatcher = Dispatchers.Unconfined,
        )

        val draft = SosDraft(
            messageId = "sos-e2e-flow-1",
            category = EmergencyCategory.MEDICAL,
            description = "Severe bleeding on 2nd floor",
            creationTimeMillis = now,
            location = SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.9716,
                longitude = 77.5946,
                accuracyMeters = 5.0,
                fixTimestampMillis = now - 100L,
            ),
            batteryLevelPercent = 42,
        )

        val result = gateway.submit(draft)
        assertTrue(result is SosSubmissionResult.QueuedOffline)
        assertEquals(SosDeliveryState.QUEUED_OFFLINE, result.deliveryState)
        assertFalse(result.deliveryState.isConfirmedByGatewayOrDashboard)

        val persisted = senderDb.envelopeDao().getEnvelopeById("sos-e2e-flow-1")!!
        assertEquals(0, persisted.coarseCategory) // DEC-14 privacy default: category encrypted only
        assertEquals("gw-prod-east", persisted.recipientKeyId)
        assertEquals(80, persisted.encapsulatedDek?.size)
        // Plaintext secret description/category/GPS must never appear in stored ciphertext or wire bytes
        assertFalse(persisted.encryptedPayload.decodeToString().contains("Severe bleeding"))
        assertFalse(persisted.rawEnvelopeBytes.decodeToString().contains("Severe bleeding"))

        // Transfer queued wire bytes to peer mesh bridge -> SecureDtnIngress -> peer Room DB
        val peerIngress = SecureDtnIngress(
            peerDb,
            CoordinatorMeshIncomingSecurityPort(
                SecurityVerificationCoordinator(
                    signatureVerifier = verifier,
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(
                        FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(peerDb, peerDb.dedupDao())),
                        currentTimeMillis = { now + 5_000L },
                    ),
                ),
            ),
        )
        val wireCodec = Dec06BinaryWireEnvelopeCodec()
        val peerBridge = MeshToDtnIngressBridge(
            secureDtnIngress = peerIngress,
            wireEnvelopeParser = wireCodec,
            ioDispatcher = Dispatchers.Unconfined,
        )
        val bridgeOutcome = peerBridge.onCompleteEnvelopeBytes(persisted.rawEnvelopeBytes)
        assertTrue(bridgeOutcome is MeshIngressOutcome.Enqueued)

        // Gateway decodes stored DTN raw wire packet and verifies + decrypts JSON incident payload
        val peerStored = peerDb.envelopeDao().getEnvelopeById("sos-e2e-flow-1")!!
        val gatewayPort = CoordinatorGatewayDecryptionPort(
            coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { now + 10_000L }),
            ),
            hpkeDekCipher = hpkeCipher,
            payloadCipher = aeadCipher,
        )
        val parsed = (wireCodec.parse(peerStored.rawEnvelopeBytes) as com.resqnet.app.mesh.ingress.WireEnvelopeParseResult.Parsed).envelope
        val gwRes = gatewayPort.verifyAndDecryptDec03(
            Dec03GatewayDecryptionRequest(
                header = CanonicalHeaderMetadata(
                    protocolVersion = parsed.protocolVersion,
                    messageId = parsed.messageId,
                    senderPublicKey = parsed.senderPublicKeyBytes(),
                    creationTimeMillis = parsed.creationTimeMillis,
                    ttlExpiryMillis = parsed.ttlExpiryMillis,
                    priority = parsed.priorityRaw,
                    coarseCategory = parsed.coarseCategory,
                    locationFlag = parsed.locationFlag,
                    recipientKeyId = parsed.recipientKeyId,
                ),
                signature = SignatureBytes(parsed.signatureBytes()),
                claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
                decryptionKey = gatewayHandle,
                encapsulatedDek = com.resqnet.app.security.crypto.HpkeEncapsulatedDek(parsed.encapsulatedDekBytes()!!),
                sealedPayload = AesGcmSealedPayload(parsed.nonceIvBytes(), parsed.encryptedPayloadBytes(), parsed.authTagBytes()),
                hpkeContextInfo = "RESQNET-SOS-HPKE-V1".toByteArray(Charsets.US_ASCII),
                receivedCanonicalSignedBytes = parsed.canonicalSignedBytes(),
            ),
        )
        assertTrue(gwRes is GatewayDecryptionOutcome.Decrypted)
        (gwRes as GatewayDecryptionOutcome.Decrypted).use { plain ->
            val json = JSONObject(plain.toByteArray().decodeToString())
            assertEquals("MEDICAL", json.getString("emergency_category"))
            assertEquals("Severe bleeding on 2nd floor", json.getString("incident_description"))
            assertEquals(12.9716, json.getJSONObject("location").getDouble("latitude"), 1e-6)
        }
    }

    @Test
    fun submitWithBlankDescriptionSealsPersistsAndDecryptsWithFallbackDescription() = runBlocking {
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)

        val gatewayKeyId = KeyId("gw-blank-desc")
        val gatewayHandle = DecryptionKeyHandle(KeyAlias("gw.blank.desc"), keyId = gatewayKeyId)
        val gatewayPub = (hpkeManager.getOrCreateRecipientKey(gatewayHandle) as SecurityOutcome.Success).value.publicKey!!
        val keyProvider = ProvisionedRecipientEncryptionKeyProvider(
            listOf(RecipientEncryptionKeyDescriptor(gatewayKeyId, gatewayPub)),
        )

        val now = 2_000_000L
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        val gateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                encryptionKeyProvider = keyProvider,
                dekGenerator = dekGenerator,
                payloadCipher = aeadCipher,
                hpkeDekCipher = hpkeCipher,
            ),
            dtnQueueManager = senderQueue,
            ioDispatcher = Dispatchers.Unconfined,
        )

        val draft = SosDraft(
            messageId = "sos-blank-desc-1",
            category = EmergencyCategory.MEDICAL,
            description = "",
            creationTimeMillis = now,
        )

        val result = gateway.submit(draft)
        assertTrue(result is SosSubmissionResult.QueuedOffline)
        assertEquals(SosDeliveryState.QUEUED_OFFLINE, result.deliveryState)

        val persisted = senderDb.envelopeDao().getEnvelopeById("sos-blank-desc-1")
        assertNotNull(persisted)

        val wireCodec = Dec06BinaryWireEnvelopeCodec()
        val parsed = (wireCodec.parse(persisted!!.rawEnvelopeBytes) as com.resqnet.app.mesh.ingress.WireEnvelopeParseResult.Parsed).envelope
        val gatewayPort = CoordinatorGatewayDecryptionPort(
            coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { now + 5_000L }),
            ),
            hpkeDekCipher = hpkeCipher,
            payloadCipher = aeadCipher,
        )
        val gwRes = gatewayPort.verifyAndDecryptDec03(
            Dec03GatewayDecryptionRequest(
                header = CanonicalHeaderMetadata(
                    protocolVersion = parsed.protocolVersion,
                    messageId = parsed.messageId,
                    senderPublicKey = parsed.senderPublicKeyBytes(),
                    creationTimeMillis = parsed.creationTimeMillis,
                    ttlExpiryMillis = parsed.ttlExpiryMillis,
                    priority = parsed.priorityRaw,
                    coarseCategory = parsed.coarseCategory,
                    locationFlag = parsed.locationFlag,
                    recipientKeyId = parsed.recipientKeyId,
                ),
                signature = SignatureBytes(parsed.signatureBytes()),
                claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
                decryptionKey = gatewayHandle,
                encapsulatedDek = com.resqnet.app.security.crypto.HpkeEncapsulatedDek(parsed.encapsulatedDekBytes()!!),
                sealedPayload = AesGcmSealedPayload(parsed.nonceIvBytes(), parsed.encryptedPayloadBytes(), parsed.authTagBytes()),
                hpkeContextInfo = "RESQNET-SOS-HPKE-V1".toByteArray(Charsets.US_ASCII),
                receivedCanonicalSignedBytes = parsed.canonicalSignedBytes(),
            ),
        )
        assertTrue(gwRes is GatewayDecryptionOutcome.Decrypted)
        (gwRes as GatewayDecryptionOutcome.Decrypted).use { plain ->
            val plainBytes = plain.toByteArray()
            val json = JSONObject(plainBytes.decodeToString())
            assertEquals("MEDICAL", json.getString("emergency_category"))
            assertEquals("", json.getString("incident_description"))

            val parsedPayload = DecryptedSosPayloadParser.parse(
                plaintextBytes = plainBytes,
                fallbackCategoryCode = EmergencyCategory.MEDICAL.ordinal,
                fallbackCreatedAtMillis = now,
            )
            assertNotNull(parsedPayload)
            assertEquals("Emergency SOS (Medical)", parsedPayload!!.description)
        }
    }

    @Test
    fun submitRejectsInvalidDraftsWithoutRoomPersistence() = runBlocking {
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)
        val logs = mutableListOf<String>()

        val gateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                encryptionKeyProvider = UnprovisionedEncryptionKeyProvider(),
                dekGenerator = dekGenerator,
                payloadCipher = aeadCipher,
                hpkeDekCipher = hpkeCipher,
            ),
            dtnQueueManager = DtnQueueManager(senderDb, currentTimeMillis = { 2_000_000L }),
            ioDispatcher = Dispatchers.Unconfined,
            safeLogger = { logs += it },
        )

        val blankIdResult = gateway.submit(
            SosDraft(
                messageId = "   ",
                category = EmergencyCategory.FIRE,
                description = "Fire",
                creationTimeMillis = 2_000_000L,
            ),
        )
        assertTrue(blankIdResult is SosSubmissionResult.Failed)
        assertEquals(SosDeliveryState.REJECTED_OR_FAILED, blankIdResult.deliveryState)
        assertFalse((blankIdResult as SosSubmissionResult.Failed).isRetryable)

        val negativeTimeResult = gateway.submit(
            SosDraft(
                messageId = "sos-neg-time-1",
                category = EmergencyCategory.FIRE,
                description = "Fire",
                creationTimeMillis = -1L,
            ),
        )
        assertTrue(negativeTimeResult is SosSubmissionResult.Failed)
        assertEquals(SosDeliveryState.REJECTED_OR_FAILED, negativeTimeResult.deliveryState)
        assertFalse((negativeTimeResult as SosSubmissionResult.Failed).isRetryable)

        assertEquals(2, logs.count { it == "event=OUTBOUND_SOS_REJECTED reason=INVALID_DRAFT" })
        assertEquals(0, senderDb.envelopeDao().countEnvelopes())
    }

    @Test
    fun submitFailsClosedOnMissingKeySigningErrorEncryptionErrorCapacityAndCancellation() = runBlocking {
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)
        val gwHandle = DecryptionKeyHandle(KeyAlias("gw.fail"))
        val gwPub = (hpkeManager.getOrCreateRecipientKey(gwHandle) as SecurityOutcome.Success).value.publicKey!!
        val provisionedProvider = ProvisionedRecipientEncryptionKeyProvider(
            listOf(RecipientEncryptionKeyDescriptor(KeyId("gw-fail"), gwPub)),
        )

        val now = 2_000_000L
        val draft = SosDraft(
            messageId = "sos-fail-1",
            category = EmergencyCategory.FIRE,
            description = "Fire on roof",
            creationTimeMillis = now,
        )

        // 1. Missing recipient key fails closed (no DTN insert, retryable = true)
        val unprovisionedGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                encryptionKeyProvider = UnprovisionedEncryptionKeyProvider(),
                dekGenerator = dekGenerator,
                payloadCipher = aeadCipher,
                hpkeDekCipher = hpkeCipher,
            ),
            dtnQueueManager = DtnQueueManager(senderDb, currentTimeMillis = { now }),
            ioDispatcher = Dispatchers.Unconfined,
        )
        val missingRes = unprovisionedGateway.submit(draft)
        assertTrue(missingRes is SosSubmissionResult.Failed)
        assertTrue((missingRes as SosSubmissionResult.Failed).isRetryable)
        assertEquals(0, senderDb.envelopeDao().countEnvelopes())

        // 2. Encryption failure fails closed
        val failingCipher = object : DekPayloadCipher {
            override suspend fun encrypt(
                dek: SecretKeyMaterial,
                plaintext: ByteArray,
                associatedData: ByteArray?,
            ): SecurityOutcome<AesGcmSealedPayload> = SecurityOutcome.Failure(
                CryptographicOperationFailure(SecurityFailureCode.ENCRYPTION_FAILED, "Simulated encrypt error"),
            )

            override suspend fun decrypt(
                dek: SecretKeyMaterial,
                encryptedData: AesGcmSealedPayload,
                associatedData: ByteArray?,
            ) = throw AssertionError("Unused")
        }
        val encFailGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(signingProvider, signingProvider, provisionedProvider, dekGenerator, failingCipher, hpkeCipher),
            dtnQueueManager = DtnQueueManager(senderDb, currentTimeMillis = { now }),
            ioDispatcher = Dispatchers.Unconfined,
        )
        assertTrue(encFailGateway.submit(draft) is SosSubmissionResult.Failed)
        assertEquals(0, senderDb.envelopeDao().countEnvelopes())

        // 3. Signing failure fails closed
        val failingSigner = object : MessageSigner {
            override suspend fun sign(signingKey: SigningKeyHandle, canonicalPayload: ByteArray): SecurityOutcome<SignatureBytes> =
                SecurityOutcome.Failure(CryptographicOperationFailure(SecurityFailureCode.SIGNING_FAILED, "Simulated sign error"))
        }
        val signFailGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(signingProvider, failingSigner, provisionedProvider, dekGenerator, aeadCipher, hpkeCipher),
            dtnQueueManager = DtnQueueManager(senderDb, currentTimeMillis = { now }),
            ioDispatcher = Dispatchers.Unconfined,
        )
        assertTrue(signFailGateway.submit(draft) is SosSubmissionResult.Failed)
        assertEquals(0, senderDb.envelopeDao().countEnvelopes())

        // 4. Persistence / capacity failure (maxCapacity = 0) fails closed with retryable=true
        val fullQueueGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(signingProvider, signingProvider, provisionedProvider, dekGenerator, aeadCipher, hpkeCipher),
            dtnQueueManager = DtnQueueManager(senderDb, maxCapacity = 0, currentTimeMillis = { now }),
            ioDispatcher = Dispatchers.Unconfined,
        )
        val capRes = fullQueueGateway.submit(draft)
        assertTrue(capRes is SosSubmissionResult.Failed)
        assertTrue((capRes as SosSubmissionResult.Failed).isRetryable)

        // 5. CancellationException propagates cleanly
        val cancellingSigner = object : MessageSigner {
            override suspend fun sign(signingKey: SigningKeyHandle, canonicalPayload: ByteArray): SecurityOutcome<SignatureBytes> =
                throw CancellationException("Cancelled submit")
        }
        val cancelGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(signingProvider, cancellingSigner, provisionedProvider, dekGenerator, aeadCipher, hpkeCipher),
            dtnQueueManager = DtnQueueManager(senderDb, currentTimeMillis = { now }),
            ioDispatcher = Dispatchers.Unconfined,
        )
        var cancelled = false
        try {
            cancelGateway.submit(draft)
        } catch (_: CancellationException) {
            cancelled = true
        }
        assertTrue(cancelled)
    }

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
