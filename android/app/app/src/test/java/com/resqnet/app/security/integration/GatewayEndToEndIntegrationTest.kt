package com.resqnet.app.security.integration

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.DtnInitializer
import com.resqnet.app.DtnResqnetApplication
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshIngressStage
import com.resqnet.app.mesh.ingress.ParsedWireEnvelope
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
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
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import com.resqnet.app.security.keystore.InMemoryHpkeKeyRecordStore
import com.resqnet.app.security.keystore.InMemorySigningKeyRecordStore
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.FileOfflineRevocationStore
import com.resqnet.app.security.trust.OfflineRevocationChecker
import com.resqnet.app.security.trust.OfflineRevocationSnapshot
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import java.io.File
import java.nio.file.Files
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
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
class GatewayEndToEndIntegrationTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private lateinit var senderDb: DtnDatabase
    private lateinit var gatewayDb: DtnDatabase

    @Before
    fun setUp() {
        senderDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        gatewayDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
    }

    @After
    fun tearDown() {
        senderDb.close()
        gatewayDb.close()
    }

    @Test
    fun dtnEnvelopeMapsThroughGatewayIngestionSecurityServiceToVerifiedAttestationAndWipesSecret() = runBlocking {
        val keyProtection = TestAesKeyProtectionProvider()
        val senderSigning = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val gwHpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val gwSigning = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )

        val gwKeyId = KeyId("gw-prod-e2e")
        val gwHpkeHandle = DecryptionKeyHandle(KeyAlias("gw.hpke.e2e"), keyId = gwKeyId)
        val gwHpkePub = (gwHpkeManager.getOrCreateRecipientKey(gwHpkeHandle) as SecurityOutcome.Success).value.publicKey!!
        val gwSigningHandle = SigningKeyHandle(KeyAlias("gw.sign.e2e"))
        val gwSigningPub = (gwSigning.getOrCreateSigningKey(gwSigningHandle) as SecurityOutcome.Success).value.publicKey

        val now = System.currentTimeMillis()
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        val sosGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(
                signingKeyManager = senderSigning,
                messageSigner = senderSigning,
                encryptionKeyProvider = ProvisionedRecipientEncryptionKeyProvider(
                    listOf(RecipientEncryptionKeyDescriptor(gwKeyId, gwHpkePub)),
                ),
                dekGenerator = SecureRandomDekGenerator(),
                payloadCipher = TinkAesGcmPayloadCipher(),
                hpkeDekCipher = TinkHpkeDekCipher(gwHpkeManager),
            ),
            dtnQueueManager = senderQueue,
            wireCodec = Dec06BinaryWireEnvelopeCodec(),
            ioDispatcher = Dispatchers.Unconfined,
        )

        val submitted = sosGateway.submit(
            SosDraft(
                messageId = "gw-attest-e2e-1",
                category = EmergencyCategory.FLOOD,
                description = "Gateway DEC-12 attestation test payload",
                creationTimeMillis = now,
                location = SosLocation(status = LocationStatus.UNAVAILABLE),
            ),
        )
        assertTrue(submitted is SosSubmissionResult.QueuedOffline)
        val messageId = (submitted as SosSubmissionResult.QueuedOffline).messageId

        val stored = DtnEnvelope.fromEntity(senderDb.envelopeDao().getEnvelopeById(messageId)!!)
        val mapped = DtnEnvelopeGatewayMapper.toDec03GatewayDecryptionRequest(
            envelope = stored,
            decryptionKey = gwHpkeHandle,
        )
        assertTrue(mapped is SecurityOutcome.Success)
        val request = (mapped as SecurityOutcome.Success).value

        val coordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(
                FailClosedReplayRecordStoreAdapter(
                    RoomReplayRecordStore(gatewayDb, gatewayDb.dedupDao()),
                ),
            ),
        )
        val ingestionService = DefaultGatewayIngestionSecurityService(
            decryptionPort = CoordinatorGatewayDecryptionPort(
                coordinator = coordinator,
                hpkeDekCipher = TinkHpkeDekCipher(gwHpkeManager),
                payloadCipher = TinkAesGcmPayloadCipher(),
            ),
            attestationService = GatewayAttestationService(
                gatewayId = "gw-command-01",
                gatewaySigningKeyHandle = gwSigningHandle,
                signingKeyManager = gwSigning,
                messageSigner = gwSigning,
            ),
        )

        val attested = ingestionService.ingestDecryptAndAttest(
            request = request,
            wipePlaintextAfterAttestation = true,
        )
        assertTrue(attested.outcome is GatewayDecryptionOutcome.Decrypted)
        val decrypted = attested.outcome as GatewayDecryptionOutcome.Decrypted
        assertTrue(decrypted.isClosed)
        assertTrue(attested.attestationOutcome is SecurityOutcome.Success)

        val signedAttestation = (attested.attestationOutcome as SecurityOutcome.Success).value
        val verifier = GatewayAttestationVerifier(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            authorizedGatewayKeyProvider = { id -> if (id == "gw-command-01") gwSigningPub else null },
        )
        val verifiedAttestation = verifier.verify(signedAttestation)
        assertTrue(verifiedAttestation is SecurityOutcome.Success)
        assertEquals(messageId, (verifiedAttestation as SecurityOutcome.Success).value.messageId)
    }

    @Test
    fun dtnEnvelopeMapperRejectsLegacyNullEncapsulatedDek() {
        val legacyEnvelope = DtnEnvelope(
            messageId = "legacy-v2-1",
            protocolVersion = 1,
            senderIdentity = "a".repeat(64),
            creationTime = 1_000L,
            ttlExpiry = 10_000L,
            priority = DtnPriority.ROUTINE,
            coarseCategory = 0,
            locationFlag = 1,
            nonceIv = ByteArray(12) { 1 },
            authTag = ByteArray(16) { 2 },
            signature = ByteArray(64) { 3 },
            encryptedPayload = ByteArray(24) { 4 },
            rawEnvelopeBytes = ByteArray(64) { 5 },
            recipientKeyId = null,
            encapsulatedDek = null,
        )
        val res = DtnEnvelopeGatewayMapper.toDec03GatewayDecryptionRequest(
            envelope = legacyEnvelope,
            decryptionKey = DecryptionKeyHandle(
                alias = KeyAlias("legacy-decryption-alias"),
                keyId = KeyId("k1"),
            ),
        )
        assertTrue(res is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            (res as SecurityOutcome.Failure).failure.code,
        )
    }

    @Test
    fun applicationWiredOfflineRevocationStoreRejectsRevokedSenderOnIngressBridge() = runBlocking {
        val tempTrustDir = Files.createTempDirectory("resqnet-trust-test").toFile()
        val app = DtnResqnetApplication()
        app.dtnInitializer = object : DtnInitializer() {
            override fun createDatabase(context: Context): DtnDatabase = gatewayDb
            override fun createOfflineRevocationStore(context: Context): OfflineRevocationChecker =
                FileOfflineRevocationStore(trustDirectory = tempTrustDir)
        }
        app.onCreate()
        app.startupRecoveryJob?.join()

        val revocationStore = app.offlineRevocationStore as? FileOfflineRevocationStore
        val ingressBridge = app.meshToDtnIngressBridge
        assertNotNull(revocationStore)
        assertNotNull(ingressBridge)
        assertNotNull(app.authorityTrustAnchorProvider)

        val kp = TinkEd25519Support.generateRawKeyPair()
        try {
            val now = System.currentTimeMillis()
            assertTrue(
                revocationStore!!.updateSnapshot(
                    OfflineRevocationSnapshot(
                        sequenceNumber = 1L,
                        issuedAtMillis = now - 1_000L,
                        expiresAtMillis = now + 3_600_000L,
                        revokedPublicKeys = listOf(SigningPublicKey(kp.rawPublicKeyBytes)),
                    ),
                ) is SecurityOutcome.Success,
            )

            val header = CanonicalHeaderMetadata(
                protocolVersion = 1,
                messageId = "revoked-sender-1",
                senderPublicKey = kp.rawPublicKeyBytes,
                creationTimeMillis = now - 5_000L,
                ttlExpiryMillis = now + 600_000L,
                priority = 2,
                coarseCategory = 0,
                locationFlag = 1,
                recipientKeyId = "gw-1",
            )
            val encDek = ByteArray(64) { 0x11 }
            val nonce = ByteArray(12) { 0x22 }
            val tag = ByteArray(16) { 0x33 }
            val ct = ByteArray(32) { 0x44 }
            val signedBytes = (
                Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                    CanonicalSignedEnvelopeInput(
                        header = header,
                        encapsulatedDek = encDek,
                        nonceIv = nonce,
                        authTag = tag,
                        encryptedPayload = ct,
                    ),
                ) as SecurityOutcome.Success
                ).value
            val sig = TinkEd25519Support.signRaw(kp.privateSeedBytes, kp.rawPublicKeyBytes, signedBytes)
            val wireBytes = (
                Dec06BinaryWireEnvelopeCodec().encode(
                    ParsedWireEnvelope(
                        protocolVersion = header.protocolVersion,
                        messageId = header.messageId,
                        senderPublicKeyBytes = header.senderPublicKeyBytes(),
                        creationTimeMillis = header.creationTimeMillis,
                        ttlExpiryMillis = header.ttlExpiryMillis,
                        priorityRaw = header.priority,
                        coarseCategory = header.coarseCategory,
                        locationFlag = header.locationFlag,
                        nonceIv = nonce,
                        authTag = tag,
                        signature = sig,
                        encryptedPayload = ct,
                        canonicalSignedBytes = signedBytes,
                        recipientKeyId = header.recipientKeyId,
                        encapsulatedDek = encDek,
                    ),
                ) as SecurityOutcome.Success
                ).value

            val outcome = ingressBridge!!.onCompleteEnvelopeBytes(wireBytes)
            assertTrue(outcome is MeshIngressOutcome.Rejected)
            assertEquals(
                MeshIngressStage.SECURITY_VERIFICATION,
                (outcome as MeshIngressOutcome.Rejected).stage,
            )
            assertNull(gatewayDb.envelopeDao().getEnvelopeById("revoked-sender-1"))
        } finally {
            kp.privateSeedBytes.fill(0)
        }
    }

    private class TestAesKeyProtectionProvider : KeyProtectionProvider {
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
