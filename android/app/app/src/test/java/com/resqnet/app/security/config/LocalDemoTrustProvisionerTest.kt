package com.resqnet.app.security.config

import android.content.Context
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.DtnResqnetApplication
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.DtnIngressResult
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.InboundEnvelopeValidator
import com.resqnet.app.mesh.ingress.InboundValidationResult
import com.resqnet.app.mesh.ingress.WireEnvelopeParseResult
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.CoordinatorGatewayDecryptionPort
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.DefaultGatewayIngestionSecurityService
import com.resqnet.app.security.integration.DtnEnvelopeGatewayMapper
import com.resqnet.app.security.integration.DtnSecureSosSubmissionGateway
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.integration.GatewayAttestationService
import com.resqnet.app.security.integration.GatewayAttestationVerifier
import com.resqnet.app.security.integration.GatewayDecryptionOutcome
import com.resqnet.app.security.integration.OutboundSosSecuritySealer
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.FileSigningKeyRecordStore
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import com.resqnet.app.security.keystore.InMemoryHpkeKeyRecordStore
import com.resqnet.app.security.keystore.InMemorySigningKeyRecordStore
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.trust.AuthoritySignedResponderCredentialValidator
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.nio.file.Files
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = DtnResqnetApplication::class)
class LocalDemoTrustProvisionerTest {

    private lateinit var context: Context
    private lateinit var trustDir: File
    private lateinit var senderDb: DtnDatabase
    private lateinit var relayDb: DtnDatabase

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        trustDir = Files.createTempDirectory("resqnet_demo_trust_test").toFile()
        senderDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        relayDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
    }

    @After
    fun tearDown() {
        senderDb.close()
        relayDb.close()
        trustDir.deleteRecursively()
        com.resqnet.app.dtn.db.DtnDatabaseProvider.resetForTesting()
    }

    @Test
    fun coldBootStartsProductionFailClosedAndDemoProvisioningEnablesRealEndToEndCryptoAndRollback() = runBlocking {
        var nowMillis = System.currentTimeMillis()
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val trustAnchor = SwitchableAuthorityTrustAnchorProvider(isDebugBuild = true)
        val recipientStore = FileProvisionedRecipientKeyStore(
            trustDirectory = trustDir,
            isDebugBuild = true,
            currentTimeMillis = { nowMillis },
        )
        val signatureVerifier = TinkEd25519SignatureVerifier()
        val importer = AuthoritySignedGatewayKeyImporter(
            trustAnchorProvider = trustAnchor,
            signatureVerifier = signatureVerifier,
            recipientKeyStore = recipientStore,
            isDebugBuild = true,
            currentTimeMillis = { nowMillis },
        )
        val provisioner = LocalDemoTrustProvisioner(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            hpkeKeyManager = hpkeManager,
            recipientKeyStore = recipientStore,
            trustAnchorProvider = trustAnchor,
            gatewayKeyImporter = importer,
            isDebugBuild = true,
            currentTimeMillis = { nowMillis },
        )

        // 1. Starts in PRODUCTION_FAIL_CLOSED and SOS submission rejects safely
        val initialStatus = provisioner.currentTrustStatus()
        assertEquals(TrustConfigurationMode.PRODUCTION_FAIL_CLOSED, initialStatus.mode)
        assertFalse(initialStatus.isEncryptionProvisioned)

        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { nowMillis })
        val sosGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                encryptionKeyProvider = recipientStore,
                dekGenerator = SecureRandomDekGenerator(),
                payloadCipher = TinkAesGcmPayloadCipher(),
                hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
            ),
            dtnQueueManager = senderQueue,
            wireCodec = Dec06BinaryWireEnvelopeCodec(),
            ioDispatcher = Dispatchers.Unconfined,
        )

        val blockedResult = sosGateway.submit(
            SosDraft(
                messageId = "blocked-before-demo",
                category = EmergencyCategory.MEDICAL,
                description = "Must fail closed before provisioning",
                creationTimeMillis = nowMillis,
            ),
        )
        assertTrue(blockedResult is SosSubmissionResult.Failed)

        // 2. Enable explicit Local Demo provisioning (uses real Ed25519 key import + HPKE X25519 key)
        val enabledOutcome = provisioner.provisionDemoTrust()
        assertTrue(enabledOutcome is SecurityOutcome.Success)
        val provisioned = (enabledOutcome as SecurityOutcome.Success).value
        assertEquals(TrustConfigurationMode.LOCAL_DEMO_GENERATED, provisioned.trustStatus.mode)
        assertEquals(KeyProvisioningOrigin.DEBUG_TEST_ONLY, provisioned.trustStatus.activeOrigin)
        assertTrue(provisioned.trustStatus.localGatewayDecryptionReady)

        // 3. Seal real SOS -> wire parse -> DTN ingress -> Gateway decryption + signed attestation
        val draft = SosDraft(
            messageId = "demo-e2e-sos-1",
            category = EmergencyCategory.FIRE,
            description = "Demo provisioning real crypto E2E",
            creationTimeMillis = nowMillis,
            location = SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.9716,
                longitude = 77.5946,
                accuracyMeters = 6.5,
                fixTimestampMillis = nowMillis,
            ),
            batteryLevelPercent = 77,
        )
        val queuedResult = sosGateway.submit(draft)
        assertTrue(queuedResult is SosSubmissionResult.QueuedOffline)
        val storedEntity = senderDb.envelopeDao().getEnvelopeById(draft.messageId)!!
        assertEquals(LocalDemoTrustProvisioner.DEMO_GATEWAY_RECIPIENT_KEY_ID.value, storedEntity.recipientKeyId)

        // Wire round-trip on relay receiver + verify via SecureDtnIngress, then independent Gateway decrypt + attest
        val parsed = Dec06BinaryWireEnvelopeCodec().parse(storedEntity.rawEnvelopeBytes)
        assertTrue(parsed is WireEnvelopeParseResult.Parsed)
        val validated = InboundEnvelopeValidator().validateAndBuild(
            parsed = (parsed as WireEnvelopeParseResult.Parsed).envelope,
            rawEnvelopeBytes = storedEntity.rawEnvelopeBytes,
        )
        assertTrue(validated is InboundValidationResult.Valid)
        val valid = (validated as InboundValidationResult.Valid).validated
        val relayCoordinator = SecurityVerificationCoordinator(
            signatureVerifier = signatureVerifier,
            senderTrustEvaluator = DefaultSenderTrustEvaluator(
                credentialValidator = AuthoritySignedResponderCredentialValidator(
                    trustAnchorProvider = trustAnchor,
                    signatureVerifier = signatureVerifier,
                ),
            ),
            replayDetector = DefaultReplayDetector(
                replayStore = FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(relayDb, relayDb.dedupDao())),
                currentTimeMillis = { nowMillis },
            ),
        )
        val ingress = SecureDtnIngress(relayDb, CoordinatorMeshIncomingSecurityPort(relayCoordinator))
        val ingressResult = ingress.processIncomingEnvelope(valid.dtnEnvelope, valid.verificationRequest)
        assertTrue(ingressResult is DtnIngressResult.Enqueued)

        val gatewayCoordinator = SecurityVerificationCoordinator(
            signatureVerifier = signatureVerifier,
            senderTrustEvaluator = DefaultSenderTrustEvaluator(
                credentialValidator = AuthoritySignedResponderCredentialValidator(
                    trustAnchorProvider = trustAnchor,
                    signatureVerifier = signatureVerifier,
                ),
            ),
            replayDetector = DefaultReplayDetector(
                replayStore = InMemoryReplayRecordStore(),
                currentTimeMillis = { nowMillis },
            ),
        )
        val gwService = DefaultGatewayIngestionSecurityService(
            decryptionPort = CoordinatorGatewayDecryptionPort(
                coordinator = gatewayCoordinator,
                hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
                payloadCipher = TinkAesGcmPayloadCipher(),
            ),
            attestationService = GatewayAttestationService(
                gatewayId = provisioned.gatewayId,
                gatewaySigningKeyHandle = provisioned.gatewayAttestationSigningHandle,
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                currentTimeMillis = { nowMillis },
            ),
        )
        val reqOutcome = DtnEnvelopeGatewayMapper.toDec03GatewayDecryptionRequest(
            envelope = DtnEnvelope.fromEntity(storedEntity),
            decryptionKey = provisioned.decryptionKeyHandle,
        )
        assertTrue(reqOutcome is SecurityOutcome.Success)
        val req = (reqOutcome as SecurityOutcome.Success).value
        val attestedResult = gwService.ingestDecryptAndAttest(req, wipePlaintextAfterAttestation = false)
        assertTrue(attestedResult.outcome is GatewayDecryptionOutcome.Decrypted)
        val decrypted = attestedResult.outcome as GatewayDecryptionOutcome.Decrypted
        val decodedJson = decrypted.use { String(it.toByteArray(), Charsets.UTF_8) }
        assertTrue(decodedJson.contains("Demo provisioning real crypto E2E"))

        val attestationOutcome = attestedResult.attestationOutcome as SecurityOutcome.Success
        val gwAttestPubKey = signingProvider.getSigningKeyDescriptor(provisioned.gatewayAttestationSigningHandle) as SecurityOutcome.Success
        val verifier = GatewayAttestationVerifier(
            signatureVerifier = signatureVerifier,
            authorizedGatewayKeyProvider = { id ->
                if (id == provisioned.gatewayId) gwAttestPubKey.value.publicKey else null
            },
        )
        assertTrue(verifier.verify(attestationOutcome.value) is SecurityOutcome.Success)

        // 4. Clearing demo trust returns cleanly to fail-closed
        assertTrue(provisioner.clearDemoTrust() is SecurityOutcome.Success)
        assertEquals(TrustConfigurationMode.PRODUCTION_FAIL_CLOSED, provisioner.currentTrustStatus().mode)
        val postClearSubmit = sosGateway.submit(draft.copy(messageId = "blocked-after-clear"))
        assertTrue(postClearSubmit is SosSubmissionResult.Failed)
    }

    @Test
    fun nonDebugBuildRefusesDemoTrustProvisioningAndSwitchableAnchor() = runBlocking {
        val nowMillis = System.currentTimeMillis()
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val releaseTrustAnchor = SwitchableAuthorityTrustAnchorProvider(isDebugBuild = false)
        val recipientStore = FileProvisionedRecipientKeyStore(
            trustDirectory = trustDir,
            isDebugBuild = false,
            currentTimeMillis = { nowMillis },
        )
        val importer = AuthoritySignedGatewayKeyImporter(
            trustAnchorProvider = releaseTrustAnchor,
            signatureVerifier = TinkEd25519SignatureVerifier(),
            recipientKeyStore = recipientStore,
            isDebugBuild = false,
            currentTimeMillis = { nowMillis },
        )
        val provisioner = LocalDemoTrustProvisioner(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            hpkeKeyManager = hpkeManager,
            recipientKeyStore = recipientStore,
            trustAnchorProvider = releaseTrustAnchor,
            gatewayKeyImporter = importer,
            isDebugBuild = false,
            currentTimeMillis = { nowMillis },
        )

        val result = provisioner.provisionDemoTrust()
        assertTrue(result is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.UNSUPPORTED_OPERATION, (result as SecurityOutcome.Failure).failure.code)

        val anchorRes = releaseTrustAnchor.setDemoAuthorityAnchor(
            ProvisionedAuthorityTrustAnchor(
                authorityKeyId = "demo-id",
                authorityPublicKeyBytes = ByteArray(32) { 1 },
                origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
            ),
        )
        assertTrue(anchorRes is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.UNSUPPORTED_OPERATION, (anchorRes as SecurityOutcome.Failure).failure.code)
        assertNull(releaseTrustAnchor.resolveAuthorityPublicKey(com.resqnet.app.security.key.KeyId("demo-id")))
    }

    @Test
    fun demoProvisioningRefusesWhenProductionKeyAlreadyProvisioned() = runBlocking {
        val nowMillis = System.currentTimeMillis()
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val trustAnchor = SwitchableAuthorityTrustAnchorProvider(isDebugBuild = true)
        val recipientStore = FileProvisionedRecipientKeyStore(
            trustDirectory = trustDir,
            isDebugBuild = true,
            currentTimeMillis = { nowMillis },
        )
        val prodKeyPair = TinkHpkeSupport.generateRecipientKeyPair()
        assertTrue(
            recipientStore.upsertRecord(
                PersistedRecipientKeyRecord(
                    keyId = "prod-agency-gw-v1",
                    recipientPublicKeyBytes = prodKeyPair.rawPublicKeyBytes,
                    origin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
                    keyEpoch = 1,
                    issuedAtMillis = nowMillis - 1000L,
                    expiresAtMillis = nowMillis + 86_400_000L,
                ),
            ) is SecurityOutcome.Success,
        )

        val importer = AuthoritySignedGatewayKeyImporter(
            trustAnchorProvider = trustAnchor,
            signatureVerifier = TinkEd25519SignatureVerifier(),
            recipientKeyStore = recipientStore,
            isDebugBuild = true,
            currentTimeMillis = { nowMillis },
        )
        val provisioner = LocalDemoTrustProvisioner(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            hpkeKeyManager = hpkeManager,
            recipientKeyStore = recipientStore,
            trustAnchorProvider = trustAnchor,
            gatewayKeyImporter = importer,
            isDebugBuild = true,
            currentTimeMillis = { nowMillis },
        )

        assertEquals(TrustConfigurationMode.PRODUCTION_PROVISIONED, provisioner.currentTrustStatus().mode)
        val denied = provisioner.provisionDemoTrust()
        assertTrue(denied is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, (denied as SecurityOutcome.Failure).failure.code)
        assertEquals("prod-agency-gw-v1", provisioner.currentTrustStatus().activeRecipientKeyId)
    }

    @Test
    fun dtnResqnetApplicationDefaultColdBootRemainsFailClosedUntilExplicitlyToggled() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        app.startupRecoveryJob?.join()
        assertNotNull(app.localDemoTrustProvisioner)
        assertEquals(TrustConfigurationMode.PRODUCTION_FAIL_CLOSED, app.trustStatus.value.mode)

        // Swap KeyProtectionProvider to an in-memory AES provider only for Robolectric sandbox (no AndroidKeyStore daemon)
        // while still running real DtnResqnetApplication, Room DB, LocalDemoTrustProvisioner, and Tink Ed25519/HPKE crypto.
        val testProtection = InMemoryAesProtectionProvider()
        app.dtnInitializer = object : com.resqnet.app.DtnInitializer() {
            override fun createKeyProtectionProvider(context: Context): KeyProtectionProvider = testProtection

            override fun createSigningProvider(
                context: Context,
                keyProtectionProvider: KeyProtectionProvider,
            ): HybridEd25519SigningProvider = HybridEd25519SigningProvider(
                keyProtectionProvider = keyProtectionProvider,
                recordStore = FileSigningKeyRecordStore(
                    File(context.filesDir, FileSigningKeyRecordStore.DEFAULT_SUBDIRECTORY),
                ),
                apiLevelProvider = { 30 },
                keystoreBackendProvider = { null },
            )
        }
        app.onCreate()
        app.startupRecoveryJob?.join()

        val failFirst = app.sosSubmissionGateway!!.submit(
            SosDraft(
                messageId = "app-cold-boot-check",
                category = EmergencyCategory.OTHER,
                description = "Cold boot must fail closed",
                creationTimeMillis = System.currentTimeMillis(),
            ),
        )
        assertTrue(failFirst is SosSubmissionResult.Failed)
        assertEquals(SosDeliveryState.REJECTED_OR_FAILED, failFirst.deliveryState)

        try {
            val enableOutcome = app.enableLocalDemoTrustMode()
            assertTrue(enableOutcome is SecurityOutcome.Success)
            assertEquals(TrustConfigurationMode.LOCAL_DEMO_GENERATED, app.trustStatus.value.mode)

            val submitted = app.sosSubmissionGateway!!.submit(
                SosDraft(
                    messageId = "app-demo-optin-check",
                    category = EmergencyCategory.MEDICAL,
                    description = "Opt-in demo mode SOS",
                    creationTimeMillis = System.currentTimeMillis(),
                ),
            )
            assertTrue(submitted is SosSubmissionResult.QueuedOffline)
            assertNotNull(app.database!!.envelopeDao().getEnvelopeById("app-demo-optin-check"))
        } finally {
            app.clearLocalDemoTrustMode()
            app.meshTransportCoordinator?.stop()
            assertEquals(TrustConfigurationMode.PRODUCTION_FAIL_CLOSED, app.trustStatus.value.mode)
        }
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
