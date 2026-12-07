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
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.FileHpkeKeyRecordStore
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
import org.json.JSONObject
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
import java.util.Base64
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
    fun tearDown() = runBlocking {
        senderDb.close()
        relayDb.close()
        trustDir.deleteRecursively()
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        app.startupRecoveryJob?.join()
        app.meshTransportCoordinator?.stop()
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

    @Test
    fun twoDeviceSharedDemoBundleProvisioningEncryptDecryptAndRestartRestorationWorksEndToEnd() = runBlocking {
        var nowMillis = 1_700_000_100_000L
        val gatewayRoot = File(trustDir, "gateway_device").apply { mkdirs() }
        val senderRoot = File(trustDir, "sender_device").apply { mkdirs() }
        val gatewayProtection = InMemoryAesProtectionProvider()
        val senderProtection = InMemoryAesProtectionProvider()

        val gwDevice1 = buildPersistentDeviceStack(
            deviceRoot = gatewayRoot,
            keyProtection = gatewayProtection,
            nowProvider = { nowMillis },
        )
        val senderDevice1 = buildPersistentDeviceStack(
            deviceRoot = senderRoot,
            keyProtection = senderProtection,
            nowProvider = { nowMillis },
        )

        // Gateway exports shared bundle; Sender imports it and verifies signature via AuthoritySignedGatewayKeyImporter.
        val exportOutcome = gwDevice1.provisioner.exportSharedDemoKeyBundle()
        assertTrue(exportOutcome is SecurityOutcome.Success)
        val exported = (exportOutcome as SecurityOutcome.Success).value
        assertEquals(TrustConfigurationMode.LOCAL_DEMO_GENERATED, exported.trustStatus.mode)
        assertTrue(exported.trustStatus.localGatewayDecryptionReady)
        assertFalse(exported.encodedSharedPackage.contains("private", ignoreCase = true))
        val parsedJson = JSONObject(exported.encodedSharedPackage)
        assertEquals(SharedDemoKeyPackageCodec.FORMAT_ID_V1, parsedJson.getString("format"))
        assertEquals(1, parsedJson.getInt("version"))

        // Before import, Sender has no encryption key and cannot decrypt Gateway data.
        val senderInitial = senderDevice1.provisioner.currentTrustStatus()
        assertEquals(TrustConfigurationMode.PRODUCTION_FAIL_CLOSED, senderInitial.mode)
        assertFalse(senderInitial.localGatewayDecryptionReady)

        val importOutcome = senderDevice1.provisioner.importSharedDemoKeyBundle(exported.encodedSharedPackage)
        assertTrue(importOutcome is SecurityOutcome.Success)
        val imported = (importOutcome as SecurityOutcome.Success).value
        assertEquals(TrustConfigurationMode.LOCAL_DEMO_GENERATED, imported.trustStatus.mode)
        assertTrue(imported.trustStatus.isEncryptionProvisioned)
        // Crucial: Sender holds ONLY Gateway's public X25519 key, NOT its private key.
        assertFalse(imported.trustStatus.localGatewayDecryptionReady)
        assertEquals(LocalDemoTrustProvisioner.DEMO_GATEWAY_RECIPIENT_KEY_ID.value, imported.importedRecord.keyId)

        // Sender creates and seals SOS #1 for Gateway's public key -> Gateway decrypts & attests.
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { nowMillis })
        val sosGateway1 = buildSosGateway(senderDevice1, senderQueue)
        val sos1 = SosDraft(
            messageId = "two-device-sos-1",
            category = EmergencyCategory.MEDICAL,
            description = "Two-device shared provisioning SOS before restart",
            creationTimeMillis = nowMillis,
            location = SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.9716,
                longitude = 77.5946,
                accuracyMeters = 8.0,
                fixTimestampMillis = nowMillis,
            ),
            batteryLevelPercent = 84,
        )
        assertTrue(sosGateway1.submit(sos1) is SosSubmissionResult.QueuedOffline)
        val storedSos1 = senderDb.envelopeDao().getEnvelopeById(sos1.messageId)!!
        val decrypted1 = decryptOnGateway(gwDevice1, DtnEnvelope.fromEntity(storedSos1), nowMillis)
        assertTrue(decrypted1.contains("Two-device shared provisioning SOS before restart"))

        // Simulate FULL APP RESTART on BOTH devices (fresh provisioner/store/anchor instances backed by disk).
        val gwDevice2 = buildPersistentDeviceStack(
            deviceRoot = gatewayRoot,
            keyProtection = gatewayProtection,
            nowProvider = { nowMillis },
        )
        val senderDevice2 = buildPersistentDeviceStack(
            deviceRoot = senderRoot,
            keyProtection = senderProtection,
            nowProvider = { nowMillis },
        )

        val gwSyncRestore = gwDevice2.provisioner.restoreDemoAnchorSynchronouslyOnStartup()
        assertTrue(gwSyncRestore is SecurityOutcome.Success && gwSyncRestore.value)
        val gwRestoredStatus = (gwDevice2.provisioner.restorePersistedDemoTrust() as SecurityOutcome.Success).value
        assertEquals(TrustConfigurationMode.LOCAL_DEMO_GENERATED, gwRestoredStatus.mode)
        assertTrue(gwRestoredStatus.localGatewayDecryptionReady)

        val senderSyncRestore = senderDevice2.provisioner.restoreDemoAnchorSynchronouslyOnStartup()
        assertTrue(senderSyncRestore is SecurityOutcome.Success && senderSyncRestore.value)
        val senderRestoredStatus = (senderDevice2.provisioner.restorePersistedDemoTrust() as SecurityOutcome.Success).value
        assertEquals(TrustConfigurationMode.LOCAL_DEMO_GENERATED, senderRestoredStatus.mode)
        assertTrue(senderRestoredStatus.isEncryptionProvisioned)
        assertFalse(senderRestoredStatus.localGatewayDecryptionReady)

        // After restart on BOTH devices, Sender seals SOS #2 -> restarted Gateway decrypts cleanly!
        val sosGateway2 = buildSosGateway(senderDevice2, senderQueue)
        val sos2 = SosDraft(
            messageId = "two-device-sos-2-after-restart",
            category = EmergencyCategory.FIRE,
            description = "Post-restart encrypted SOS verified across devices",
            creationTimeMillis = nowMillis + 1_000L,
            location = SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.9720,
                longitude = 77.5950,
                accuracyMeters = 5.0,
                fixTimestampMillis = nowMillis + 1_000L,
            ),
            batteryLevelPercent = 80,
        )
        assertTrue(sosGateway2.submit(sos2) is SosSubmissionResult.QueuedOffline)
        val storedSos2 = senderDb.envelopeDao().getEnvelopeById(sos2.messageId)!!
        val decrypted2 = decryptOnGateway(gwDevice2, DtnEnvelope.fromEntity(storedSos2), nowMillis + 1_000L)
        assertTrue(decrypted2.contains("Post-restart encrypted SOS verified across devices"))
    }

    @Test
    fun importSharedDemoBundleRejectsTamperedWrongKeyExpiredAndPersistenceFailureAtomically() = runBlocking {
        var nowMillis = 1_700_000_200_000L
        val gatewayRoot1 = File(trustDir, "gw_valid_1").apply { mkdirs() }
        val gatewayRoot2 = File(trustDir, "gw_rogue_2").apply { mkdirs() }
        val senderRoot = File(trustDir, "sender_atomic").apply { mkdirs() }

        val gw1 = buildPersistentDeviceStack(gatewayRoot1, InMemoryAesProtectionProvider()) { nowMillis }
        val gw2 = buildPersistentDeviceStack(gatewayRoot2, InMemoryAesProtectionProvider()) { nowMillis }
        val validExport1 = (gw1.provisioner.exportSharedDemoKeyBundle() as SecurityOutcome.Success).value
        val validExport2 = (gw2.provisioner.exportSharedDemoKeyBundle() as SecurityOutcome.Success).value

        // Fail when anchorStore.save rejects -> verifies BOTH memory anchor and recipientKeyStore roll back atomically.
        var failAnchorSave = false
        val flakeyAnchorStore = object : DemoAuthorityAnchorStore {
            private val delegate = FileDemoAuthorityAnchorStore(File(senderRoot, "trust"), isDebugBuild = true)
            override fun load() = delegate.load()
            override fun save(anchor: ProvisionedAuthorityTrustAnchor): SecurityOutcome<Unit> =
                if (failAnchorSave) {
                    SecurityOutcome.Failure(
                        com.resqnet.app.security.failure.KeyManagementFailure(
                            code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                            safeMessage = "Simulated anchor disk failure",
                            keyRole = KeyRole.SIGNING,
                        ),
                    )
                } else {
                    delegate.save(anchor)
                }

            override fun clear() = delegate.clear()
        }
        val senderWithFlakeyAnchor = buildPersistentDeviceStack(
            deviceRoot = senderRoot,
            keyProtection = InMemoryAesProtectionProvider(),
            anchorStoreOverride = flakeyAnchorStore,
        ) { nowMillis }

        // First import validExport1 cleanly.
        assertTrue(senderWithFlakeyAnchor.provisioner.importSharedDemoKeyBundle(validExport1.encodedSharedPackage) is SecurityOutcome.Success)
        val baselineAnchor = senderWithFlakeyAnchor.trustAnchor.currentDemoAnchorSnapshot()
        val baselineStoreState = (senderWithFlakeyAnchor.recipientStore.readState() as SecurityOutcome.Success).value

        // 1. Tampered signature inside signed_gateway_key_bundle_b64
        val pkg1 = (SharedDemoKeyPackageCodec.decode(validExport2.encodedSharedPackage) as SecurityOutcome.Success).value
        val corruptedBundleBytes = pkg1.signedGatewayKeyBundleBytes().also { bytes ->
            bytes[bytes.size - 1] = (bytes[bytes.size - 1].toInt() xor 0xFF).toByte()
        }
        val tamperedSigJson = JSONObject(validExport2.encodedSharedPackage).apply {
            put("signed_gateway_key_bundle_b64", Base64.getEncoder().encodeToString(corruptedBundleBytes))
        }.toString()
        val badSigRes = senderWithFlakeyAnchor.provisioner.importSharedDemoKeyBundle(tamperedSigJson)
        assertTrue(badSigRes is SecurityOutcome.Failure)
        assertEquals(baselineAnchor, senderWithFlakeyAnchor.trustAnchor.currentDemoAnchorSnapshot())
        assertEquals(baselineStoreState, (senderWithFlakeyAnchor.recipientStore.readState() as SecurityOutcome.Success).value)

        // 2. Wrong authority public key mismatch against signature
        val roguePubB64 = JSONObject(validExport2.encodedSharedPackage).getString("authority_public_key_b64")
        val mismatchedKeyJson = JSONObject(validExport1.encodedSharedPackage).apply {
            put("authority_public_key_b64", roguePubB64)
        }.toString()
        assertTrue(senderWithFlakeyAnchor.provisioner.importSharedDemoKeyBundle(mismatchedKeyJson) is SecurityOutcome.Failure)
        assertEquals(baselineAnchor, senderWithFlakeyAnchor.trustAnchor.currentDemoAnchorSnapshot())

        // 3. Invalid format / PROVISIONED_PRODUCTION origin spoofing
        val wrongFormatJson = JSONObject(validExport2.encodedSharedPackage).apply {
            put("format", "RESQNET-DEMO-PROVISION-V99")
        }.toString()
        assertTrue(senderWithFlakeyAnchor.provisioner.importSharedDemoKeyBundle(wrongFormatJson) is SecurityOutcome.Failure)
        val prodSpoofJson = JSONObject(validExport2.encodedSharedPackage).apply {
            put("origin", KeyProvisioningOrigin.PROVISIONED_PRODUCTION.name)
        }.toString()
        assertTrue(senderWithFlakeyAnchor.provisioner.importSharedDemoKeyBundle(prodSpoofJson) is SecurityOutcome.Failure)

        // 4. Expired bundle rejected (advance issuer clock back 45 days so 30-day bundle expired 15 days ago)
        val gwExpiredClock = buildPersistentDeviceStack(
            deviceRoot = File(trustDir, "gw_expired").apply { mkdirs() },
            keyProtection = InMemoryAesProtectionProvider(),
        ) { nowMillis - (45L * 24L * 60L * 60L * 1_000L) }
        val expiredExport = (gwExpiredClock.provisioner.exportSharedDemoKeyBundle() as SecurityOutcome.Success).value
        val expiredRes = senderWithFlakeyAnchor.provisioner.importSharedDemoKeyBundle(expiredExport.encodedSharedPackage)
        assertTrue(expiredRes is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.CREDENTIAL_EXPIRED, (expiredRes as SecurityOutcome.Failure).failure.code)
        assertEquals(baselineAnchor, senderWithFlakeyAnchor.trustAnchor.currentDemoAnchorSnapshot())

        // 5. Persistence failure in DemoAuthorityAnchorStore rolls back BOTH trust anchor and recipient store atomically!
        failAnchorSave = true
        val diskFailRes = senderWithFlakeyAnchor.provisioner.importSharedDemoKeyBundle(validExport2.encodedSharedPackage)
        assertTrue(diskFailRes is SecurityOutcome.Failure)
        assertEquals(baselineAnchor, senderWithFlakeyAnchor.trustAnchor.currentDemoAnchorSnapshot())
        assertEquals(baselineStoreState, (senderWithFlakeyAnchor.recipientStore.readState() as SecurityOutcome.Success).value)
    }

    @Test
    fun corruptedDemoAuthorityAnchorChecksumFailsClosedOnLoadAndStartup() = runBlocking {
        val anchorRoot = File(trustDir, "corrupt_anchor").apply { mkdirs() }
        val dev = buildPersistentDeviceStack(anchorRoot, InMemoryAesProtectionProvider()) { 1_700_000_300_000L }
        assertTrue(dev.provisioner.exportSharedDemoKeyBundle() is SecurityOutcome.Success)

        val anchorFile = File(File(anchorRoot, "trust"), FileDemoAuthorityAnchorStore.STORE_FILENAME)
        assertTrue(anchorFile.exists())
        val raw = anchorFile.readBytes()
        raw[raw.size - 1] = (raw[raw.size - 1].toInt() xor 0x5A).toByte()
        anchorFile.writeBytes(raw)

        val restarted = buildPersistentDeviceStack(anchorRoot, InMemoryAesProtectionProvider()) { 1_700_000_300_000L }
        val syncLoad = restarted.provisioner.restoreDemoAnchorSynchronouslyOnStartup()
        assertTrue(syncLoad is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
            (syncLoad as SecurityOutcome.Failure).failure.code,
        )
        assertFalse(restarted.trustAnchor.hasDemoAuthorityAnchor())
    }

    @Test
    fun releaseBuildRejectsSharedExportImportAndAnchorPersistenceAndProductionKeysNeverOverwrite() = runBlocking {
        val nowMillis = 1_700_000_400_000L
        val debugGw = buildPersistentDeviceStack(
            deviceRoot = File(trustDir, "debug_gw").apply { mkdirs() },
            keyProtection = InMemoryAesProtectionProvider(),
            isDebugBuild = true,
        ) { nowMillis }
        val exported = (debugGw.provisioner.exportSharedDemoKeyBundle() as SecurityOutcome.Success).value

        val releaseRoot = File(trustDir, "release_dev").apply { mkdirs() }
        val releaseDev = buildPersistentDeviceStack(
            deviceRoot = releaseRoot,
            keyProtection = InMemoryAesProtectionProvider(),
            isDebugBuild = false,
        ) { nowMillis }
        assertTrue(releaseDev.provisioner.exportSharedDemoKeyBundle() is SecurityOutcome.Failure)
        assertTrue(releaseDev.provisioner.importSharedDemoKeyBundle(exported.encodedSharedPackage) is SecurityOutcome.Failure)
        assertEquals(TrustConfigurationMode.PRODUCTION_FAIL_CLOSED, releaseDev.provisioner.currentTrustStatus().mode)

        // Pre-provisioned production key refuses shared demo import too
        val prodRoot = File(trustDir, "prod_dev").apply { mkdirs() }
        val prodDev = buildPersistentDeviceStack(
            deviceRoot = prodRoot,
            keyProtection = InMemoryAesProtectionProvider(),
            isDebugBuild = true,
        ) { nowMillis }
        val prodPair = TinkHpkeSupport.generateRecipientKeyPair()
        assertTrue(
            prodDev.recipientStore.upsertRecord(
                PersistedRecipientKeyRecord(
                    keyId = "prod-agency-gw-v1",
                    recipientPublicKeyBytes = prodPair.rawPublicKeyBytes,
                    origin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
                    keyEpoch = 1,
                    issuedAtMillis = nowMillis - 1_000L,
                    expiresAtMillis = nowMillis + 86_400_000L,
                ),
            ) is SecurityOutcome.Success,
        )
        val blockedImport = prodDev.provisioner.importSharedDemoKeyBundle(exported.encodedSharedPackage)
        assertTrue(blockedImport is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, (blockedImport as SecurityOutcome.Failure).failure.code)
        assertEquals("prod-agency-gw-v1", prodDev.provisioner.currentTrustStatus().activeRecipientKeyId)
    }

    private data class PersistentDeviceStack(
        val signingProvider: HybridEd25519SigningProvider,
        val hpkeManager: KeystoreProtectedHpkeRecipientKeyManager,
        val trustAnchor: SwitchableAuthorityTrustAnchorProvider,
        val recipientStore: FileProvisionedRecipientKeyStore,
        val anchorStore: DemoAuthorityAnchorStore,
        val importer: AuthoritySignedGatewayKeyImporter,
        val provisioner: LocalDemoTrustProvisioner,
        val signatureVerifier: TinkEd25519SignatureVerifier,
    )

    private fun buildPersistentDeviceStack(
        deviceRoot: File,
        keyProtection: KeyProtectionProvider,
        isDebugBuild: Boolean = true,
        anchorStoreOverride: DemoAuthorityAnchorStore? = null,
        nowProvider: () -> Long,
    ): PersistentDeviceStack {
        val trustDirectory = File(deviceRoot, "trust").apply { mkdirs() }
        val signingDir = File(deviceRoot, "signing").apply { mkdirs() }
        val hpkeDir = File(deviceRoot, "hpke").apply { mkdirs() }
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = FileSigningKeyRecordStore(signingDir),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
            keyProtectionProvider = keyProtection,
            recordStore = FileHpkeKeyRecordStore(hpkeDir),
        )
        val trustAnchor = SwitchableAuthorityTrustAnchorProvider(isDebugBuild = isDebugBuild)
        val recipientStore = FileProvisionedRecipientKeyStore(
            trustDirectory = trustDirectory,
            isDebugBuild = isDebugBuild,
            currentTimeMillis = nowProvider,
        )
        val signatureVerifier = TinkEd25519SignatureVerifier()
        val importer = AuthoritySignedGatewayKeyImporter(
            trustAnchorProvider = trustAnchor,
            signatureVerifier = signatureVerifier,
            recipientKeyStore = recipientStore,
            isDebugBuild = isDebugBuild,
            currentTimeMillis = nowProvider,
        )
        val anchorStore = anchorStoreOverride ?: FileDemoAuthorityAnchorStore(
            trustDirectory = trustDirectory,
            isDebugBuild = isDebugBuild,
        )
        val provisioner = LocalDemoTrustProvisioner(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            hpkeKeyManager = hpkeManager,
            recipientKeyStore = recipientStore,
            trustAnchorProvider = trustAnchor,
            gatewayKeyImporter = importer,
            anchorStore = anchorStore,
            isDebugBuild = isDebugBuild,
            currentTimeMillis = nowProvider,
        )
        return PersistentDeviceStack(
            signingProvider = signingProvider,
            hpkeManager = hpkeManager,
            trustAnchor = trustAnchor,
            recipientStore = recipientStore,
            anchorStore = anchorStore,
            importer = importer,
            provisioner = provisioner,
            signatureVerifier = signatureVerifier,
        )
    }

    private fun buildSosGateway(
        senderStack: PersistentDeviceStack,
        senderQueue: DtnQueueManager,
    ): DtnSecureSosSubmissionGateway = DtnSecureSosSubmissionGateway(
        sealer = OutboundSosSecuritySealer(
            signingKeyManager = senderStack.signingProvider,
            messageSigner = senderStack.signingProvider,
            encryptionKeyProvider = senderStack.recipientStore,
            dekGenerator = SecureRandomDekGenerator(),
            payloadCipher = TinkAesGcmPayloadCipher(),
            hpkeDekCipher = TinkHpkeDekCipher(senderStack.hpkeManager),
        ),
        dtnQueueManager = senderQueue,
        wireCodec = Dec06BinaryWireEnvelopeCodec(),
        ioDispatcher = Dispatchers.Unconfined,
    )

    private suspend fun decryptOnGateway(
        gwStack: PersistentDeviceStack,
        envelope: DtnEnvelope,
        nowMillis: Long,
    ): String {
        val gatewayCoordinator = SecurityVerificationCoordinator(
            signatureVerifier = gwStack.signatureVerifier,
            senderTrustEvaluator = DefaultSenderTrustEvaluator(
                credentialValidator = AuthoritySignedResponderCredentialValidator(
                    trustAnchorProvider = gwStack.trustAnchor,
                    signatureVerifier = gwStack.signatureVerifier,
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
                hpkeDekCipher = TinkHpkeDekCipher(gwStack.hpkeManager),
                payloadCipher = TinkAesGcmPayloadCipher(),
            ),
            attestationService = GatewayAttestationService(
                gatewayId = LocalDemoTrustProvisioner.DEMO_GATEWAY_ID,
                gatewaySigningKeyHandle = LocalDemoTrustProvisioner.DEMO_GATEWAY_ATTESTATION_HANDLE,
                signingKeyManager = gwStack.signingProvider,
                messageSigner = gwStack.signingProvider,
                currentTimeMillis = { nowMillis },
            ),
        )
        val req = (
            DtnEnvelopeGatewayMapper.toDec03GatewayDecryptionRequest(
                envelope = envelope,
                decryptionKey = LocalDemoTrustProvisioner.DEMO_GATEWAY_HPKE_HANDLE,
            ) as SecurityOutcome.Success
            ).value
        val result = gwService.ingestDecryptAndAttest(req, wipePlaintextAfterAttestation = false)
        assertTrue(result.outcome is GatewayDecryptionOutcome.Decrypted)
        val decrypted = result.outcome as GatewayDecryptionOutcome.Decrypted
        val jsonText = decrypted.use { String(it.toByteArray(), Charsets.UTF_8) }
        val attestOutcome = result.attestationOutcome as SecurityOutcome.Success
        val attestPub = (gwStack.signingProvider.getSigningKeyDescriptor(
            LocalDemoTrustProvisioner.DEMO_GATEWAY_ATTESTATION_HANDLE,
        ) as SecurityOutcome.Success).value.publicKey
        val verifier = GatewayAttestationVerifier(
            signatureVerifier = gwStack.signatureVerifier,
            authorizedGatewayKeyProvider = { id ->
                if (id == LocalDemoTrustProvisioner.DEMO_GATEWAY_ID) attestPub else null
            },
        )
        assertTrue(verifier.verify(attestOutcome.value) is SecurityOutcome.Success)
        return jsonText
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
