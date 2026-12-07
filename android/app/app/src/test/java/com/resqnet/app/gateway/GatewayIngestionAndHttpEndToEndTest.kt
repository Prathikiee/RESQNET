package com.resqnet.app.gateway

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
import com.resqnet.app.dtn.db.DtnDatabaseProvider
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.mesh.config.WifiDirectEndpointConfig
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.InboundEnvelopeValidator
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.ingress.TransportFrameReassembler
import com.resqnet.app.mesh.wifidirect.WifiDirectSocketReceiver
import com.resqnet.app.mesh.wifidirect.WifiDirectSocketSender
import com.resqnet.app.mesh.wifidirect.WifiDirectTransferResult
import com.resqnet.app.security.config.AuthoritySignedGatewayKeyImporter
import com.resqnet.app.security.config.FileDemoAuthorityAnchorStore
import com.resqnet.app.security.config.FileProvisionedRecipientKeyStore
import com.resqnet.app.security.config.LocalDemoTrustProvisioner
import com.resqnet.app.security.config.SharedDemoKeyPackageCodec
import com.resqnet.app.security.config.SwitchableAuthorityTrustAnchorProvider
import com.resqnet.app.security.config.TrustConfigurationMode
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.CoordinatorGatewayDecryptionPort
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.DefaultGatewayIngestionSecurityService
import com.resqnet.app.security.integration.DtnSecureSosSubmissionGateway
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.integration.GatewayAttestationService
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
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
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
import java.net.HttpURLConnection
import java.net.InetAddress
import java.net.URL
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
class GatewayIngestionAndHttpEndToEndTest {

    private lateinit var context: Context
    private lateinit var trustDir: File
    private lateinit var senderDb: DtnDatabase
    private lateinit var relayDb: DtnDatabase
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        trustDir = Files.createTempDirectory("resqnet_gateway_e2e_test").toFile()
        senderDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        relayDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }

    @After
    fun tearDown() = runBlocking {
        scope.cancel()
        senderDb.close()
        relayDb.close()
        trustDir.deleteRecursively()
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        app.startupRecoveryJob?.join()
        app.stopLocalGatewayServer()
        app.setConfiguredRemoteGatewayUrl(null)
        app.clearLocalDemoTrustMode()
        app.meshTransportCoordinator?.stop()
        DtnDatabaseProvider.resetForTesting()
    }

    @Test
    fun endToEndSosSealMeshTransferHttpUploadGatewayDecryptAndDashboardApiWorksAndHandlesIdempotencyAndTampering() =
        runBlocking {
            val now = System.currentTimeMillis()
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
                currentTimeMillis = { now },
            )
            val signatureVerifier = TinkEd25519SignatureVerifier()
            val importer = AuthoritySignedGatewayKeyImporter(
                trustAnchorProvider = trustAnchor,
                signatureVerifier = signatureVerifier,
                recipientKeyStore = recipientStore,
                isDebugBuild = true,
                currentTimeMillis = { now },
            )
            val provisioner = LocalDemoTrustProvisioner(
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                hpkeKeyManager = hpkeManager,
                recipientKeyStore = recipientStore,
                trustAnchorProvider = trustAnchor,
                gatewayKeyImporter = importer,
                isDebugBuild = true,
                currentTimeMillis = { now },
            )
            val provisioned = (provisioner.provisionDemoTrust() as SecurityOutcome.Success).value

            // 1. Citizen device seals SOS & queues into DTN
            val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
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
            val draft = SosDraft(
                messageId = "e2e-sos-001",
                category = EmergencyCategory.MEDICAL,
                description = "Two injured near north bridge",
                creationTimeMillis = now,
                location = SosLocation(
                    status = LocationStatus.AVAILABLE,
                    latitude = 12.9716,
                    longitude = 77.5946,
                    accuracyMeters = 8.0,
                    fixTimestampMillis = now,
                ),
                batteryLevelPercent = 64,
            )
            assertTrue(sosGateway.submit(draft) is SosSubmissionResult.QueuedOffline)

            // 2. Mesh relay transfer over Wi-Fi Direct loopback socket to Relay DTN DB
            val relayQueue = DtnQueueManager(relayDb, currentTimeMillis = { now })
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
                    currentTimeMillis = { now },
                ),
            )
            val relayBridge = MeshToDtnIngressBridge(
                secureDtnIngress = SecureDtnIngress(relayDb, CoordinatorMeshIncomingSecurityPort(relayCoordinator)),
                wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(),
                frameReassembler = TransportFrameReassembler(),
                validator = InboundEnvelopeValidator(),
            )
            val wfdConfig = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 512)
            val relayReceiver = WifiDirectSocketReceiver(
                ingressBridge = relayBridge,
                coroutineScope = scope,
                config = wfdConfig,
                bindAddress = InetAddress.getLoopbackAddress(),
            )
            val startedWfd = relayReceiver.start(
                object : WifiDirectSocketReceiver.Listener {
                    override fun onReceiverStarted(boundPort: Int) = Unit
                    override fun onReceiverFailed(cause: Exception) = Unit
                    override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
                },
            ) as WifiDirectSocketReceiver.StartResult.Started
            val senderWfd = WifiDirectSocketSender(senderQueue, wfdConfig)
            try {
                val transferRes = senderWfd.flushPendingToEndpoint(
                    host = InetAddress.getLoopbackAddress(),
                    port = startedWfd.boundPort,
                ) as WifiDirectTransferResult.Completed
                assertEquals(1, transferRes.succeededCount)
            } finally {
                relayReceiver.stop()
            }

            // 3. Start Embedded Gateway HTTP Server backed by real Gateway decryption service
            val gwRepo = GatewayIncidentRepository(
                gatewayId = provisioned.gatewayId,
                currentTimeMillis = { now },
            )
            val gwSecurityCoordinator = SecurityVerificationCoordinator(
                signatureVerifier = signatureVerifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(
                    credentialValidator = AuthoritySignedResponderCredentialValidator(
                        trustAnchorProvider = trustAnchor,
                        signatureVerifier = signatureVerifier,
                    ),
                ),
                replayDetector = DefaultReplayDetector(
                    replayStore = InMemoryReplayRecordStore(),
                    currentTimeMillis = { now },
                ),
            )
            val gwSecurityService = DefaultGatewayIngestionSecurityService(
                decryptionPort = CoordinatorGatewayDecryptionPort(
                    coordinator = gwSecurityCoordinator,
                    hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
                    payloadCipher = TinkAesGcmPayloadCipher(),
                ),
                attestationService = GatewayAttestationService(
                    gatewayId = provisioned.gatewayId,
                    gatewaySigningKeyHandle = provisioned.gatewayAttestationSigningHandle,
                    signingKeyManager = signingProvider,
                    messageSigner = signingProvider,
                    currentTimeMillis = { now },
                ),
            )
            val processor = LocalGatewayIngestionProcessor(
                repository = gwRepo,
                securityServiceProvider = { gwSecurityService },
                decryptionKeyHandleProvider = { provisioned.decryptionKeyHandle },
                currentTimeMillis = { now },
            )
            val httpServer = LocalGatewayHttpServer(
                processor = processor,
                coroutineScope = scope,
                pendingQueueCountProvider = { 0 },
            )
            val port = httpServer.start(bindAddress = InetAddress.getLoopbackAddress(), port = 0)
            val baseUrl = "http://127.0.0.1:$port"

            try {
                // 4. GatewayUploadCoordinator uploads queued envelope from Relay DTN DB -> HTTP Gateway
                val uploadCoordinator = GatewayUploadCoordinator(
                    dtnTransportBridge = relayQueue,
                    httpClient = HttpGatewayClient(
                        gatewayId = provisioned.gatewayId,
                        currentTimeMillis = { now },
                    ),
                    localProcessor = processor,
                )
                val uploadReport = uploadCoordinator.flushPendingToHttpGateway(baseUrl)
                assertEquals(1, uploadReport.attemptedCount)
                assertEquals(1, uploadReport.deliveredCount)
                assertEquals(0, uploadReport.failedCount)
                assertEquals(
                    DtnDeliveryState.DELIVERED_TO_GATEWAY.name,
                    relayDb.envelopeDao().getEnvelopeById(draft.messageId)?.deliveryState,
                )

                // 5. Idempotent HTTP retry of identical bytes returns 200 OK duplicate=true, same ack, 1 incident
                val storedEntity = relayDb.envelopeDao().getEnvelopeById(draft.messageId)!!
                val storedEnvelope = com.resqnet.app.dtn.model.DtnEnvelope.fromEntity(storedEntity)
                val client = HttpGatewayClient(gatewayId = provisioned.gatewayId, currentTimeMillis = { now })
                val retryRes = client.uploadEnvelope(baseUrl, storedEnvelope) as GatewayIngestResult.Accepted
                assertEquals(200, retryRes.httpStatus)
                assertTrue(retryRes.ack.duplicate)
                assertEquals(GatewayDeliveryState.DELIVERED_TO_DASHBOARD, retryRes.ack.deliveryState)

                // 6. Conflicting payload with same message_id rejects with 409 Conflict (flip inside signature/payload region)
                val corruptedBytes = storedEnvelope.rawEnvelopeBytes.copyOf().also { bytes ->
                    bytes[bytes.size - 10] = (bytes[bytes.size - 10].toInt() xor 0xFF).toByte()
                }
                val conflictRes = client.uploadEnvelope(
                    baseUrl,
                    storedEnvelope.copy(rawEnvelopeBytes = corruptedBytes),
                )
                assertTrue(conflictRes is GatewayIngestResult.Rejected)
                assertEquals(409, (conflictRes as GatewayIngestResult.Rejected).httpStatus)

                // 7. Tampered signature on a fresh message_id rejects with 422 and NEVER marks delivered!
                assertTrue(sosGateway.submit(draft.copy(messageId = "tampered-sos-002")) is SosSubmissionResult.QueuedOffline)
                val tamperedEntity = senderDb.envelopeDao().getEnvelopeById("tampered-sos-002")!!
                val tamperedRaw = tamperedEntity.rawEnvelopeBytes.copyOf().also { bytes ->
                    // Flip byte inside ciphertext/signature region
                    bytes[bytes.size - 70] = (bytes[bytes.size - 70].toInt() xor 0x5A).toByte()
                }
                val tamperedReject = client.uploadEnvelope(
                    baseUrl,
                    com.resqnet.app.dtn.model.DtnEnvelope.fromEntity(tamperedEntity).copy(rawEnvelopeBytes = tamperedRaw),
                )
                assertTrue(tamperedReject is GatewayIngestResult.Rejected)
                assertTrue((tamperedReject as GatewayIngestResult.Rejected).httpStatus in listOf(400, 422))

                // 8. GET /api/v1/dashboard returns real verified SOS, delivery state, security metadata & audit events
                val dashboardJson = JSONObject(getHttpBody("$baseUrl/api/v1/dashboard"))
                val alerts = dashboardJson.getJSONArray("alerts")
                assertEquals(1, alerts.length())
                val alert = alerts.getJSONObject(0)
                assertEquals("e2e-sos-001", alert.getString("id"))
                assertEquals("Medical", alert.getString("type"))
                assertEquals("Critical", alert.getString("priority"))
                assertEquals("Two injured near north bridge", alert.getString("description"))
                assertEquals("DELIVERED_TO_DASHBOARD", alert.getString("deliveryState"))
                assertTrue(alert.getString("location").contains("12.9716"))

                val secMeta = alert.getJSONObject("securityMetadata")
                assertEquals("SIGNATURE_VERIFIED", secMeta.getString("signatureState"))
                assertEquals("SENDER_AUTHORIZED", secMeta.getString("senderAuthorizationState"))
                assertEquals("DECRYPTED_SUCCESS", secMeta.getString("payloadState"))
                assertEquals("CLEAR", secMeta.getString("replayState"))

                assertEquals("connected", dashboardJson.getString("securityFeedStatus"))
                assertEquals("Connected", dashboardJson.getJSONObject("gatewayStatus").getString("connectionState"))
                assertTrue(dashboardJson.getJSONArray("securityEvents").length() >= 3)

                // Check other contract endpoints
                assertEquals(1, JSONObject(getHttpBody("$baseUrl/api/v1/incidents")).getJSONArray("items").length())
                assertEquals("ONLINE", JSONObject(getHttpBody("$baseUrl/api/v1/gateways/status")).getJSONArray("items").getJSONObject(0).getString("connection_state"))
                assertTrue(JSONObject(getHttpBody("$baseUrl/api/v1/security-events")).getJSONArray("items").length() >= 3)
            } finally {
                httpServer.stop()
                assertFalse(httpServer.isRunning())
            }
        }

    @Test
    fun offlineOrRejectedUploadRollsBackDtnStateCleanlyWithoutFalseDelivery() = runBlocking {
        val now = System.currentTimeMillis()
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
            currentTimeMillis = { now },
        )
        val signatureVerifier = TinkEd25519SignatureVerifier()
        val importer = AuthoritySignedGatewayKeyImporter(
            trustAnchorProvider = trustAnchor,
            signatureVerifier = signatureVerifier,
            recipientKeyStore = recipientStore,
            isDebugBuild = true,
            currentTimeMillis = { now },
        )
        val provisioner = LocalDemoTrustProvisioner(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            hpkeKeyManager = hpkeManager,
            recipientKeyStore = recipientStore,
            trustAnchorProvider = trustAnchor,
            gatewayKeyImporter = importer,
            isDebugBuild = true,
            currentTimeMillis = { now },
        )
        assertTrue(provisioner.provisionDemoTrust() is SecurityOutcome.Success)

        val queue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        val sosGateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                encryptionKeyProvider = recipientStore,
                dekGenerator = SecureRandomDekGenerator(),
                payloadCipher = TinkAesGcmPayloadCipher(),
                hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
            ),
            dtnQueueManager = queue,
            wireCodec = Dec06BinaryWireEnvelopeCodec(),
            ioDispatcher = Dispatchers.Unconfined,
        )
        assertTrue(
            sosGateway.submit(
                SosDraft(
                    messageId = "offline-rollback-1",
                    category = EmergencyCategory.FLOOD,
                    description = "Rising water on highway",
                    creationTimeMillis = now,
                ),
            ) is SosSubmissionResult.QueuedOffline,
        )

        // Upload to unreachable closed localhost port
        val closedSocket = java.net.ServerSocket(0).also { it.close() }
        val uploadCoordinator = GatewayUploadCoordinator(
            dtnTransportBridge = queue,
            httpClient = HttpGatewayClient(connectTimeoutMillis = 1_000, readTimeoutMillis = 1_000),
        )
        val report = uploadCoordinator.flushPendingToHttpGateway("http://127.0.0.1:${closedSocket.localPort}")
        assertEquals(1, report.attemptedCount)
        assertEquals(0, report.deliveredCount)
        assertEquals(1, report.failedCount)

        val rolledBack = senderDb.envelopeDao().getEnvelopeById("offline-rollback-1")!!
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, rolledBack.deliveryState)
        assertEquals(1, rolledBack.retryCount)
        assertTrue((rolledBack.nextRetryTime ?: 0L) > now)
    }

    @Test
    fun dtnResqnetApplicationEmbeddedLocalGatewayProcessesDemoSosEndToEndOverHttp() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        app.startupRecoveryJob?.join()
        val testProtection = InMemoryAesProtectionProvider()
        app.dtnInitializer = object : DtnInitializer() {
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

        assertTrue(app.enableLocalDemoTrustMode() is SecurityOutcome.Success)
        assertEquals(TrustConfigurationMode.LOCAL_DEMO_GENERATED, app.trustStatus.value.mode)

        val port = app.startLocalGatewayServer(port = 0)
        assertNotNull(port)
        val baseUrl = "http://127.0.0.1:$port"

        // Enqueue an SOS on the device while configured remote URL points to local HTTP server
        app.setConfiguredRemoteGatewayUrl(baseUrl)
        val submitted = app.sosSubmissionGateway!!.submit(
            SosDraft(
                messageId = "app-http-gw-1",
                category = EmergencyCategory.FIRE,
                description = "Warehouse fire reported",
                creationTimeMillis = System.currentTimeMillis(),
            ),
        )
        assertTrue(submitted is SosSubmissionResult.QueuedOffline)

        val report = app.flushPendingToGateway()
        assertNotNull(report)
        // Either background auto-flush or explicit call delivered it cleanly -> incident is on dashboard API!
        val dash = JSONObject(getHttpBody("$baseUrl/api/v1/dashboard"))
        val alerts = dash.getJSONArray("alerts")
        assertEquals(1, alerts.length())
        assertEquals("app-http-gw-1", alerts.getJSONObject(0).getString("id"))
        assertEquals(
            DtnDeliveryState.DELIVERED_TO_GATEWAY.name,
            app.database!!.envelopeDao().getEnvelopeById("app-http-gw-1")?.deliveryState,
        )

        // Verify LAN debug bundle endpoint serves signed RESQNET-DEMO-PROVISION-V1 package when exported
        val bundleJson = getHttpBody("$baseUrl${LocalGatewayHttpServer.DEMO_GATEWAY_KEY_BUNDLE_PATH}")
        assertEquals(SharedDemoKeyPackageCodec.FORMAT_ID_V1, JSONObject(bundleJson).getString("format"))

        // Verify Application restart with the same protection provider restores LOCAL_DEMO_GENERATED and decryption readiness
        app.onCreate()
        app.startupRecoveryJob?.join()
        assertEquals(TrustConfigurationMode.LOCAL_DEMO_GENERATED, app.trustStatus.value.mode)
        assertTrue(app.trustStatus.value.localGatewayDecryptionReady)
        val restartedPort = app.startLocalGatewayServer(port = 0)
        assertNotNull(restartedPort)
        val restartedBaseUrl = "http://127.0.0.1:$restartedPort"

        // And another device fetching via HttpGatewayClient from restarted Gateway validates signature & imports cleanly
        val fetchedBundle = HttpGatewayClient().fetchSharedDemoKeyBundle(restartedBaseUrl)
        assertTrue(fetchedBundle is SecurityOutcome.Success)
        val senderDir = Files.createTempDirectory("resqnet_http_bundle_sender").toFile()
        try {
            val senderProtection = InMemoryAesProtectionProvider()
            val senderSigner = HybridEd25519SigningProvider(
                keyProtectionProvider = senderProtection,
                recordStore = InMemorySigningKeyRecordStore(),
                apiLevelProvider = { 30 },
                keystoreBackendProvider = { null },
            )
            val senderHpke = KeystoreProtectedHpkeRecipientKeyManager(senderProtection, InMemoryHpkeKeyRecordStore())
            val senderTrust = SwitchableAuthorityTrustAnchorProvider(isDebugBuild = true)
            val senderStore = FileProvisionedRecipientKeyStore(senderDir, isDebugBuild = true)
            val senderImporter = AuthoritySignedGatewayKeyImporter(
                trustAnchorProvider = senderTrust,
                signatureVerifier = TinkEd25519SignatureVerifier(),
                recipientKeyStore = senderStore,
                isDebugBuild = true,
            )
            val senderProvisioner = LocalDemoTrustProvisioner(
                signingKeyManager = senderSigner,
                messageSigner = senderSigner,
                hpkeKeyManager = senderHpke,
                recipientKeyStore = senderStore,
                trustAnchorProvider = senderTrust,
                gatewayKeyImporter = senderImporter,
                anchorStore = FileDemoAuthorityAnchorStore(senderDir, isDebugBuild = true),
                isDebugBuild = true,
            )
            val importOutcome = senderProvisioner.importSharedDemoKeyBundle(
                (fetchedBundle as SecurityOutcome.Success).value,
            )
            assertTrue(importOutcome is SecurityOutcome.Success)
            val importedStatus = (importOutcome as SecurityOutcome.Success).value.trustStatus
            assertTrue(importedStatus.isEncryptionProvisioned)
            assertFalse(importedStatus.localGatewayDecryptionReady)
        } finally {
            senderDir.deleteRecursively()
            app.stopLocalGatewayServer()
            app.clearLocalDemoTrustMode()
            app.meshTransportCoordinator?.stop()
        }
    }

    @Test
    fun httpGatewayReturns404ForDebugDemoBundleEndpointWhenProviderAbsent() = runBlocking {
        val repo = GatewayIncidentRepository()
        val processor = LocalGatewayIngestionProcessor(
            repository = repo,
            securityServiceProvider = { null },
            decryptionKeyHandleProvider = { null },
        )
        val server = LocalGatewayHttpServer(
            processor = processor,
            coroutineScope = scope,
            debugSharedDemoPackageProvider = null,
        )
        try {
            val port = server.start(port = 0)
            val conn = (URL("http://127.0.0.1:$port${LocalGatewayHttpServer.DEMO_GATEWAY_KEY_BUNDLE_PATH}")
                .openConnection() as HttpURLConnection).apply {
                requestMethod = "GET"
                connectTimeout = 5_000
                readTimeout = 5_000
            }
            val code = conn.useDisconnect { responseCode }
            assertEquals(404, code)
        } finally {
            server.stop()
        }
    }

    @Test
    fun gatewayPersistsIncidentsEventsAndDispatcherAckAcrossRestartsAndExposesTelemetry() = runBlocking {
        val now = 1_700_000_500_000L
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
            currentTimeMillis = { now },
        )
        val signatureVerifier = TinkEd25519SignatureVerifier()
        val importer = AuthoritySignedGatewayKeyImporter(
            trustAnchorProvider = trustAnchor,
            signatureVerifier = signatureVerifier,
            recipientKeyStore = recipientStore,
            isDebugBuild = true,
            currentTimeMillis = { now },
        )
        val provisioner = LocalDemoTrustProvisioner(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            hpkeKeyManager = hpkeManager,
            recipientKeyStore = recipientStore,
            trustAnchorProvider = trustAnchor,
            gatewayKeyImporter = importer,
            isDebugBuild = true,
            currentTimeMillis = { now },
        )
        val provisioned = (provisioner.provisionDemoTrust() as SecurityOutcome.Success).value

        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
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
        val draft = SosDraft(
            messageId = "persist-ack-sos-1",
            category = EmergencyCategory.FLOOD,
            description = "Bridge submerged near Sector 4",
            creationTimeMillis = now,
            location = SosLocation(LocationStatus.AVAILABLE, 12.9750, 77.5900, accuracyMeters = 7.0, fixTimestampMillis = now),
            batteryLevelPercent = 58,
        )
        assertTrue(sosGateway.submit(draft) is SosSubmissionResult.QueuedOffline)
        val telemetryBefore = senderQueue.getDeliveryTelemetry()
        assertEquals(1, telemetryBefore.queuedOfflineCount)
        assertEquals(1, telemetryBefore.totalEnvelopes)

        val stateFile = File(trustDir, "resqnet_gateway_state.json")
        val gwCoord = SecurityVerificationCoordinator(
            signatureVerifier = signatureVerifier,
            senderTrustEvaluator = DefaultSenderTrustEvaluator(
                credentialValidator = AuthoritySignedResponderCredentialValidator(
                    trustAnchorProvider = trustAnchor,
                    signatureVerifier = signatureVerifier,
                ),
            ),
            replayDetector = DefaultReplayDetector(
                replayStore = InMemoryReplayRecordStore(),
                currentTimeMillis = { now },
            ),
        )
        val gwSecurityService = DefaultGatewayIngestionSecurityService(
            decryptionPort = CoordinatorGatewayDecryptionPort(
                coordinator = gwCoord,
                hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
                payloadCipher = TinkAesGcmPayloadCipher(),
            ),
            attestationService = GatewayAttestationService(
                gatewayId = provisioned.gatewayId,
                gatewaySigningKeyHandle = provisioned.gatewayAttestationSigningHandle,
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                currentTimeMillis = { now },
            ),
        )
        val repo1 = GatewayIncidentRepository(
            gatewayId = provisioned.gatewayId,
            dtnTelemetryProvider = { telemetryBefore },
            trustStatusProvider = { provisioned.trustStatus },
            stateFile = stateFile,
            currentTimeMillis = { now },
        )
        val processor1 = LocalGatewayIngestionProcessor(
            repository = repo1,
            securityServiceProvider = { gwSecurityService },
            decryptionKeyHandleProvider = { provisioned.decryptionKeyHandle },
        )
        val server = LocalGatewayHttpServer(
            processor = processor1,
            coroutineScope = scope,
            pendingQueueCountProvider = { telemetryBefore.activePendingCount },
        )
        try {
            val port = server.start(port = 0)
            val baseUrl = "http://127.0.0.1:$port"
            val coordinator = GatewayUploadCoordinator(
                dtnTransportBridge = senderQueue,
                httpClient = HttpGatewayClient(gatewayId = provisioned.gatewayId, currentTimeMillis = { now }),
            )
            val batch = coordinator.flushPendingToHttpGateway(baseUrl)
            assertEquals(1, batch.deliveredCount)
            assertEquals(1, senderQueue.getDeliveryTelemetry().deliveredToGatewayCount)

            // Dispatcher acknowledges the SOS over HTTP POST /api/v1/incidents/{id}/acknowledge
            val ackConn = (URL("$baseUrl/api/v1/incidents/persist-ack-sos-1/acknowledge").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
            val ackJson = ackConn.useDisconnect {
                outputStream.use {
                    it.write("""{"dispatcher_id":"ops-lead-1","note":"Ambulance dispatched"}""".toByteArray(Charsets.UTF_8))
                }
                assertEquals(200, responseCode)
                JSONObject(String(inputStream.readBytes(), Charsets.UTF_8))
            }
            assertEquals("persist-ack-sos-1", ackJson.getString("message_id"))
            assertEquals("ops-lead-1", ackJson.getString("acknowledged_by"))
            assertFalse(ackJson.getBoolean("duplicate"))

            // Unknown incident returns 404 cleanly
            val missingConn = (URL("$baseUrl/api/v1/incidents/unknown-id/acknowledge").openConnection() as HttpURLConnection).apply {
                requestMethod = "POST"
                doOutput = true
                setRequestProperty("Content-Type", "application/json")
            }
            assertEquals(404, missingConn.useDisconnect { responseCode })

            // Dashboard JSON contains dtnTelemetry, trustSummary, dispatcher acknowledgement & security events
            val dashJson = JSONObject(getHttpBody("$baseUrl/api/v1/dashboard"))
            assertEquals(1, dashJson.getJSONObject("dtnTelemetry").getInt("queuedOffline"))
            assertTrue(dashJson.getJSONObject("trustSummary").getBoolean("localGatewayDecryptionReady"))
            val alert0 = dashJson.getJSONArray("alerts").getJSONObject(0)
            assertEquals("ops-lead-1", alert0.getString("acknowledgedBy"))
            assertEquals("Ambulance dispatched", alert0.getString("acknowledgementNote"))
        } finally {
            server.stop()
        }

        // Reload fresh GatewayIncidentRepository from disk -> incident, ack, & events restored cleanly
        assertTrue(stateFile.exists())
        val repoReloaded = GatewayIncidentRepository(
            gatewayId = provisioned.gatewayId,
            stateFile = stateFile,
            currentTimeMillis = { now },
        )
        assertEquals(1, repoReloaded.incidentsSnapshot().size)
        val restored = repoReloaded.incidentsSnapshot().first()
        assertEquals("persist-ack-sos-1", restored.messageId)
        assertEquals("ops-lead-1", restored.dispatcherAcknowledgedBy)
        assertEquals("Ambulance dispatched", restored.dispatcherNote)
        assertNotNull(repoReloaded.findAckByMessageId("persist-ack-sos-1"))
        assertTrue(repoReloaded.securityEventsSnapshot().size >= 2)

        // Tampered state file digest fails closed to empty repository
        val tampered = stateFile.readText().replace("Ambulance dispatched", "Tampered dispatch")
        stateFile.writeText(tampered)
        val repoTampered = GatewayIncidentRepository(
            gatewayId = provisioned.gatewayId,
            stateFile = stateFile,
            currentTimeMillis = { now },
        )
        assertEquals(0, repoTampered.incidentsSnapshot().size)
    }

    @Test
    fun gatewayClientEnforcesHttpsInReleaseModeAndAllowsLanHttpInDebugWithRuntimePrefsPersistence() = runBlocking {
        // Release policy (allowCleartextNonLoopback = false) blocks cleartext non-loopback LAN HTTP
        val releaseClient = HttpGatewayClient(allowCleartextNonLoopback = false)
        val blockedUrlRes = releaseClient.fetchSharedDemoKeyBundle("http://192.168.1.42:8080")
        assertTrue(blockedUrlRes is SecurityOutcome.Failure)
        assertNull(
            HttpGatewayClient.validateGatewayBaseUrl(
                rawBaseUrl = "http://192.168.1.42:8080",
                allowCleartextNonLoopback = false,
            ),
        )
        assertNotNull(
            HttpGatewayClient.validateGatewayBaseUrl(
                rawBaseUrl = "https://gateway.resqnet.example",
                allowCleartextNonLoopback = false,
            ),
        )
        assertNotNull(
            HttpGatewayClient.validateGatewayBaseUrl(
                rawBaseUrl = "http://127.0.0.1:8080",
                allowCleartextNonLoopback = false,
            ),
        )
        // Debug policy permits LAN HTTP and rejects embedded URL credentials
        assertNotNull(
            HttpGatewayClient.validateGatewayBaseUrl(
                rawBaseUrl = "http://192.168.1.42:8080",
                allowCleartextNonLoopback = true,
            ),
        )
        assertNull(
            HttpGatewayClient.validateGatewayBaseUrl(
                rawBaseUrl = "https://user:pass@gateway.resqnet.example",
                allowCleartextNonLoopback = true,
            ),
        )

        // Verify OPTIONS CORS + Private Network Access headers and runtime preference restoration
        val repo = GatewayIncidentRepository()
        val processor = LocalGatewayIngestionProcessor(
            repository = repo,
            securityServiceProvider = { null },
            decryptionKeyHandleProvider = { null },
        )
        val server = LocalGatewayHttpServer(processor = processor, coroutineScope = scope)
        try {
            val port = server.start(bindAddress = InetAddress.getByName("0.0.0.0"), port = 0)
            assertTrue(server.isLanExposed())
            val conn = (URL("http://127.0.0.1:$port/api/v1/dashboard").openConnection() as HttpURLConnection).apply {
                requestMethod = "OPTIONS"
                connectTimeout = 5_000
                readTimeout = 5_000
            }
            conn.useDisconnect {
                assertEquals(204, responseCode)
                assertEquals("*", getHeaderField("Access-Control-Allow-Origin"))
                assertEquals("true", getHeaderField("Access-Control-Allow-Private-Network"))
            }
        } finally {
            server.stop()
        }

        // Verify DtnResqnetApplication persists valid remote URL across restarts & auto-starts configured Gateway
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        app.startupRecoveryJob?.join()
        try {
            assertFalse(app.configureRemoteGatewayUrlChecked("https://bad:creds@example.com"))
            assertTrue(app.configureRemoteGatewayUrlChecked("http://192.168.1.99:8080"))
            val appPort = app.startLocalGatewayServer(bindAddress = InetAddress.getLoopbackAddress(), port = 18089)
            assertEquals(18089, appPort)
            assertTrue(app.discoverLocalGatewayUrls().contains("http://127.0.0.1:18089"))

            app.onCreate()
            app.startupRecoveryJob?.join()
            assertEquals("http://192.168.1.99:8080", app.getConfiguredRemoteGatewayUrl())
            assertTrue(app.localGatewayState.value.running)
            assertEquals(18089, app.localGatewayState.value.port)
        } finally {
            app.stopLocalGatewayServer()
            app.setConfiguredRemoteGatewayUrl(null)
            app.meshTransportCoordinator?.stop()
        }
    }

    private fun getHttpBody(url: String): String {
        val conn = (URL(url).openConnection() as HttpURLConnection).apply {
            requestMethod = "GET"
            connectTimeout = 5_000
            readTimeout = 5_000
        }
        return conn.useDisconnect {
            assertEquals(200, responseCode)
            String(inputStream.readBytes(), Charsets.UTF_8)
        }
    }

    private inline fun <T> HttpURLConnection.useDisconnect(block: HttpURLConnection.() -> T): T = try {
        block()
    } finally {
        disconnect()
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
