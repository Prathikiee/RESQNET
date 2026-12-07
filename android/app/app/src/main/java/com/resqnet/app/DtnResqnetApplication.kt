package com.resqnet.app

import android.app.Application
import android.content.Context
import android.util.Log
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosSubmissionGateway
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.db.DtnDatabaseProvider
import com.resqnet.app.dtn.db.DtnEnvelopeEntity
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.gateway.GatewayDtnQueueTelemetry
import com.resqnet.app.gateway.GatewayIncidentRepository
import com.resqnet.app.gateway.GatewayIngestAck
import com.resqnet.app.gateway.GatewayUploadBatchReport
import com.resqnet.app.gateway.GatewayUploadCoordinator
import com.resqnet.app.gateway.HttpGatewayClient
import com.resqnet.app.gateway.LocalGatewayHttpServer
import com.resqnet.app.gateway.LocalGatewayIngestionProcessor
import com.resqnet.app.mesh.BleMeshNodeHost
import com.resqnet.app.mesh.MeshTransportCoordinator
import com.resqnet.app.mesh.permissions.MeshPermissionPolicy
import com.resqnet.app.mesh.config.MeshProtocolConfig
import com.resqnet.app.mesh.config.WifiDirectEndpointConfig
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.InboundEnvelopeValidator
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.ingress.TransportFrameReassembler
import com.resqnet.app.mesh.wifidirect.WifiDirectNodeHost
import com.resqnet.app.security.config.AuthoritySignedGatewayKeyImporter
import com.resqnet.app.security.config.BleMeshEndpointConfig
import com.resqnet.app.security.config.DemoAuthorityAnchorStore
import com.resqnet.app.security.config.FileDemoAuthorityAnchorStore
import com.resqnet.app.security.config.FileProvisionedRecipientKeyStore
import com.resqnet.app.security.config.InMemoryDemoAuthorityAnchorStore
import com.resqnet.app.security.config.KeyProvisioningOrigin
import com.resqnet.app.security.config.LocalDemoProvisioningResult
import com.resqnet.app.security.config.LocalDemoTrustProvisioner
import com.resqnet.app.security.config.SharedDemoImportResult
import com.resqnet.app.security.config.SwitchableAuthorityTrustAnchorProvider
import com.resqnet.app.security.config.TrustConfigurationMode
import com.resqnet.app.security.config.TrustStatusSnapshot
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.integration.CoordinatorGatewayDecryptionPort
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.DefaultGatewayIngestionSecurityService
import com.resqnet.app.security.integration.DtnSecureSosSubmissionGateway
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.integration.FailClosedSosSubmissionGateway
import com.resqnet.app.security.integration.GatewayAttestationService
import com.resqnet.app.security.integration.OutboundSosSecuritySealer
import com.resqnet.app.security.integration.UnprovisionedEncryptionKeyProvider
import com.resqnet.app.security.key.EncryptionKeyProvider
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.keystore.AndroidKeystoreKeyProtectionProvider
import com.resqnet.app.security.keystore.FileSigningKeyRecordStore
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.replay.ProposedDtnFreshnessPolicies
import com.resqnet.app.security.trust.AuthoritySignedResponderCredentialValidator
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.FileOfflineRevocationStore
import com.resqnet.app.security.trust.InMemoryOfflineRevocationChecker
import com.resqnet.app.security.trust.OfflineAuthorityTrustAnchorProvider
import com.resqnet.app.security.trust.OfflineRevocationChecker
import com.resqnet.app.security.trust.UnprovisionedAuthorityTrustAnchorProvider
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.Job
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancelChildren
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.launch
import java.io.File
import java.net.Inet4Address
import java.net.InetAddress
import java.net.NetworkInterface

data class LocalGatewayRuntimeState(
    val running: Boolean = false,
    val port: Int? = null,
    val lanExposed: Boolean = BuildConfig.DEBUG,
    val reachableUrls: List<String> = emptyList(),
    val configuredRemoteGatewayUrl: String = "",
)

/**
 * Open boundary class enabling test-driven simulation of component construction failures
 * without modifying production dependency wiring or fake security implementations.
 */
open class DtnInitializer {
    open fun createDatabase(context: android.content.Context): DtnDatabase {
        return DtnDatabaseProvider.getInstance(context)
    }

    open fun createQueueManager(database: DtnDatabase): DtnQueueManager {
        return DtnQueueManager(database)
    }

    open fun createAuthorityTrustAnchorProvider(): OfflineAuthorityTrustAnchorProvider =
        SwitchableAuthorityTrustAnchorProvider(
            productionProvider = UnprovisionedAuthorityTrustAnchorProvider(),
            isDebugBuild = BuildConfig.DEBUG,
        )

    open fun createOfflineRevocationStore(context: Context): OfflineRevocationChecker {
        if (context is android.content.ContextWrapper && context.baseContext == null) {
            return InMemoryOfflineRevocationChecker()
        }
        return FileOfflineRevocationStore(
            trustDirectory = File(context.filesDir, TRUST_DIRECTORY_NAME),
        )
    }

    open fun createVerificationCoordinator(
        database: DtnDatabase,
        trustAnchorProvider: OfflineAuthorityTrustAnchorProvider = createAuthorityTrustAnchorProvider(),
        revocationChecker: OfflineRevocationChecker = InMemoryOfflineRevocationChecker(),
    ): SecurityVerificationCoordinator {
        val replayRecordStore = FailClosedReplayRecordStoreAdapter(
            RoomReplayRecordStore(database, database.dedupDao()),
        )
        val replayDetector = DefaultReplayDetector(
            replayStore = replayRecordStore,
            freshnessPolicy = ProposedDtnFreshnessPolicies.RECOMMENDED_DTN_FRESHNESS_POLICY,
        )
        val signatureVerifier = TinkEd25519SignatureVerifier()
        val trustEvaluator = DefaultSenderTrustEvaluator(
            credentialValidator = AuthoritySignedResponderCredentialValidator(
                trustAnchorProvider = trustAnchorProvider,
                signatureVerifier = signatureVerifier,
            ),
            revocationChecker = revocationChecker,
        )
        return SecurityVerificationCoordinator(
            signatureVerifier = signatureVerifier,
            senderTrustEvaluator = trustEvaluator,
            replayDetector = replayDetector,
        )
    }

    open fun createIngress(database: DtnDatabase): SecureDtnIngress {
        return createIngress(database, createVerificationCoordinator(database))
    }

    open fun createIngress(
        database: DtnDatabase,
        verificationCoordinator: SecurityVerificationCoordinator,
    ): SecureDtnIngress {
        val securityPort = CoordinatorMeshIncomingSecurityPort(verificationCoordinator)
        return SecureDtnIngress(database, securityPort)
    }

    open fun createMeshIngressBridge(ingress: SecureDtnIngress): MeshToDtnIngressBridge {
        val reassemblyConfig = MeshProtocolConfig.DEFAULT_FRAME_REASSEMBLY_CONFIG
        return MeshToDtnIngressBridge(
            secureDtnIngress = ingress,
            wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(
                maxEnvelopeBytes = reassemblyConfig.maxEnvelopeBytes,
            ),
            frameReassembler = TransportFrameReassembler(config = reassemblyConfig),
            validator = InboundEnvelopeValidator(maxEnvelopeBytes = reassemblyConfig.maxEnvelopeBytes),
        )
    }

    open fun createProvisionedRecipientKeyStore(context: Context): FileProvisionedRecipientKeyStore? {
        if (context is android.content.ContextWrapper && context.baseContext == null) {
            return null
        }
        return FileProvisionedRecipientKeyStore(
            trustDirectory = File(context.filesDir, TRUST_DIRECTORY_NAME),
        )
    }

    open fun createDemoAuthorityAnchorStore(context: Context): DemoAuthorityAnchorStore? {
        if (!BuildConfig.DEBUG) return null
        if (context is android.content.ContextWrapper && context.baseContext == null) {
            return null
        }
        return FileDemoAuthorityAnchorStore(
            trustDirectory = File(context.filesDir, TRUST_DIRECTORY_NAME),
            isDebugBuild = BuildConfig.DEBUG,
        )
    }

    open fun createKeyProtectionProvider(context: Context): KeyProtectionProvider =
        AndroidKeystoreKeyProtectionProvider(context.applicationContext ?: context)

    open fun createSigningProvider(
        context: Context,
        keyProtectionProvider: KeyProtectionProvider = createKeyProtectionProvider(context),
    ): HybridEd25519SigningProvider = HybridEd25519SigningProvider(
        context = context.applicationContext ?: context,
        keyProtectionProvider = keyProtectionProvider,
    )

    open fun createEncryptionKeyProvider(): EncryptionKeyProvider = UnprovisionedEncryptionKeyProvider()

    open fun createEncryptionKeyProvider(context: Context): EncryptionKeyProvider =
        createProvisionedRecipientKeyStore(context) ?: createEncryptionKeyProvider()

    open fun createSosSubmissionGateway(
        context: Context,
        queueManager: DtnQueueManager,
    ): SosSubmissionGateway {
        if (context is android.content.ContextWrapper && context.baseContext == null) {
            return FailClosedSosSubmissionGateway()
        }
        val appContext = context.applicationContext ?: return FailClosedSosSubmissionGateway()
        val keyProtectionProvider = createKeyProtectionProvider(appContext)
        val signingProvider = createSigningProvider(appContext, keyProtectionProvider)
        val hpkeSessionProvider = KeystoreProtectedHpkeRecipientKeyManager(appContext, keyProtectionProvider)
        val sealer = OutboundSosSecuritySealer(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            encryptionKeyProvider = createEncryptionKeyProvider(appContext),
            dekGenerator = SecureRandomDekGenerator(),
            payloadCipher = TinkAesGcmPayloadCipher(),
            hpkeDekCipher = TinkHpkeDekCipher(hpkeSessionProvider),
        )
        return DtnSecureSosSubmissionGateway(
            sealer = sealer,
            dtnQueueManager = queueManager,
            wireCodec = Dec06BinaryWireEnvelopeCodec(),
        )
    }

    open fun createMeshTransportCoordinator(
        context: Context,
        ingressBridge: MeshToDtnIngressBridge,
        queueManager: DtnQueueManager,
        applicationScope: CoroutineScope,
        awaitStartupRecovery: suspend () -> Unit,
    ): MeshTransportCoordinator? {
        if (context is android.content.ContextWrapper && context.baseContext == null) {
            return null
        }
        if (context.applicationContext == null) {
            return null
        }
        val bleHost = BleMeshNodeHost(
            context = context,
            config = MeshProtocolConfig.defaultBleEndpointConfig(),
            ingressBridge = ingressBridge,
            coroutineScope = applicationScope,
            dtnTransportBridge = queueManager,
        )
        val wifiDirectHost = WifiDirectNodeHost(
            context = context,
            config = MeshProtocolConfig.defaultWifiDirectConfig(),
            ingressBridge = ingressBridge,
            coroutineScope = applicationScope,
            dtnTransportBridge = queueManager,
        )
        return MeshTransportCoordinator(
            bleHost = bleHost,
            wifiDirectHost = wifiDirectHost,
            coroutineScope = applicationScope,
            awaitStartupRecovery = awaitStartupRecovery,
            safeLogger = { msg -> Log.i("DtnResqnetApplication", msg) },
            permissionPolicy = MeshPermissionPolicy(context),
        )
    }

    companion object {
        const val TRUST_DIRECTORY_NAME: String = "resqnet_trust"
    }
}

class DtnResqnetApplication : Application() {

    private val applicationScope = CoroutineScope(SupervisorJob() + Dispatchers.IO)

    var database: DtnDatabase? = null
        private set

    var dtnQueueManager: DtnQueueManager? = null
        private set

    var secureDtnIngress: SecureDtnIngress? = null
        private set

    var meshToDtnIngressBridge: MeshToDtnIngressBridge? = null
        private set

    var meshTransportCoordinator: MeshTransportCoordinator? = null
        private set

    var sosSubmissionGateway: SosSubmissionGateway? = null
        private set

    var authorityTrustAnchorProvider: OfflineAuthorityTrustAnchorProvider? = null
        private set

    var offlineRevocationStore: OfflineRevocationChecker? = null
        private set

    var verificationCoordinator: SecurityVerificationCoordinator? = null
        private set

    var provisionedRecipientKeyStore: FileProvisionedRecipientKeyStore? = null
        private set

    var gatewayKeyImporter: AuthoritySignedGatewayKeyImporter? = null
        private set

    var localDemoTrustProvisioner: LocalDemoTrustProvisioner? = null
        private set

    var gatewayIncidentRepository: GatewayIncidentRepository? = null
        private set

    var localGatewayProcessor: LocalGatewayIngestionProcessor? = null
        private set

    var localGatewayHttpServer: LocalGatewayHttpServer? = null
        private set

    var gatewayUploadCoordinator: GatewayUploadCoordinator? = null
        private set

    @Volatile
    private var configuredRemoteGatewayUrl: String? = null

    @Volatile
    var latestExportedDemoBundle: String? = null
        private set

    private val _dtnOutboxEnvelopes = MutableStateFlow<List<DtnEnvelopeEntity>>(emptyList())
    val dtnOutboxEnvelopes: StateFlow<List<DtnEnvelopeEntity>> = _dtnOutboxEnvelopes.asStateFlow()

    private val _dtnTelemetry = MutableStateFlow(GatewayDtnQueueTelemetry())
    val dtnTelemetry: StateFlow<GatewayDtnQueueTelemetry> = _dtnTelemetry.asStateFlow()

    private val _gatewayAcks = MutableStateFlow<Map<String, GatewayIngestAck>>(emptyMap())
    val gatewayAcks: StateFlow<Map<String, GatewayIngestAck>> = _gatewayAcks.asStateFlow()

    private val _localGatewayState = MutableStateFlow(
        LocalGatewayRuntimeState(lanExposed = BuildConfig.DEBUG),
    )
    val localGatewayState: StateFlow<LocalGatewayRuntimeState> = _localGatewayState.asStateFlow()

    @Volatile
    private var queueObserverJob: Job? = null

    private val _trustStatus = MutableStateFlow(
        TrustStatusSnapshot(
            mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
            isDebugBuild = BuildConfig.DEBUG,
            isEncryptionProvisioned = false,
            activeRecipientKeyId = null,
            activeOrigin = null,
            localGatewayDecryptionReady = false,
            statusSummary = "Production fail-closed · Gateway encryption key not provisioned",
        ),
    )
    val trustStatus: StateFlow<TrustStatusSnapshot> = _trustStatus.asStateFlow()

    @Volatile
    var isInitialized: Boolean = false
        private set

    @Volatile
    var isStartupRecoveryComplete: Boolean = false
        private set

    @Volatile
    internal var startupRecoveryJob: Job? = null
        private set

    internal var dtnInitializer: DtnInitializer = DtnInitializer()

    override fun onCreate() {
        super.onCreate()
        startupRecoveryJob?.cancel()
        queueObserverJob?.cancel()
        try {
            // 1. Initialize persistent database instance using DtnInitializer boundary
            val db = dtnInitializer.createDatabase(this)

            // 2. Initialize DtnQueueManager
            val queueManager = dtnInitializer.createQueueManager(db)

            // 3. Initialize offline trust anchor provider, persistent revocation store, and coordinator
            val trustAnchorProvider = dtnInitializer.createAuthorityTrustAnchorProvider()
            val revocationStore = dtnInitializer.createOfflineRevocationStore(this)
            val coordinator = dtnInitializer.createVerificationCoordinator(
                database = db,
                trustAnchorProvider = trustAnchorProvider,
                revocationChecker = revocationStore,
            )

            // 4. Initialize SecureDtnIngress and DEC-06/DEC-03 MeshToDtnIngressBridge
            val ingress = dtnInitializer.createIngress(db, coordinator)
            val ingressBridge = dtnInitializer.createMeshIngressBridge(ingress)

            // 5. Initialize persistent DEC-02 recipient key provisioning & outbound SOS gateway
            val recipientStore = dtnInitializer.createProvisionedRecipientKeyStore(this)
            val importer = recipientStore?.let { store ->
                AuthoritySignedGatewayKeyImporter(
                    trustAnchorProvider = trustAnchorProvider,
                    signatureVerifier = TinkEd25519SignatureVerifier(),
                    recipientKeyStore = store,
                )
            }
            val demoProvisioner = if (
                BuildConfig.DEBUG &&
                recipientStore != null &&
                importer != null &&
                trustAnchorProvider is SwitchableAuthorityTrustAnchorProvider &&
                applicationContext != null
            ) {
                val protection = dtnInitializer.createKeyProtectionProvider(applicationContext)
                val demoSigner = dtnInitializer.createSigningProvider(applicationContext, protection)
                val demoAnchorStore = dtnInitializer.createDemoAuthorityAnchorStore(applicationContext)
                    ?: InMemoryDemoAuthorityAnchorStore(BuildConfig.DEBUG)
                LocalDemoTrustProvisioner(
                    signingKeyManager = demoSigner,
                    messageSigner = demoSigner,
                    hpkeKeyManager = KeystoreProtectedHpkeRecipientKeyManager(applicationContext, protection),
                    recipientKeyStore = recipientStore,
                    trustAnchorProvider = trustAnchorProvider,
                    gatewayKeyImporter = importer,
                    anchorStore = demoAnchorStore,
                    isDebugBuild = BuildConfig.DEBUG,
                )
            } else {
                null
            }
            demoProvisioner?.restoreDemoAnchorSynchronouslyOnStartup()
            val rawOutboundGateway = dtnInitializer.createSosSubmissionGateway(this, queueManager)
            val coordinatorHost = dtnInitializer.createMeshTransportCoordinator(
                context = this,
                ingressBridge = ingressBridge,
                queueManager = queueManager,
                applicationScope = applicationScope,
                awaitStartupRecovery = { startupRecoveryJob?.join() },
            )
            val outboundGateway = object : SosSubmissionGateway {
                override suspend fun submit(draft: SosDraft): SosSubmissionResult {
                    val result = rawOutboundGateway.submit(draft)
                    if (result is SosSubmissionResult.QueuedOffline) {
                        coordinatorHost?.triggerOutboundSync(forceResetCooldown = true)
                        if (configuredRemoteGatewayUrl != null || localGatewayHttpServer?.isRunning() == true) {
                            applicationScope.launch {
                                flushPendingToGateway()
                            }
                        }
                    }
                    return result
                }
            }

            localGatewayHttpServer?.stop()
            val gatewayStateFile = if (baseContext != null) {
                File(File(filesDir, GATEWAY_STATE_DIR_NAME), GATEWAY_STATE_FILE_NAME)
            } else {
                null
            }
            val gatewayRepo = GatewayIncidentRepository(
                gatewayId = LocalDemoTrustProvisioner.DEMO_GATEWAY_ID,
                coordinatorSnapshotProvider = { coordinatorHost?.statusSnapshot() },
                blePeersProvider = { coordinatorHost?.bleHost?.activePeersSnapshot().orEmpty() },
                wifiDirectPeersProvider = { coordinatorHost?.wifiDirectHost?.activePeersSnapshot().orEmpty() },
                dtnTelemetryProvider = { _dtnTelemetry.value },
                trustStatusProvider = { _trustStatus.value },
                stateFile = gatewayStateFile,
            )
            _gatewayAcks.value = gatewayRepo.incidentsSnapshot().mapNotNull { incident ->
                gatewayRepo.findAckByMessageId(incident.messageId)?.let { ack ->
                    incident.messageId to ack
                }
            }.toMap()
            val gwProcessor = LocalGatewayIngestionProcessor(
                repository = gatewayRepo,
                securityServiceProvider = { createGatewayIngestionSecurityService() },
                decryptionKeyHandleProvider = { activeLocalDemoDecryptionKeyHandle() },
            )
            val gwHttpServer = LocalGatewayHttpServer(
                processor = gwProcessor,
                coroutineScope = applicationScope,
                pendingQueueCountProvider = { _dtnTelemetry.value.activePendingCount },
                debugSharedDemoPackageProvider = if (BuildConfig.DEBUG) {
                    { provideDebugSharedDemoPackage() }
                } else {
                    null
                },
            )
            val gwUploadCoordinator = GatewayUploadCoordinator(
                dtnTransportBridge = queueManager,
                httpClient = HttpGatewayClient(gatewayId = LocalDemoTrustProvisioner.DEMO_GATEWAY_ID),
                localProcessor = gwProcessor,
                onEnvelopeAcknowledged = { ack ->
                    _gatewayAcks.value = _gatewayAcks.value + (ack.messageId to ack)
                },
            )
            ingressBridge.onEnvelopeEnqueuedListener = {
                if (configuredRemoteGatewayUrl != null || gwHttpServer.isRunning()) {
                    applicationScope.launch {
                        flushPendingToGateway()
                    }
                }
            }

            // Commit all components atomically once fully constructed (preventing partial initialization state)
            database = db
            dtnQueueManager = queueManager
            authorityTrustAnchorProvider = trustAnchorProvider
            offlineRevocationStore = revocationStore
            verificationCoordinator = coordinator
            provisionedRecipientKeyStore = recipientStore
            gatewayKeyImporter = importer
            localDemoTrustProvisioner = demoProvisioner
            gatewayIncidentRepository = gatewayRepo
            localGatewayProcessor = gwProcessor
            localGatewayHttpServer = gwHttpServer
            gatewayUploadCoordinator = gwUploadCoordinator
            secureDtnIngress = ingress
            meshToDtnIngressBridge = ingressBridge
            meshTransportCoordinator = coordinatorHost
            sosSubmissionGateway = outboundGateway
            restoreRuntimeGatewayPreferences(gwHttpServer)
            isInitialized = true

            // 6. Execute startup recovery + debug demo trust restoration asynchronously (non-blocking main thread)
            startupRecoveryJob = applicationScope.launch {
                try {
                    if (demoProvisioner != null) {
                        when (val restoredTrust = demoProvisioner.restorePersistedDemoTrust()) {
                            is SecurityOutcome.Success -> _trustStatus.value = restoredTrust.value
                            is SecurityOutcome.Failure -> {
                                Log.w(
                                    TAG,
                                    "Persisted demo trust restoration failed closed: ${restoredTrust.failure.safeMessage}",
                                )
                                _trustStatus.value = demoProvisioner.currentTrustStatus()
                            }
                        }
                    }
                    val recovered = queueManager.initializeOnStartup()
                    isStartupRecoveryComplete = true
                    Log.i(TAG, "DTN startup recovery completed successfully: recovered $recovered transmitting messages.")
                    val initialEnvelopes = queueManager.getAllEnvelopes()
                    _dtnOutboxEnvelopes.value = initialEnvelopes
                    _dtnTelemetry.value = queueManager.computeDeliveryTelemetry(initialEnvelopes)
                    queueObserverJob = applicationScope.launch {
                        queueManager.observeEnvelopes().collect { envelopes ->
                            _dtnOutboxEnvelopes.value = envelopes
                            _dtnTelemetry.value = queueManager.computeDeliveryTelemetry(envelopes)
                        }
                    }
                    coordinatorHost?.triggerOutboundSync(forceResetCooldown = false)
                } catch (e: CancellationException) {
                    throw e
                } catch (e: Exception) {
                    isStartupRecoveryComplete = false
                    Log.e(TAG, "DTN startup recovery failed", e)
                }
            }
        } catch (e: Exception) {
            isInitialized = false
            isStartupRecoveryComplete = false
            database = null
            dtnQueueManager = null
            authorityTrustAnchorProvider = null
            offlineRevocationStore = null
            verificationCoordinator = null
            provisionedRecipientKeyStore = null
            gatewayKeyImporter = null
            localDemoTrustProvisioner = null
            gatewayIncidentRepository = null
            localGatewayProcessor = null
            localGatewayHttpServer?.stop()
            localGatewayHttpServer = null
            gatewayUploadCoordinator = null
            secureDtnIngress = null
            meshToDtnIngressBridge = null
            meshTransportCoordinator = null
            sosSubmissionGateway = null
            Log.e(TAG, "Failed to initialize DTN components in DtnResqnetApplication. Components marked uninitialized.", e)
        }
    }

    /**
     * Creates a lifecycle-managed [BleMeshNodeHost] bound to the application's live
     * [meshToDtnIngressBridge] and [dtnQueueManager] once runtime BLE permissions and team-approved
     * [BleMeshEndpointConfig] are supplied.
     */
    fun createBleMeshNodeHost(
        config: BleMeshEndpointConfig = MeshProtocolConfig.defaultBleEndpointConfig(),
        coroutineScope: CoroutineScope = applicationScope,
    ): BleMeshNodeHost? {
        val bridge = resolveIngressBridgeForReassembly(config.frameReassemblyConfig) ?: return null
        val queueManager = dtnQueueManager ?: return null
        return BleMeshNodeHost(
            context = this,
            config = config,
            ingressBridge = bridge,
            coroutineScope = coroutineScope,
            dtnTransportBridge = queueManager,
        )
    }

    /**
     * Creates a lifecycle-managed [WifiDirectNodeHost] bound to the application's live
     * [meshToDtnIngressBridge] and [dtnQueueManager].
     */
    fun createWifiDirectNodeHost(
        config: WifiDirectEndpointConfig = MeshProtocolConfig.defaultWifiDirectConfig(),
        coroutineScope: CoroutineScope = applicationScope,
    ): WifiDirectNodeHost? {
        val bridge = resolveIngressBridgeForReassembly(config.frameReassemblyConfig) ?: return null
        val queueManager = dtnQueueManager ?: return null
        return WifiDirectNodeHost(
            context = this,
            config = config,
            ingressBridge = bridge,
            coroutineScope = coroutineScope,
            dtnTransportBridge = queueManager,
        )
    }

    private fun resolveIngressBridgeForReassembly(
        reassemblyConfig: com.resqnet.app.mesh.ingress.FrameReassemblyConfig,
    ): MeshToDtnIngressBridge? {
        val defaultBridge = meshToDtnIngressBridge ?: return null
        if (reassemblyConfig == MeshProtocolConfig.DEFAULT_FRAME_REASSEMBLY_CONFIG) {
            return defaultBridge
        }
        val ingress = secureDtnIngress ?: return null
        return MeshToDtnIngressBridge(
            secureDtnIngress = ingress,
            wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(
                maxEnvelopeBytes = reassemblyConfig.maxEnvelopeBytes,
            ),
            frameReassembler = TransportFrameReassembler(config = reassemblyConfig),
            validator = InboundEnvelopeValidator(maxEnvelopeBytes = reassemblyConfig.maxEnvelopeBytes),
        )
    }

    override fun onTerminate() {
        startupRecoveryJob?.cancel()
        queueObserverJob?.cancel()
        applicationScope.coroutineContext[Job]?.cancelChildren()
        localGatewayHttpServer?.stop()
        meshTransportCoordinator?.stop()
        DtnDatabaseProvider.resetForTesting()
        super.onTerminate()
    }

    fun startLocalGatewayServer(
        bindAddress: InetAddress? = null,
        port: Int = LocalGatewayHttpServer.DEFAULT_GATEWAY_PORT,
    ): Int? {
        val server = localGatewayHttpServer ?: return null
        val lanExposed = if (bindAddress != null) {
            !bindAddress.isLoopbackAddress
        } else {
            readLanExposedPreference()
        }
        val effectiveAddress = bindAddress ?: if (lanExposed) {
            InetAddress.getByName("0.0.0.0")
        } else {
            InetAddress.getLoopbackAddress()
        }
        val effectivePort = if (port == 0 || port in 1..65535) port else LocalGatewayHttpServer.DEFAULT_GATEWAY_PORT
        return try {
            val boundPort = server.start(bindAddress = effectiveAddress, port = effectivePort)
            if (effectivePort > 0) {
                writeRuntimeGatewayServerPrefs(
                    autoStart = true,
                    lanExposed = lanExposed,
                    port = boundPort,
                )
            }
            refreshLocalGatewayStateSnapshot(preferredLanExposed = lanExposed)
            applicationScope.launch {
                flushPendingToGateway()
            }
            boundPort
        } catch (e: Exception) {
            Log.w(TAG, "Unable to start local HTTP gateway server: ${e.javaClass.simpleName}")
            refreshLocalGatewayStateSnapshot(preferredLanExposed = lanExposed)
            null
        }
    }

    fun stopLocalGatewayServer() {
        localGatewayHttpServer?.stop()
        runtimePrefsOrNull()?.edit()?.putBoolean(PREF_LOCAL_GATEWAY_AUTO_START, false)?.apply()
        refreshLocalGatewayStateSnapshot()
    }

    fun setLocalGatewayLanExposure(lanExposed: Boolean): Int? {
        runtimePrefsOrNull()?.edit()?.putBoolean(PREF_LOCAL_GATEWAY_LAN_EXPOSE, lanExposed)?.apply()
        val server = localGatewayHttpServer ?: run {
            refreshLocalGatewayStateSnapshot(preferredLanExposed = lanExposed)
            return null
        }
        if (!server.isRunning()) {
            refreshLocalGatewayStateSnapshot(preferredLanExposed = lanExposed)
            return null
        }
        val port = server.boundPort() ?: LocalGatewayHttpServer.DEFAULT_GATEWAY_PORT
        server.stop()
        val bindAddress = if (lanExposed) {
            InetAddress.getByName("0.0.0.0")
        } else {
            InetAddress.getLoopbackAddress()
        }
        return startLocalGatewayServer(bindAddress = bindAddress, port = port)
    }

    fun discoverLocalGatewayUrls(): List<String> {
        val server = localGatewayHttpServer ?: return emptyList()
        if (!server.isRunning()) return emptyList()
        val port = server.boundPort() ?: return emptyList()
        if (!server.isLanExposed()) {
            return listOf("http://127.0.0.1:$port")
        }
        val urls = LinkedHashSet<String>()
        try {
            val interfaces = NetworkInterface.getNetworkInterfaces()
            val candidates = ArrayList<Inet4Address>()
            while (interfaces != null && interfaces.hasMoreElements()) {
                val iface = interfaces.nextElement()
                if (!iface.isUp || iface.isLoopback) continue
                val addrs = iface.inetAddresses
                while (addrs.hasMoreElements()) {
                    val addr = addrs.nextElement()
                    if (addr is Inet4Address && !addr.isLoopbackAddress && !addr.isLinkLocalAddress) {
                        candidates += addr
                    }
                }
            }
            candidates.sortedByDescending { it.isSiteLocalAddress }.forEach { ipv4 ->
                urls += "http://${ipv4.hostAddress}:$port"
            }
        } catch (_: Exception) {
        }
        urls += "http://127.0.0.1:$port"
        return urls.toList()
    }

    fun setConfiguredRemoteGatewayUrl(url: String?) {
        configureRemoteGatewayUrlChecked(url)
    }

    fun configureRemoteGatewayUrlChecked(url: String?): Boolean {
        val raw = url?.trim().orEmpty()
        if (raw.isEmpty()) {
            configuredRemoteGatewayUrl = null
            runtimePrefsOrNull()?.edit()?.remove(PREF_REMOTE_GATEWAY_URL)?.apply()
            refreshLocalGatewayStateSnapshot()
            return true
        }
        val validated = HttpGatewayClient.validateGatewayBaseUrl(
            rawBaseUrl = raw,
            allowCleartextNonLoopback = BuildConfig.DEBUG,
        ) ?: return false
        val normalized = "${validated.protocol}://${validated.authority}".trimEnd('/')
        configuredRemoteGatewayUrl = normalized
        runtimePrefsOrNull()?.edit()?.putString(PREF_REMOTE_GATEWAY_URL, normalized)?.apply()
        refreshLocalGatewayStateSnapshot()
        applicationScope.launch {
            flushPendingToGateway()
        }
        return true
    }

    fun getConfiguredRemoteGatewayUrl(): String? = configuredRemoteGatewayUrl

    private fun restoreRuntimeGatewayPreferences(server: LocalGatewayHttpServer) {
        val prefs = runtimePrefsOrNull()
        val savedRemote = prefs?.getString(PREF_REMOTE_GATEWAY_URL, null)
            ?.let { raw ->
                HttpGatewayClient.validateGatewayBaseUrl(
                    rawBaseUrl = raw,
                    allowCleartextNonLoopback = BuildConfig.DEBUG,
                )?.let { "${it.protocol}://${it.authority}".trimEnd('/') }
            }
        configuredRemoteGatewayUrl = savedRemote
        val lanExposed = prefs?.getBoolean(PREF_LOCAL_GATEWAY_LAN_EXPOSE, BuildConfig.DEBUG) ?: BuildConfig.DEBUG
        val autoStart = prefs?.getBoolean(PREF_LOCAL_GATEWAY_AUTO_START, false) ?: false
        val savedPort = prefs?.getInt(PREF_LOCAL_GATEWAY_PORT, LocalGatewayHttpServer.DEFAULT_GATEWAY_PORT)
            ?.takeIf { it in 1..65535 }
            ?: LocalGatewayHttpServer.DEFAULT_GATEWAY_PORT
        if (autoStart) {
            val bindAddress = if (lanExposed) {
                InetAddress.getByName("0.0.0.0")
            } else {
                InetAddress.getLoopbackAddress()
            }
            try {
                server.start(bindAddress = bindAddress, port = savedPort)
            } catch (e: Exception) {
                Log.w(TAG, "Auto-start of LocalGatewayHttpServer skipped: ${e.javaClass.simpleName}")
            }
        }
        refreshLocalGatewayStateSnapshot(preferredLanExposed = lanExposed)
    }

    private fun runtimePrefsOrNull() = if (baseContext != null) {
        getSharedPreferences(RUNTIME_PREFS_NAME, MODE_PRIVATE)
    } else {
        null
    }

    private fun readLanExposedPreference(): Boolean =
        runtimePrefsOrNull()?.getBoolean(PREF_LOCAL_GATEWAY_LAN_EXPOSE, BuildConfig.DEBUG) ?: BuildConfig.DEBUG

    private fun writeRuntimeGatewayServerPrefs(
        autoStart: Boolean,
        lanExposed: Boolean,
        port: Int,
    ) {
        runtimePrefsOrNull()?.edit()
            ?.putBoolean(PREF_LOCAL_GATEWAY_AUTO_START, autoStart)
            ?.putBoolean(PREF_LOCAL_GATEWAY_LAN_EXPOSE, lanExposed)
            ?.putInt(PREF_LOCAL_GATEWAY_PORT, port)
            ?.apply()
    }

    private fun refreshLocalGatewayStateSnapshot(
        preferredLanExposed: Boolean = readLanExposedPreference(),
    ) {
        val server = localGatewayHttpServer
        val running = server?.isRunning() == true
        val port = if (running) server?.boundPort() else null
        val exposed = if (running) server?.isLanExposed() == true else preferredLanExposed
        _localGatewayState.value = LocalGatewayRuntimeState(
            running = running,
            port = port,
            lanExposed = exposed,
            reachableUrls = discoverLocalGatewayUrls(),
            configuredRemoteGatewayUrl = configuredRemoteGatewayUrl.orEmpty(),
        )
    }

    suspend fun flushPendingToGateway(
        maxBatchCount: Int = GatewayUploadCoordinator.DEFAULT_MAX_BATCH_COUNT,
    ): GatewayUploadBatchReport? {
        val coordinator = gatewayUploadCoordinator ?: return null
        val remoteUrl = configuredRemoteGatewayUrl
        if (!remoteUrl.isNullOrBlank()) {
            return coordinator.flushPendingToHttpGateway(baseUrl = remoteUrl, maxBatchCount = maxBatchCount)
        }
        if (localGatewayHttpServer?.isRunning() == true) {
            return coordinator.flushPendingToLocalGateway(maxBatchCount = maxBatchCount)
        }
        return null
    }

    /**
     * Explicit opt-in (`BuildConfig.DEBUG`-only) activation of locally generated & Keystore-wrapped
     * Demo Authority + Gateway X25519 HPKE keys via real `RESQNET-GWKEY-V1` signature validation.
     */
    suspend fun enableLocalDemoTrustMode(): SecurityOutcome<LocalDemoProvisioningResult> {
        if (!BuildConfig.DEBUG) {
            return debugOnlyProvisioningFailure()
        }
        val provisioner = localDemoTrustProvisioner ?: return debugOnlyProvisioningFailure()
        val outcome = provisioner.provisionDemoTrust()
        if (outcome is SecurityOutcome.Success) {
            latestExportedDemoBundle = outcome.value.encodedSharedPackage
            if (configuredRemoteGatewayUrl != null || localGatewayHttpServer?.isRunning() == true) {
                applicationScope.launch {
                    flushPendingToGateway()
                }
            }
        }
        _trustStatus.value = provisioner.currentTrustStatus()
        return outcome
    }

    /**
     * Generates (if needed) and exports this Gateway device's `RESQNET-DEMO-PROVISION-V1`
     * non-secret public key bundle backed by Keystore/Authority Ed25519 signature (`DEBUG` only).
     */
    suspend fun exportSharedDemoGatewayKeyBundle(): SecurityOutcome<LocalDemoProvisioningResult> {
        if (!BuildConfig.DEBUG) {
            return debugOnlyProvisioningFailure()
        }
        val provisioner = localDemoTrustProvisioner ?: return debugOnlyProvisioningFailure()
        val outcome = provisioner.exportSharedDemoKeyBundle()
        if (outcome is SecurityOutcome.Success) {
            latestExportedDemoBundle = outcome.value.encodedSharedPackage
            if (configuredRemoteGatewayUrl != null || localGatewayHttpServer?.isRunning() == true) {
                applicationScope.launch {
                    flushPendingToGateway()
                }
            }
        }
        _trustStatus.value = provisioner.currentTrustStatus()
        return outcome
    }

    /**
     * Atomically verifies and imports another device's exported `RESQNET-DEMO-PROVISION-V1`
     * public Gateway key bundle through [AuthoritySignedGatewayKeyImporter] (`DEBUG` only).
     */
    suspend fun importSharedDemoGatewayKeyBundle(
        encodedPackage: String,
    ): SecurityOutcome<SharedDemoImportResult> {
        if (!BuildConfig.DEBUG) {
            return debugOnlyProvisioningFailure()
        }
        val provisioner = localDemoTrustProvisioner ?: return debugOnlyProvisioningFailure()
        val outcome = provisioner.importSharedDemoKeyBundle(encodedPackage)
        if (outcome is SecurityOutcome.Success) {
            latestExportedDemoBundle = null
        }
        _trustStatus.value = provisioner.currentTrustStatus()
        return outcome
    }

    /**
     * Fetches an exported `RESQNET-DEMO-PROVISION-V1` bundle over debug LAN HTTP and validates
     * its signature atomically through [importSharedDemoGatewayKeyBundle] (`DEBUG` only).
     */
    suspend fun fetchAndImportSharedDemoGatewayKeyBundle(
        gatewayBaseUrl: String,
    ): SecurityOutcome<SharedDemoImportResult> {
        if (!BuildConfig.DEBUG) {
            return debugOnlyProvisioningFailure()
        }
        return when (val fetched = HttpGatewayClient().fetchSharedDemoKeyBundle(gatewayBaseUrl)) {
            is SecurityOutcome.Failure -> fetched
            is SecurityOutcome.Success -> importSharedDemoGatewayKeyBundle(fetched.value)
        }
    }

    /**
     * Removes debug-only local demo keys and returns trust state to fail-closed production mode.
     */
    suspend fun clearLocalDemoTrustMode(): SecurityOutcome<Unit> {
        val provisioner = localDemoTrustProvisioner ?: return SecurityOutcome.Success(Unit)
        val outcome = provisioner.clearDemoTrust()
        latestExportedDemoBundle = null
        _trustStatus.value = provisioner.currentTrustStatus()
        return outcome
    }

    fun activeLocalDemoDecryptionKeyHandle(): DecryptionKeyHandle? =
        if (
            BuildConfig.DEBUG &&
            _trustStatus.value.mode == TrustConfigurationMode.LOCAL_DEMO_GENERATED &&
            _trustStatus.value.localGatewayDecryptionReady
        ) {
            LocalDemoTrustProvisioner.DEMO_GATEWAY_HPKE_HANDLE
        } else {
            null
        }

    private suspend fun provideDebugSharedDemoPackage(): String? {
        if (!BuildConfig.DEBUG) return null
        latestExportedDemoBundle?.let { return it }
        val provisioner = localDemoTrustProvisioner ?: return null
        val status = provisioner.currentTrustStatus()
        if (
            !status.isDebugBuild ||
            status.mode != TrustConfigurationMode.LOCAL_DEMO_GENERATED ||
            !status.localGatewayDecryptionReady
        ) {
            return null
        }
        return when (val outcome = provisioner.exportSharedDemoKeyBundle()) {
            is SecurityOutcome.Success -> {
                latestExportedDemoBundle = outcome.value.encodedSharedPackage
                _trustStatus.value = outcome.value.trustStatus
                outcome.value.encodedSharedPackage
            }
            is SecurityOutcome.Failure -> null
        }
    }

    private fun debugOnlyProvisioningFailure(): SecurityOutcome.Failure = SecurityOutcome.Failure(
        CryptographicOperationFailure(
            code = SecurityFailureCode.UNSUPPORTED_OPERATION,
            safeMessage = "Local demo provisioning is only available in initialized debug builds",
        ),
    )

    /**
     * Creates a fail-closed [DefaultGatewayIngestionSecurityService] backed by the application's
     * live [verificationCoordinator] and Keystore-backed HPKE/Ed25519 providers.
     */
    fun createGatewayIngestionSecurityService(
        gatewayId: String? = null,
        gatewaySigningKeyHandle: SigningKeyHandle? = null,
    ): DefaultGatewayIngestionSecurityService? {
        val appContext = applicationContext ?: return null
        val trustAnchor = authorityTrustAnchorProvider ?: return null
        val revocationChecker = offlineRevocationStore ?: return null
        // Gateway replay detection uses its own independent store so packets relayed/queued in
        // this device's DTN database (`database.dedupDao()`) can still be decrypted at the Gateway
        // without conflicting with DTN mesh relay deduplication, while preserving identical
        // signature, trust, revocation, and gateway-side replay enforcement.
        val signatureVerifier = TinkEd25519SignatureVerifier()
        val gatewayCoordinator = SecurityVerificationCoordinator(
            signatureVerifier = signatureVerifier,
            senderTrustEvaluator = DefaultSenderTrustEvaluator(
                credentialValidator = AuthoritySignedResponderCredentialValidator(
                    trustAnchorProvider = trustAnchor,
                    signatureVerifier = signatureVerifier,
                ),
                revocationChecker = revocationChecker,
            ),
            replayDetector = DefaultReplayDetector(
                replayStore = InMemoryReplayRecordStore(),
                freshnessPolicy = ProposedDtnFreshnessPolicies.RECOMMENDED_DTN_FRESHNESS_POLICY,
            ),
        )
        val keyProtectionProvider = dtnInitializer.createKeyProtectionProvider(appContext)
        val hpkeSessionProvider = KeystoreProtectedHpkeRecipientKeyManager(appContext, keyProtectionProvider)
        val decryptionPort = CoordinatorGatewayDecryptionPort(
            coordinator = gatewayCoordinator,
            hpkeDekCipher = TinkHpkeDekCipher(hpkeSessionProvider),
            payloadCipher = TinkAesGcmPayloadCipher(),
        )
        val effectiveGatewayId = gatewayId ?: if (
            BuildConfig.DEBUG &&
            _trustStatus.value.mode == TrustConfigurationMode.LOCAL_DEMO_GENERATED &&
            _trustStatus.value.localGatewayDecryptionReady
        ) {
            LocalDemoTrustProvisioner.DEMO_GATEWAY_ID
        } else {
            null
        }
        val effectiveSigningHandle = gatewaySigningKeyHandle ?: if (
            BuildConfig.DEBUG &&
            _trustStatus.value.mode == TrustConfigurationMode.LOCAL_DEMO_GENERATED &&
            _trustStatus.value.localGatewayDecryptionReady
        ) {
            LocalDemoTrustProvisioner.DEMO_GATEWAY_ATTESTATION_HANDLE
        } else {
            null
        }
        val attestationService = if (effectiveGatewayId != null && effectiveSigningHandle != null) {
            val signingProvider = dtnInitializer.createSigningProvider(appContext, keyProtectionProvider)
            GatewayAttestationService(
                gatewayId = effectiveGatewayId,
                gatewaySigningKeyHandle = effectiveSigningHandle,
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
            )
        } else {
            null
        }
        return DefaultGatewayIngestionSecurityService(
            decryptionPort = decryptionPort,
            attestationService = attestationService,
        )
    }

    companion object {
        private const val TAG = "DtnResqnetApplication"
        private const val GATEWAY_STATE_DIR_NAME = "resqnet_gateway"
        private const val GATEWAY_STATE_FILE_NAME = "gateway_state.json"
        private const val RUNTIME_PREFS_NAME = "resqnet_runtime_config"
        private const val PREF_REMOTE_GATEWAY_URL = "configured_remote_gateway_url"
        private const val PREF_LOCAL_GATEWAY_AUTO_START = "local_gateway_auto_start"
        private const val PREF_LOCAL_GATEWAY_LAN_EXPOSE = "local_gateway_lan_bind"
        private const val PREF_LOCAL_GATEWAY_PORT = "local_gateway_port"
    }
}
