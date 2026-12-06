package com.resqnet.app

import android.app.Application
import android.content.Context
import android.util.Log
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosSubmissionGateway
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.db.DtnDatabaseProvider
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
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
import com.resqnet.app.security.config.FileProvisionedRecipientKeyStore
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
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
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.keystore.AndroidKeystoreKeyProtectionProvider
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import com.resqnet.app.security.replay.DefaultReplayDetector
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
import kotlinx.coroutines.launch
import java.io.File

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
        UnprovisionedAuthorityTrustAnchorProvider()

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
        val keyProtectionProvider = AndroidKeystoreKeyProtectionProvider(appContext)
        val signingProvider = HybridEd25519SigningProvider(appContext, keyProtectionProvider)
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
                    }
                    return result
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
            secureDtnIngress = ingress
            meshToDtnIngressBridge = ingressBridge
            meshTransportCoordinator = coordinatorHost
            sosSubmissionGateway = outboundGateway
            isInitialized = true

            // 6. Execute startup recovery asynchronously on application scope (non-blocking main thread)
            startupRecoveryJob = applicationScope.launch {
                try {
                    val recovered = queueManager.initializeOnStartup()
                    isStartupRecoveryComplete = true
                    Log.i(TAG, "DTN startup recovery completed successfully: recovered $recovered transmitting messages.")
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

    /**
     * Creates a fail-closed [DefaultGatewayIngestionSecurityService] backed by the application's
     * live [verificationCoordinator] and Keystore-backed HPKE/Ed25519 providers.
     */
    fun createGatewayIngestionSecurityService(
        gatewayId: String? = null,
        gatewaySigningKeyHandle: SigningKeyHandle? = null,
    ): DefaultGatewayIngestionSecurityService? {
        val coordinator = verificationCoordinator ?: return null
        val appContext = applicationContext ?: return null
        val keyProtectionProvider = AndroidKeystoreKeyProtectionProvider(appContext)
        val hpkeSessionProvider = KeystoreProtectedHpkeRecipientKeyManager(appContext, keyProtectionProvider)
        val decryptionPort = CoordinatorGatewayDecryptionPort(
            coordinator = coordinator,
            hpkeDekCipher = TinkHpkeDekCipher(hpkeSessionProvider),
            payloadCipher = TinkAesGcmPayloadCipher(),
        )
        val attestationService = if (gatewayId != null && gatewaySigningKeyHandle != null) {
            val signingProvider = HybridEd25519SigningProvider(appContext, keyProtectionProvider)
            GatewayAttestationService(
                gatewayId = gatewayId,
                gatewaySigningKeyHandle = gatewaySigningKeyHandle,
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
    }
}
