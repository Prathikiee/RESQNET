package com.resqnet.app.mesh.wifidirect

import android.Manifest
import android.app.Application
import android.content.Context
import android.content.pm.PackageManager
import android.net.wifi.WifiManager
import androidx.room.Room
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.ingress.SecureDtnIngress
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.dtn.model.DtnPriority
import com.resqnet.app.dtn.queue.DtnQueueManager
import com.resqnet.app.dtn.security.RoomReplayRecordStore
import com.resqnet.app.mesh.config.WifiDirectEndpointConfig
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.InboundEnvelopeValidator
import com.resqnet.app.mesh.ingress.MeshIngressOutcome
import com.resqnet.app.mesh.ingress.MeshIngressStage
import com.resqnet.app.mesh.ingress.MeshToDtnIngressBridge
import com.resqnet.app.mesh.ingress.TransportFrameHeader
import com.resqnet.app.mesh.ingress.TransportFrameReassembler
import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.CoordinatorGatewayDecryptionPort
import com.resqnet.app.security.integration.CoordinatorMeshIncomingSecurityPort
import com.resqnet.app.security.integration.Dec03GatewayDecryptionRequest
import com.resqnet.app.security.integration.DtnSecureSosSubmissionGateway
import com.resqnet.app.security.integration.FailClosedReplayRecordStoreAdapter
import com.resqnet.app.security.integration.GatewayDecryptionOutcome
import com.resqnet.app.security.integration.OutboundSosSecuritySealer
import com.resqnet.app.security.integration.ProvisionedRecipientEncryptionKeyProvider
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.EncryptionPublicKey
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.RecipientEncryptionKeyDescriptor
import com.resqnet.app.security.key.SecretKeyMaterial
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
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.cancel
import kotlinx.coroutines.launch
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.json.JSONObject
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.Shadows.shadowOf
import org.robolectric.annotation.Config
import java.io.DataInputStream
import java.io.DataOutputStream
import java.net.InetAddress
import java.net.ServerSocket
import java.net.Socket
import java.security.SecureRandom
import java.util.Collections
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35])
class WifiDirectSocketAndHostTest {

    private val context: Context
        get() = ApplicationProvider.getApplicationContext()

    private lateinit var senderDb: DtnDatabase
    private lateinit var receiverDb: DtnDatabase
    private lateinit var scope: CoroutineScope

    @Before
    fun setUp() {
        senderDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        receiverDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        scope = CoroutineScope(SupervisorJob() + Dispatchers.IO)
    }

    @After
    fun tearDown() {
        scope.cancel()
        senderDb.close()
        receiverDb.close()
    }

    @Test
    fun endToEndSosTransferOverLoopbackTcpReachesReceiverDtnAndDecryptsAtGateway() = runBlocking {
        val now = System.currentTimeMillis()
        val gwKeys = TinkHpkeSupport.generateRecipientKeyPair()
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)
        val gwKeyId = KeyId("gw-wfd-1")
        val gwHandle = DecryptionKeyHandle(KeyAlias("gw.wfd.1"), keyId = gwKeyId)
        val gwPub = (hpkeManager.getOrCreateRecipientKey(gwHandle) as SecurityOutcome.Success).value.publicKey!!
        val encProvider = ProvisionedRecipientEncryptionKeyProvider(
            listOf(RecipientEncryptionKeyDescriptor(gwKeyId, gwPub)),
        )

        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        val gateway = DtnSecureSosSubmissionGateway(
            sealer = OutboundSosSecuritySealer(
                signingKeyManager = signingProvider,
                messageSigner = signingProvider,
                encryptionKeyProvider = encProvider,
                dekGenerator = SecureRandomDekGenerator(),
                payloadCipher = TinkAesGcmPayloadCipher(),
                hpkeDekCipher = hpkeCipher,
            ),
            dtnQueueManager = senderQueue,
            wireCodec = Dec06BinaryWireEnvelopeCodec(),
            ioDispatcher = Dispatchers.Unconfined,
        )

        val submit = gateway.submit(
            SosDraft(
                messageId = "wfd-e2e-sos-1",
                category = EmergencyCategory.FIRE,
                description = "Wildfire near sector 4",
                creationTimeMillis = now,
                location = SosLocation(status = LocationStatus.AVAILABLE, latitude = 12.97, longitude = 77.59),
            ),
        )
        assertTrue(submit is SosSubmissionResult.QueuedOffline)

        // Force multi-chunk framing over TCP (maxFrameBytes = 120)
        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 120)
        val receiverBridge = createBridge(receiverDb)
        val receiver = WifiDirectSocketReceiver(
            ingressBridge = receiverBridge,
            coroutineScope = scope,
            config = wfdConfig,
            bindAddress = InetAddress.getLoopbackAddress(),
        )
        val ingested = Collections.synchronizedList(mutableListOf<MeshIngressOutcome>())
        val remoteHellos = Collections.synchronizedList(mutableListOf<Int>())

        val startRes = receiver.start(
            object : WifiDirectSocketReceiver.Listener {
                override fun onReceiverStarted(boundPort: Int) = Unit
                override fun onReceiverFailed(cause: Exception) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) {
                    ingested.add(outcome)
                }

                override fun onRemotePeerListenEndpoint(address: InetAddress, listenPort: Int) {
                    remoteHellos.add(listenPort)
                }
            },
        )
        assertTrue(startRes is WifiDirectSocketReceiver.StartResult.Started)
        val boundPort = (startRes as WifiDirectSocketReceiver.StartResult.Started).boundPort

        try {
            val sender = WifiDirectSocketSender(
                dtnTransportBridge = senderQueue,
                config = wfdConfig,
            )
            val result = sender.flushPendingToEndpoint(
                host = InetAddress.getLoopbackAddress(),
                port = boundPort,
                localListenPort = 51234,
                reachedGateway = false,
            )
            assertTrue(result is WifiDirectTransferResult.Completed)
            val completed = result as WifiDirectTransferResult.Completed
            assertEquals(1, completed.attemptedCount)
            assertEquals(1, completed.succeededCount)
            assertEquals(0, completed.failedCount)
            assertFalse(completed.abortedDueToLinkLoss)
            assertEquals(listOf(51234), remoteHellos)

            val senderEntity = senderDb.envelopeDao().getEnvelopeById("wfd-e2e-sos-1")!!
            assertEquals(DtnDeliveryState.FORWARDED_TO_PEER.name, senderEntity.deliveryState)

            val receiverEntity = receiverDb.envelopeDao().getEnvelopeById("wfd-e2e-sos-1")!!
            assertEquals("gw-wfd-1", receiverEntity.recipientKeyId)
            assertTrue(ingested.any { it is MeshIngressOutcome.Enqueued })

            // Verify received DEC-06 wire envelope decrypts at gateway
            val parsed = (Dec06BinaryWireEnvelopeCodec().parse(receiverEntity.rawEnvelopeBytes)
                as com.resqnet.app.mesh.ingress.WireEnvelopeParseResult.Parsed).envelope
            val gwPort = CoordinatorGatewayDecryptionPort(
                coordinator = SecurityVerificationCoordinator(
                    signatureVerifier = TinkEd25519SignatureVerifier(),
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore()),
                ),
                hpkeDekCipher = hpkeCipher,
                payloadCipher = TinkAesGcmPayloadCipher(),
            )
            val gwRes = gwPort.verifyAndDecryptDec03(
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
                    claimedCategory = parsed.claimedCategory,
                    requestedOperation = parsed.requestedOperation,
                    decryptionKey = gwHandle,
                    encapsulatedDek = HpkeEncapsulatedDek(parsed.encapsulatedDekBytes()!!),
                    sealedPayload = AesGcmSealedPayload(parsed.nonceIvBytes(), parsed.encryptedPayloadBytes(), parsed.authTagBytes()),
                    hpkeContextInfo = DtnSecureSosSubmissionGateway.outboundHpkeContextInfoBytes(),
                    receivedCanonicalSignedBytes = parsed.canonicalSignedBytes(),
                ),
            )
            assertTrue(gwRes is GatewayDecryptionOutcome.Decrypted)
            (gwRes as GatewayDecryptionOutcome.Decrypted).use { plain ->
                val json = JSONObject(plain.toByteArray().decodeToString())
                assertEquals("FIRE", json.getString("emergency_category"))
                assertEquals("Wildfire near sector 4", json.getString("incident_description"))
            }
        } finally {
            receiver.stop()
        }
    }

    @Test
    fun midTransferSocketDropRollsBackDtnAndPurgesReceiverPartialChunksAndReconnectSucceeds() = runBlocking {
        val now = System.currentTimeMillis()
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })

        // Enqueue 2 valid messages
        val env1 = createSignedWireDtnEnvelope("wfd-drop-1", now, DtnPriority.CRITICAL)
        val env2 = createSignedWireDtnEnvelope("wfd-drop-2", now, DtnPriority.URGENT)
        senderQueue.enqueueOutboundEnvelope(env1)
        senderQueue.enqueueOutboundEnvelope(env2)

        // Mock server accepts chunk 0 and drops socket before chunk 1
        val dropServer = ServerSocket(0, 50, InetAddress.getLoopbackAddress())
        val serverTask = CompletableDeferred<Unit>()
        scope.launch {
            try {
                dropServer.accept().use { client ->
                    val input = DataInputStream(client.getInputStream())
                    val output = DataOutputStream(client.getOutputStream())
                    val recType = input.read()
                    assertEquals(WifiDirectWireFraming.RECORD_DATA_FRAME, recType)
                    val len = input.readInt()
                    val frame = ByteArray(len)
                    input.readFully(frame)
                    output.writeByte(WifiDirectWireFraming.ACK_AWAITING_MORE)
                    output.flush()
                    // Close abruptly without reading chunk 1
                }
            } finally {
                serverTask.complete(Unit)
            }
        }

        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 120)
        val sender = WifiDirectSocketSender(senderQueue, config = wfdConfig)
        val dropResult = sender.flushPendingToEndpoint(
            host = InetAddress.getLoopbackAddress(),
            port = dropServer.localPort,
        )
        serverTask.await()
        dropServer.close()

        assertTrue(dropResult is WifiDirectTransferResult.Completed)
        val dropCompleted = dropResult as WifiDirectTransferResult.Completed
        assertEquals(1, dropCompleted.attemptedCount)
        assertEquals(0, dropCompleted.succeededCount)
        assertEquals(1, dropCompleted.failedCount)
        assertTrue(dropCompleted.abortedDueToLinkLoss)

        // Message 1 rolled back to QUEUED_OFFLINE with retryCount=1; Message 2 stayed untouched with retryCount=0!
        val row1 = senderDb.envelopeDao().getEnvelopeById("wfd-drop-1")!!
        val row2 = senderDb.envelopeDao().getEnvelopeById("wfd-drop-2")!!
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, row1.deliveryState)
        assertEquals(1, row1.retryCount)
        assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, row2.deliveryState)
        assertEquals(0, row2.retryCount)

        // Also test receiver-side partial disconnect cleanup + malformed length rejection
        val reassembler = TransportFrameReassembler()
        val receiverBridge = createBridge(receiverDb, reassembler = reassembler)
        val receiver = WifiDirectSocketReceiver(
            ingressBridge = receiverBridge,
            coroutineScope = scope,
            config = wfdConfig,
            bindAddress = InetAddress.getLoopbackAddress(),
        )
        val started = receiver.start(
            object : WifiDirectSocketReceiver.Listener {
                override fun onReceiverStarted(boundPort: Int) = Unit
                override fun onReceiverFailed(cause: Exception) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            },
        ) as WifiDirectSocketReceiver.StartResult.Started

        try {
            // 1. Send 1st chunk of 2, then abruptly close TCP socket -> reassembler session must clear
            Socket(InetAddress.getLoopbackAddress(), started.boundPort).use { rawSock ->
                val out = DataOutputStream(rawSock.getOutputStream())
                val inp = DataInputStream(rawSock.getInputStream())
                val partialChunk = TransportFrameHeader.encodeFrame(100, 0, 2, ByteArray(50) { 1 })
                out.writeByte(WifiDirectWireFraming.RECORD_DATA_FRAME)
                out.writeInt(partialChunk.size)
                out.write(partialChunk)
                out.flush()
                assertEquals(WifiDirectWireFraming.ACK_AWAITING_MORE, inp.readUnsignedByte())
            }
            withTimeout(3_000L) {
                while (reassembler.activeSessionCount() > 0) {
                    kotlinx.coroutines.delay(10L)
                }
            }
            assertEquals(0, reassembler.activeSessionCount())

            // 2. Oversized TCP frame length header rejected without OOM or DB insert
            Socket(InetAddress.getLoopbackAddress(), started.boundPort).use { rawSock ->
                val out = DataOutputStream(rawSock.getOutputStream())
                val inp = DataInputStream(rawSock.getInputStream())
                out.writeByte(WifiDirectWireFraming.RECORD_DATA_FRAME)
                out.writeInt(999_999)
                out.flush()
                assertEquals(WifiDirectWireFraming.ACK_REJECTED, inp.readUnsignedByte())
            }
            assertEquals(0, receiverDb.envelopeDao().countEnvelopes())
        } finally {
            receiver.stop()
        }
    }

    @Test
    fun peerRejectedForgedOrDuplicatePacketDoesNotFalselyMarkDelivered() = runBlocking {
        val now = System.currentTimeMillis()
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })

        // Tamper signature byte in rawEnvelopeBytes so receiver rejects at SECURITY_VERIFICATION
        val validEnv = createSignedWireDtnEnvelope("wfd-forged-1", now, DtnPriority.CRITICAL)
        val tamperedWire = validEnv.rawEnvelopeBytes.copyOf().apply {
            this[size - 12] = (this[size - 12].toInt() xor 0xFF).toByte()
        }
        val forgedEnv = validEnv.copy(rawEnvelopeBytes = tamperedWire)
        senderQueue.enqueueOutboundEnvelope(forgedEnv)

        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 1400)
        val receiver = WifiDirectSocketReceiver(
            ingressBridge = createBridge(receiverDb),
            coroutineScope = scope,
            config = wfdConfig,
            bindAddress = InetAddress.getLoopbackAddress(),
        )
        val outcomes = Collections.synchronizedList(mutableListOf<MeshIngressOutcome>())
        val started = receiver.start(
            object : WifiDirectSocketReceiver.Listener {
                override fun onReceiverStarted(boundPort: Int) = Unit
                override fun onReceiverFailed(cause: Exception) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) {
                    outcomes.add(outcome)
                }
            },
        ) as WifiDirectSocketReceiver.StartResult.Started

        try {
            val sender = WifiDirectSocketSender(senderQueue, config = wfdConfig)
            val res = sender.flushPendingToEndpoint(
                host = InetAddress.getLoopbackAddress(),
                port = started.boundPort,
            ) as WifiDirectTransferResult.Completed

            assertEquals(1, res.attemptedCount)
            assertEquals(0, res.succeededCount)
            assertEquals(1, res.failedCount)
            assertFalse(res.abortedDueToLinkLoss)

            // Sender must roll back to QUEUED_OFFLINE (retryCount=1), NOT FORWARDED_TO_PEER or DELIVERED_TO_GATEWAY
            val senderRow = senderDb.envelopeDao().getEnvelopeById("wfd-forged-1")!!
            assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, senderRow.deliveryState)
            assertEquals(1, senderRow.retryCount)
            assertEquals(0, receiverDb.envelopeDao().countEnvelopes())
            assertTrue(outcomes.any { it is MeshIngressOutcome.Rejected && it.stage == MeshIngressStage.SECURITY_VERIFICATION })
        } finally {
            receiver.stop()
        }
    }

    @Test
    fun wifiDirectNodeHostBidirectionalReverseSyncViaGroupOwnerAndLifecycleRollback() = runBlocking {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_WIFI_DIRECT, true)
        shadowOf(context as Application).grantPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        @Suppress("DEPRECATION")
        wifiManager.setWifiEnabled(true)

        val now = System.currentTimeMillis()
        val goQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        goQueue.enqueueOutboundEnvelope(createSignedWireDtnEnvelope("go-to-client-1", now, DtnPriority.CRITICAL))

        val goBridge = createBridge(senderDb)
        val clientBridge = createBridge(receiverDb)
        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 512)

        val clientReceiver = WifiDirectSocketReceiver(
            ingressBridge = clientBridge,
            coroutineScope = scope,
            config = wfdConfig,
            bindAddress = InetAddress.getLoopbackAddress(),
        )
        val clientStarted = clientReceiver.start(
            object : WifiDirectSocketReceiver.Listener {
                override fun onReceiverStarted(boundPort: Int) = Unit
                override fun onReceiverFailed(cause: Exception) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            },
        ) as WifiDirectSocketReceiver.StartResult.Started

        val goDiscovery = FakeWfdDiscoveryController()
        val goConn = FakeWfdConnectionController()
        val goHost = WifiDirectNodeHost(
            config = wfdConfig,
            adapterManager = WifiDirectAdapterManager(context),
            socketReceiver = WifiDirectSocketReceiver(
                ingressBridge = goBridge,
                coroutineScope = scope,
                config = wfdConfig,
                bindAddress = InetAddress.getLoopbackAddress(),
            ),
            discoveryManager = WifiDirectDiscoveryManager(
                serviceInstanceName = "resqnet",
                serviceType = "_resqnet._tcp",
                adapterManager = WifiDirectAdapterManager(context),
                discoveryController = goDiscovery,
            ),
            connectionManager = WifiDirectConnectionManager(
                adapterManager = WifiDirectAdapterManager(context),
                controller = goConn,
            ),
            socketSender = WifiDirectSocketSender(goQueue, wfdConfig),
            coroutineScope = scope,
        )

        val transferDone = CompletableDeferred<WifiDirectTransferResult>()
        val report = goHost.start(
            object : WifiDirectNodeHost.Listener {
                override fun onReceiverStarted(boundPort: Int) = Unit
                override fun onReceiverFailed(cause: Exception) = Unit
                override fun onDiscoveryStarted() = Unit
                override fun onDiscoveryFailed(reasonCode: Int) = Unit
                override fun onPeerUpdated(peer: WifiDirectPeer) = Unit
                override fun onConnected(connectionInfo: WifiDirectConnectionInfo) = Unit
                override fun onConnectionFailed(reasonCode: Int) = Unit
                override fun onDisconnected() = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
                override fun onOutboundTransferCompleted(result: WifiDirectTransferResult) {
                    if (!transferDone.isCompleted) transferDone.complete(result)
                }
            },
            sdkInt = 35,
        )
        assertTrue(report.allAccepted)
        goDiscovery.callback!!.onStarted()
        assertTrue(goHost.isRunning())

        val goPort = goHost.socketReceiver.boundPort()!!
        try {
            // Client connects to Group Owner and sends PEER_HELLO with client's listen port (even with 0 client messages)
            val clientQueue = DtnQueueManager(receiverDb, currentTimeMillis = { now })
            val clientSender = WifiDirectSocketSender(clientQueue, wfdConfig)
            val helloRes = clientSender.flushPendingToEndpoint(
                host = InetAddress.getLoopbackAddress(),
                port = goPort,
                localListenPort = clientStarted.boundPort,
                sendHelloWhenQueueEmpty = true,
            )
            assertTrue(helloRes is WifiDirectTransferResult.Completed)

            // Group Owner automatically detects client's endpoint via PEER_HELLO and pushes "go-to-client-1"!
            val reverseResult = withTimeout(5_000L) { transferDone.await() }
            assertTrue(reverseResult is WifiDirectTransferResult.Completed)
            assertEquals(1, (reverseResult as WifiDirectTransferResult.Completed).succeededCount)
            assertNotNull(receiverDb.envelopeDao().getEnvelopeById("go-to-client-1"))
            assertEquals(
                DtnDeliveryState.FORWARDED_TO_PEER.name,
                senderDb.envelopeDao().getEnvelopeById("go-to-client-1")?.deliveryState,
            )
        } finally {
            goHost.stop()
            clientReceiver.stop()
            assertFalse(goHost.isRunning())
        }
    }

    @Test
    fun wifiDirectNodeHostP2pDisableSuspendsCleanlyAndReenableRestartsHost() = runBlocking {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_WIFI_DIRECT, true)
        shadowOf(context as Application).grantPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        @Suppress("DEPRECATION")
        wifiManager.setWifiEnabled(true)

        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 512)
        val discovery = FakeWfdDiscoveryController()
        val conn = FakeWfdConnectionController()
        val host = WifiDirectNodeHost(
            config = wfdConfig,
            adapterManager = WifiDirectAdapterManager(context),
            socketReceiver = WifiDirectSocketReceiver(
                ingressBridge = createBridge(receiverDb),
                coroutineScope = scope,
                config = wfdConfig,
                bindAddress = InetAddress.getLoopbackAddress(),
            ),
            discoveryManager = WifiDirectDiscoveryManager(
                serviceInstanceName = "resqnet",
                serviceType = "_resqnet._tcp",
                adapterManager = WifiDirectAdapterManager(context),
                discoveryController = discovery,
            ),
            connectionManager = WifiDirectConnectionManager(
                adapterManager = WifiDirectAdapterManager(context),
                controller = conn,
            ),
            coroutineScope = scope,
        )

        val p2pEvents = Collections.synchronizedList(mutableListOf<Boolean>())
        val listener = object : WifiDirectNodeHost.Listener {
            override fun onReceiverStarted(boundPort: Int) = Unit
            override fun onReceiverFailed(cause: Exception) = Unit
            override fun onDiscoveryStarted() = Unit
            override fun onDiscoveryFailed(reasonCode: Int) = Unit
            override fun onPeerUpdated(peer: WifiDirectPeer) = Unit
            override fun onConnected(connectionInfo: WifiDirectConnectionInfo) = Unit
            override fun onConnectionFailed(reasonCode: Int) = Unit
            override fun onDisconnected() = Unit
            override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            override fun onP2pStateChanged(enabled: Boolean) {
                p2pEvents += enabled
            }
        }

        val initialReport = host.start(listener, sdkInt = 35)
        assertTrue(initialReport.allAccepted)
        discovery.callback!!.onStarted()
        assertTrue(host.isRunning())

        // Duplicate start while already running returns Already* idempotently
        val duplicateReport = host.start(listener, sdkInt = 35)
        assertTrue(duplicateReport.allAccepted)
        assertEquals(WifiDirectSocketReceiver.StartResult.AlreadyRunning, duplicateReport.receiverResult)
        assertEquals(1, discovery.startCount)

        try {
            discovery.callback!!.onP2pStateChanged(false)
            assertFalse(host.isRunning())
            assertEquals(1, discovery.stopCount)
            assertEquals(listOf(false), p2pEvents)

            // Re-enable restores receiver, connection monitor, and discovery cleanly
            host.handleP2pStateChanged(true)
            discovery.callback!!.onStarted()
            assertTrue(host.isRunning())
            assertEquals(2, discovery.startCount)
            assertEquals(listOf(false, true), p2pEvents)
        } finally {
            host.stop()
        }
    }

    @Test
    fun wifiDirectNodeHostAppliesBackoffOnConnectionFailureAndFailsOverToAlternatePeer() = runBlocking {
        shadowOf(context.packageManager).setSystemFeature(PackageManager.FEATURE_WIFI_DIRECT, true)
        shadowOf(context as Application).grantPermissions(Manifest.permission.NEARBY_WIFI_DEVICES)
        val wifiManager = context.getSystemService(Context.WIFI_SERVICE) as WifiManager
        @Suppress("DEPRECATION")
        wifiManager.setWifiEnabled(true)

        val now = System.currentTimeMillis()
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        senderQueue.enqueueOutboundEnvelope(createSignedWireDtnEnvelope("wfd-failover-1", now, DtnPriority.URGENT))

        val wfdConfig = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 512)
        val discovery = FakeWfdDiscoveryController()
        val conn = FakeWfdConnectionController()
        var clockMillis = 1_000L
        val host = WifiDirectNodeHost(
            config = wfdConfig,
            adapterManager = WifiDirectAdapterManager(context),
            socketReceiver = WifiDirectSocketReceiver(
                ingressBridge = createBridge(receiverDb),
                coroutineScope = scope,
                config = wfdConfig,
                bindAddress = InetAddress.getLoopbackAddress(),
            ),
            discoveryManager = WifiDirectDiscoveryManager(
                serviceInstanceName = "resqnet",
                serviceType = "_resqnet._tcp",
                adapterManager = WifiDirectAdapterManager(context),
                discoveryController = discovery,
            ),
            connectionManager = WifiDirectConnectionManager(
                adapterManager = WifiDirectAdapterManager(context),
                controller = conn,
            ),
            socketSender = WifiDirectSocketSender(senderQueue, wfdConfig),
            coroutineScope = scope,
            peerCooldownMillis = 10_000L,
            elapsedRealtimeMillis = { clockMillis },
        )

        val failures = mutableListOf<Int>()
        host.start(
            object : WifiDirectNodeHost.Listener {
                override fun onReceiverStarted(boundPort: Int) = Unit
                override fun onReceiverFailed(cause: Exception) = Unit
                override fun onDiscoveryStarted() = Unit
                override fun onDiscoveryFailed(reasonCode: Int) = Unit
                override fun onPeerUpdated(peer: WifiDirectPeer) = Unit
                override fun onConnected(connectionInfo: WifiDirectConnectionInfo) = Unit
                override fun onConnectionFailed(reasonCode: Int) {
                    failures += reasonCode
                }
                override fun onDisconnected() = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            },
            sdkInt = 35,
        )
        discovery.callback!!.onStarted()

        try {
            // Primary peer discovered first -> initiates connection (state moves to CONNECTING)
            discovery.callback!!.onServicePeerFound("aa:bb:cc:dd:ee:01", 8988, 200L)
            assertEquals(listOf("aa:bb:cc:dd:ee:01"), conn.connectTargets)

            // Backup peer discovered while CONNECTING -> tracked in peersById without consuming cooldown
            discovery.callback!!.onServicePeerFound("aa:bb:cc:dd:ee:02", 8988, 100L)
            assertEquals(listOf("aa:bb:cc:dd:ee:01"), conn.connectTargets)

            // Async failure on primary should back it off and fail over to backup peer
            conn.callback!!.onConnectRequestFailed(0)
            assertEquals(listOf(0), failures)
            assertEquals(listOf("aa:bb:cc:dd:ee:01", "aa:bb:cc:dd:ee:02"), conn.connectTargets)
        } finally {
            host.stop()
        }
    }

    @Test
    fun wifiDirectSocketSenderRetriesTransientTcpConnectFailureAndDeliversEnvelope() = runBlocking {
        val now = System.currentTimeMillis()
        val senderQueue = DtnQueueManager(senderDb, currentTimeMillis = { now })
        senderQueue.enqueueOutboundEnvelope(createSignedWireDtnEnvelope("wfd-retry-1", now, DtnPriority.CRITICAL))

        val receiver = WifiDirectSocketReceiver(
            ingressBridge = createBridge(receiverDb),
            coroutineScope = scope,
            config = WifiDirectEndpointConfig(listenPort = 0, maxFrameBytes = 512),
            bindAddress = InetAddress.getLoopbackAddress(),
        )
        val started = receiver.start(
            object : WifiDirectSocketReceiver.Listener {
                override fun onReceiverStarted(boundPort: Int) = Unit
                override fun onReceiverFailed(cause: Exception) = Unit
                override fun onEnvelopeIngested(outcome: MeshIngressOutcome) = Unit
            },
        ) as WifiDirectSocketReceiver.StartResult.Started

        var connectCalls = 0
        val sender = WifiDirectSocketSender(
            dtnTransportBridge = senderQueue,
            config = WifiDirectEndpointConfig(listenPort = started.boundPort, maxFrameBytes = 512),
            socketFactory = {
                object : Socket() {
                    override fun connect(endpoint: java.net.SocketAddress?, timeout: Int) {
                        connectCalls++
                        if (connectCalls == 1) {
                            throw java.io.IOException("Simulated transient connect lag")
                        }
                        super.connect(endpoint, timeout)
                    }
                }
            },
        )

        try {
            val result = sender.flushPendingToEndpoint(
                host = InetAddress.getLoopbackAddress(),
                port = started.boundPort,
            )
            assertTrue(result is WifiDirectTransferResult.Completed)
            val completed = result as WifiDirectTransferResult.Completed
            assertEquals(1, completed.succeededCount)
            assertEquals(2, connectCalls)
            assertNotNull(receiverDb.envelopeDao().getEnvelopeById("wfd-retry-1"))
            assertEquals(
                DtnDeliveryState.FORWARDED_TO_PEER.name,
                senderDb.envelopeDao().getEnvelopeById("wfd-retry-1")?.deliveryState,
            )
        } finally {
            receiver.stop()
        }
    }

    private fun createBridge(
        db: DtnDatabase,
        reassembler: TransportFrameReassembler = TransportFrameReassembler(),
    ): MeshToDtnIngressBridge {
        val store = FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore(db, db.dedupDao()))
        val coordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(store),
        )
        return MeshToDtnIngressBridge(
            secureDtnIngress = SecureDtnIngress(db, CoordinatorMeshIncomingSecurityPort(coordinator)),
            wireEnvelopeParser = Dec06BinaryWireEnvelopeCodec(),
            frameReassembler = reassembler,
            validator = InboundEnvelopeValidator(),
        )
    }

    private fun createSignedWireDtnEnvelope(
        messageId: String,
        nowMillis: Long,
        priority: DtnPriority,
    ): DtnEnvelope {
        val tempDb = Room.inMemoryDatabaseBuilder(context, DtnDatabase::class.java)
            .allowMainThreadQueries()
            .build()
        try {
            val gwKeys = TinkHpkeSupport.generateRecipientKeyPair()
            val keyProtection = InMemoryAesProtectionProvider()
            val signingProvider = HybridEd25519SigningProvider(
                keyProtectionProvider = keyProtection,
                recordStore = InMemorySigningKeyRecordStore(),
                apiLevelProvider = { 30 },
                keystoreBackendProvider = { null },
            )
            val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore())
            val gateway = DtnSecureSosSubmissionGateway(
                sealer = OutboundSosSecuritySealer(
                    signingKeyManager = signingProvider,
                    messageSigner = signingProvider,
                    encryptionKeyProvider = ProvisionedRecipientEncryptionKeyProvider(
                        listOf(RecipientEncryptionKeyDescriptor(KeyId("gw-test"), EncryptionPublicKey(gwKeys.rawPublicKeyBytes))),
                    ),
                    dekGenerator = SecureRandomDekGenerator(),
                    payloadCipher = TinkAesGcmPayloadCipher(),
                    hpkeDekCipher = TinkHpkeDekCipher(hpkeManager),
                ),
                dtnQueueManager = DtnQueueManager(tempDb, currentTimeMillis = { nowMillis }),
                wireCodec = Dec06BinaryWireEnvelopeCodec(),
                ioDispatcher = Dispatchers.Unconfined,
            )
            runBlocking {
                val res = gateway.submit(
                    SosDraft(
                        messageId = messageId,
                        category = when (priority) {
                            DtnPriority.CRITICAL -> EmergencyCategory.MEDICAL
                            DtnPriority.URGENT -> EmergencyCategory.FLOOD
                            DtnPriority.ROUTINE -> EmergencyCategory.OTHER
                        },
                        description = "Test SOS $messageId",
                        creationTimeMillis = nowMillis,
                    ),
                )
                assertTrue(res is SosSubmissionResult.QueuedOffline)
            }
            return runBlocking { DtnEnvelope.fromEntity(tempDb.envelopeDao().getEnvelopeById(messageId)!!) }
        } finally {
            tempDb.close()
        }
    }

    private class FakeWfdDiscoveryController : WifiP2pDiscoveryController {
        var callback: WifiP2pDiscoveryController.Callback? = null
        var startCount: Int = 0
        var stopCount: Int = 0
        override fun start(
            serviceInstanceName: String,
            serviceType: String,
            advertisedPort: Int,
            callback: WifiP2pDiscoveryController.Callback,
        ) {
            startCount++
            this.callback = callback
        }

        override fun stop(callback: WifiP2pDiscoveryController.Callback) {
            stopCount++
        }
    }

    private class FakeWfdConnectionController : WifiP2pConnectionController {
        var callback: WifiP2pConnectionController.Callback? = null
        var connecting: Boolean = false
        val connectTargets: MutableList<String> = Collections.synchronizedList(mutableListOf())
        override fun startMonitoring(callback: WifiP2pConnectionController.Callback) {
            this.callback = callback
        }

        override fun connect(deviceAddress: String, callback: WifiP2pConnectionController.Callback) {
            connecting = true
            connectTargets += deviceAddress
        }

        override fun disconnect(callback: WifiP2pConnectionController.Callback) {
            connecting = false
        }

        override fun stopMonitoring(callback: WifiP2pConnectionController.Callback) {
            connecting = false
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
