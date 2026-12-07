package com.resqnet.app.ui.sos

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import com.resqnet.app.DtnInitializer
import com.resqnet.app.DtnResqnetApplication
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosDraftFactory
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.dtn.db.DtnDatabaseProvider
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.mesh.ingress.Dec06BinaryWireEnvelopeCodec
import com.resqnet.app.mesh.ingress.WireEnvelopeParseResult
import com.resqnet.app.security.config.LocalDemoTrustProvisioner
import com.resqnet.app.security.config.TrustConfigurationMode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.FileSigningKeyRecordStore
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.flow.first
import kotlinx.coroutines.runBlocking
import kotlinx.coroutines.withTimeout
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import org.junit.runner.RunWith
import org.robolectric.RobolectricTestRunner
import org.robolectric.annotation.Config
import java.io.File
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

@RunWith(RobolectricTestRunner::class)
@Config(sdk = [35], application = DtnResqnetApplication::class)
class SosSubmissionIntegrationTest {

    @After
    fun tearDown() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        app.startupRecoveryJob?.join()
        app.stopLocalGatewayServer()
        app.clearLocalDemoTrustMode()
        app.meshTransportCoordinator?.stop()
        DtnDatabaseProvider.resetForTesting()
    }

    @Test
    fun confirmAndSubmitSos_coldBootUnprovisioned_failsClosedWithoutRoomPersistence() = runBlocking {
        val app = ApplicationProvider.getApplicationContext<DtnResqnetApplication>()
        app.startupRecoveryJob?.join()
        assertEquals(TrustConfigurationMode.PRODUCTION_FAIL_CLOSED, app.trustStatus.value.mode)

        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { System.currentTimeMillis() },
                messageIdProvider = { "p0-unprovisioned-1" },
            ),
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
            submissionGateway = app.sosSubmissionGateway!!,
        )

        viewModel.onEmergencySelected("Medical")
        viewModel.onEmergencyMessageChanged("Needs urgent care")
        viewModel.onPrepareSos()

        assertTrue(viewModel.confirmAndSubmitSos())
        assertFalse(viewModel.confirmAndSubmitSos())

        val state = withTimeout(3_000L) {
            viewModel.uiState.first { it.submissionResult != null }
        }
        assertEquals(SosDeliveryState.REJECTED_OR_FAILED, state.deliveryState)
        assertTrue(state.submissionResult is SosSubmissionResult.Failed)
        assertTrue((state.submissionResult as SosSubmissionResult.Failed).isRetryable)
        assertNull(app.database!!.envelopeDao().getEnvelopeById("p0-unprovisioned-1"))
    }

    @Test
    fun confirmAndSubmitSos_provisionedDemoTrust_sealsPersistsInRoomAndRejectsDuplicateConfirmationAndDuplicateId() =
        runBlocking {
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

            var sequence = 0
            val viewModel = SosViewModel(
                draftFactory = SosDraftFactory(
                    timeProvider = { System.currentTimeMillis() },
                    messageIdProvider = {
                        sequence++
                        "p0-real-sos-1"
                    },
                ),
                coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
                submissionGateway = app.sosSubmissionGateway!!,
            )

            // 1. Successful SOS confirmation -> seals with Ed25519 + HPKE + AES-256-GCM and persists in Room
            viewModel.onEmergencySelected("Fire")
            viewModel.onEmergencyMessageChanged("Building smoke on floor 2")
            viewModel.onPrepareSos()
            assertTrue(viewModel.confirmAndSubmitSos())
            // Duplicate tap while sealing/queueing is in flight must be ignored cleanly
            assertFalse(viewModel.confirmAndSubmitSos())
            assertEquals(1, sequence)

            val uiState = withTimeout(3_000L) {
                viewModel.uiState.first { it.submissionResult != null }
            }
            assertEquals(SosDeliveryState.QUEUED_OFFLINE, uiState.deliveryState)
            assertEquals(
                SosSubmissionResult.QueuedOffline("p0-real-sos-1"),
                uiState.submissionResult,
            )

            val persisted = app.database!!.envelopeDao().getEnvelopeById("p0-real-sos-1")
            assertNotNull(persisted)
            assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, persisted!!.deliveryState)
            assertEquals(64, persisted.signature.size)
            assertEquals(12, persisted.nonceIv.size)
            assertEquals(16, persisted.authTag.size)
            assertEquals(LocalDemoTrustProvisioner.DEMO_GATEWAY_RECIPIENT_KEY_ID.value, persisted.recipientKeyId)
            assertTrue(persisted.encryptedPayload.isNotEmpty())
            assertTrue((persisted.encapsulatedDek?.size ?: 0) >= 32)
            assertTrue(Dec06BinaryWireEnvelopeCodec().parse(persisted.rawEnvelopeBytes) is WireEnvelopeParseResult.Parsed)

            // 2. Preparing a fresh confirmation with a colliding duplicate messageId returns non-retryable failure
            viewModel.onPrepareSos()
            assertTrue(viewModel.confirmAndSubmitSos())
            val dupState = withTimeout(3_000L) {
                viewModel.uiState.first { it.submissionResult != null }
            }
            assertEquals(SosDeliveryState.REJECTED_OR_FAILED, dupState.deliveryState)
            assertEquals(
                SosSubmissionResult.Failed(
                    messageId = "p0-real-sos-1",
                    deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                    isRetryable = false,
                ),
                dupState.submissionResult,
            )
            // Original DTN Room record remains intact
            assertNotNull(app.database!!.envelopeDao().getEnvelopeById("p0-real-sos-1"))
        }

    @Test
    fun confirmAndSubmitSos_provisionedDemoTrustWithBlankMessage_queuesOfflinePersistsAndRejectsDuplicates() =
        runBlocking {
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

            var sequence = 0
            val viewModel = SosViewModel(
                draftFactory = SosDraftFactory(
                    timeProvider = { System.currentTimeMillis() },
                    messageIdProvider = {
                        sequence++
                        "p0-blank-msg-1"
                    },
                ),
                coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
                submissionGateway = app.sosSubmissionGateway!!,
            )

            viewModel.onEmergencySelected("Medical")
            viewModel.onPrepareSos()
            assertTrue(viewModel.confirmAndSubmitSos())
            assertFalse(viewModel.confirmAndSubmitSos())
            assertEquals(1, sequence)

            val uiState = withTimeout(3_000L) {
                viewModel.uiState.first { it.submissionResult != null }
            }
            assertEquals(SosDeliveryState.QUEUED_OFFLINE, uiState.deliveryState)
            assertEquals(
                SosSubmissionResult.QueuedOffline("p0-blank-msg-1"),
                uiState.submissionResult,
            )

            val persisted = app.database!!.envelopeDao().getEnvelopeById("p0-blank-msg-1")
            assertNotNull(persisted)
            assertEquals(DtnDeliveryState.QUEUED_OFFLINE.name, persisted!!.deliveryState)

            // Duplicate submission protection continues working for blank-description SOS
            viewModel.onPrepareSos()
            assertTrue(viewModel.confirmAndSubmitSos())
            val dupState = withTimeout(3_000L) {
                viewModel.uiState.first { it.submissionResult != null }
            }
            assertEquals(SosDeliveryState.REJECTED_OR_FAILED, dupState.deliveryState)
            assertEquals(
                SosSubmissionResult.Failed(
                    messageId = "p0-blank-msg-1",
                    deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                    isRetryable = false,
                ),
                dupState.submissionResult,
            )
            assertNotNull(app.database!!.envelopeDao().getEnvelopeById("p0-blank-msg-1"))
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
