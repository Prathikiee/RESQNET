package com.resqnet.app.security.integration

import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.DekPayloadCipher
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.crypto.PlaintextPayload
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.ReplayFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.KeyAlias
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
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.replay.ReplayEntry
import com.resqnet.app.security.replay.ReplayRecordStore
import com.resqnet.app.security.replay.ReplayStoreRecordOutcome
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.AuthorizationOutcome
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import com.resqnet.app.security.verification.SecurityVerificationOutcome
import com.resqnet.app.security.verification.SecurityVerificationRequest
import com.resqnet.app.security.verification.SignatureOutcome
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class SecurityIntegrationContractsTest {

    private val verifier = TinkEd25519SignatureVerifier()

    @Test
    fun meshIncomingPortAllowsCiphertextForwardOnlyAndForcesReplayCheck() = runBlocking {
        val signingKeyPair = TinkEd25519Support.generateRawKeyPair()
        try {
            val senderPubKey = SigningPublicKey(signingKeyPair.rawPublicKeyBytes)
            val payload = "MESH-CANONICAL-FRAME".encodeToByteArray()
            val sig = SignatureBytes(
                TinkEd25519Support.signRaw(signingKeyPair.privateSeedBytes, signingKeyPair.rawPublicKeyBytes, payload),
            )
            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { 50_000L }),
            )
            val meshPort = CoordinatorMeshIncomingSecurityPort(coordinator)

            val requestWithReplay = SecurityVerificationRequest(
                senderPublicKey = senderPubKey,
                canonicalPayload = payload,
                signature = sig,
                claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
                replayCheckRequest = ReplayCheckRequest("mesh-msg-1", 49_000L, 120_000L),
            )

            val firstDecision = meshPort.verifyIncomingForRelay(requestWithReplay)
            assertTrue(firstDecision.isEligibleForRelayForwarding)
            assertEquals(RelayForwardingDisposition.ALLOW_CIPHERTEXT_FORWARD, firstDecision.forwardingDisposition)
            assertEquals(PayloadDecryptionOutcome.NOT_ATTEMPTED, firstDecision.verificationOutcome.payloadDecryptionOutcome)
            assertEquals(SecurityUiMessageCode.NONE, firstDecision.securityReport.uiMessageCode)
            assertNull(firstDecision.securityReport.suggestedFailureDeliveryState)

            // RelayVerificationDecision forbids ALLOW_CIPHERTEXT_FORWARD if payload decryption occurred or auth was NOT_EVALUATED
            var invariantRejectedDecryptedRelay = false
            try {
                RelayVerificationDecision(
                    messageId = "mesh-msg-1",
                    requestedOperation = SecurityOperation.SEND_SOS,
                    verificationOutcome = firstDecision.verificationOutcome.copy(
                        payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTED_SUCCESS,
                    ),
                    forwardingDisposition = RelayForwardingDisposition.ALLOW_CIPHERTEXT_FORWARD,
                    securityReport = firstDecision.securityReport,
                )
            } catch (_: IllegalArgumentException) {
                invariantRejectedDecryptedRelay = true
            }
            assertTrue(invariantRejectedDecryptedRelay)

            var invariantRejectedNotEvaluatedRelay = false
            try {
                RelayVerificationDecision(
                    messageId = "mesh-msg-1",
                    requestedOperation = SecurityOperation.SEND_SOS,
                    verificationOutcome = firstDecision.verificationOutcome.copy(
                        authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                    ),
                    forwardingDisposition = RelayForwardingDisposition.ALLOW_CIPHERTEXT_FORWARD,
                    securityReport = firstDecision.securityReport,
                )
            } catch (_: IllegalArgumentException) {
                invariantRejectedNotEvaluatedRelay = true
            }
            assertTrue(invariantRejectedNotEvaluatedRelay)

            var invariantRejectedBlankIdRelay = false
            try {
                RelayVerificationDecision(
                    messageId = "   ",
                    requestedOperation = SecurityOperation.SEND_SOS,
                    verificationOutcome = firstDecision.verificationOutcome,
                    forwardingDisposition = RelayForwardingDisposition.ALLOW_CIPHERTEXT_FORWARD,
                    securityReport = firstDecision.securityReport,
                )
            } catch (_: IllegalArgumentException) {
                invariantRejectedBlankIdRelay = true
            }
            assertTrue(invariantRejectedBlankIdRelay)

            // Replayed frame -> rejected for relay forwarding
            val replayDecision = meshPort.verifyIncomingForRelay(requestWithReplay)
            assertFalse(replayDecision.isEligibleForRelayForwarding)
            assertEquals(RelayForwardingDisposition.REJECT_DROP, replayDecision.forwardingDisposition)
            assertEquals(ReplayOutcome.REPLAY_DETECTED, replayDecision.verificationOutcome.replayOutcome)
            assertEquals(SecurityUiMessageCode.REPLAY_REJECTED, replayDecision.securityReport.uiMessageCode)
            assertEquals(SosDeliveryState.REJECTED_OR_FAILED, replayDecision.securityReport.suggestedFailureDeliveryState)

            // Missing replay metadata -> fails closed
            val missingIdDecision = meshPort.verifyIncomingForRelay(
                SecurityVerificationRequest(
                    senderPublicKey = senderPubKey,
                    canonicalPayload = payload,
                    signature = sig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = null,
                ),
            )
            assertFalse(missingIdDecision.isEligibleForRelayForwarding)
            assertEquals(RelayForwardingDisposition.REJECT_DROP, missingIdDecision.forwardingDisposition)
            assertEquals(SecurityUiMessageCode.INVALID_INPUT_OR_SIGNATURE, missingIdDecision.securityReport.uiMessageCode)
        } finally {
            signingKeyPair.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun replayStoreAdapterSanitizesUnhandledPersistenceExceptionsAndRejectsBadPurgeTime() = runBlocking {
        val throwingStore = object : ReplayRecordStore {
            override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> {
                throw RuntimeException("SQLITE_FULL: /data/user/0/com.resqnet.app/databases/dtn.db")
            }

            override suspend fun purgeExpired(nowMillis: Long): SecurityOutcome<Int> {
                throw IllegalStateException("Corrupt DB handle path=/secret/db")
            }
        }
        val adapter = FailClosedReplayRecordStoreAdapter(throwingStore)

        val recordResult = adapter.recordIfAbsent(ReplayEntry("m1", 100L, 500L))
        assertTrue(recordResult is SecurityOutcome.Failure)
        val recordFailure = (recordResult as SecurityOutcome.Failure).failure
        assertEquals(SecurityFailureCode.UNSUPPORTED_OPERATION, recordFailure.code)
        assertFalse(recordFailure.safeMessage.contains("dtn.db"))

        val purgeNegative = adapter.purgeExpired(-5L)
        assertTrue(purgeNegative is SecurityOutcome.Failure)

        val purgeError = adapter.purgeExpired(100L)
        assertTrue(purgeError is SecurityOutcome.Failure)
        assertFalse((purgeError as SecurityOutcome.Failure).failure.safeMessage.contains("/secret/db"))

        // Failed or early expiry cleanup must NOT permit replays of active messages, and invalid purge counts fail closed
        val backingStore = InMemoryReplayRecordStore()
        var failPurge = false
        var returnNegativePurgeCount = false
        val guardedAdapter = FailClosedReplayRecordStoreAdapter(
            object : ReplayRecordStore {
                override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> =
                    backingStore.recordIfAbsent(entry)

                override suspend fun purgeExpired(nowMillis: Long): SecurityOutcome<Int> {
                    if (failPurge) {
                        throw IllegalStateException("Transient storage error during purge")
                    }
                    if (returnNegativePurgeCount) {
                        return SecurityOutcome.Success(-1)
                    }
                    return backingStore.purgeExpired(nowMillis)
                }
            },
        )
        assertEquals(
            SecurityOutcome.Success(ReplayStoreRecordOutcome.RecordedAsNew),
            guardedAdapter.recordIfAbsent(ReplayEntry("m-active", firstSeenTimeMillis = 100L, expiresAtMillis = 500L)),
        )
        assertEquals(SecurityOutcome.Success(0), guardedAdapter.purgeExpired(499L))
        failPurge = true
        assertTrue(guardedAdapter.purgeExpired(600L) is SecurityOutcome.Failure)
        failPurge = false
        returnNegativePurgeCount = true
        assertTrue(guardedAdapter.purgeExpired(600L) is SecurityOutcome.Failure)
        returnNegativePurgeCount = false
        val activeReplayCheck = guardedAdapter.recordIfAbsent(ReplayEntry("m-active", firstSeenTimeMillis = 200L, expiresAtMillis = 500L))
        assertTrue(activeReplayCheck is SecurityOutcome.Success)
        assertTrue((activeReplayCheck as SecurityOutcome.Success).value is ReplayStoreRecordOutcome.AlreadySeen)
    }

    @Test
    fun replayStoreAdapterPropagatesCancellationAndFatalErrors() = runBlocking {
        class ControlledAdapterFatalError(message: String) : Error(message)

        val cancellingStore = object : ReplayRecordStore {
            override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> {
                throw CancellationException("Record cancelled")
            }

            override suspend fun purgeExpired(nowMillis: Long): SecurityOutcome<Int> {
                throw CancellationException("Purge cancelled")
            }
        }
        val cancellingAdapter = FailClosedReplayRecordStoreAdapter(cancellingStore)

        var recordCancelled = false
        try {
            cancellingAdapter.recordIfAbsent(ReplayEntry("m-cancel", 100L, 500L))
        } catch (_: CancellationException) {
            recordCancelled = true
        }
        assertTrue(recordCancelled)

        var purgeCancelled = false
        try {
            cancellingAdapter.purgeExpired(100L)
        } catch (_: CancellationException) {
            purgeCancelled = true
        }
        assertTrue(purgeCancelled)

        val fatalStore = object : ReplayRecordStore {
            override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> {
                throw ControlledAdapterFatalError("Fatal record error")
            }

            override suspend fun purgeExpired(nowMillis: Long): SecurityOutcome<Int> {
                throw ControlledAdapterFatalError("Fatal purge error")
            }
        }
        val fatalAdapter = FailClosedReplayRecordStoreAdapter(fatalStore)

        var recordFatal = false
        try {
            fatalAdapter.recordIfAbsent(ReplayEntry("m-fatal", 100L, 500L))
        } catch (_: ControlledAdapterFatalError) {
            recordFatal = true
        }
        assertTrue(recordFatal)

        var purgeFatal = false
        try {
            fatalAdapter.purgeExpired(100L)
        } catch (_: ControlledAdapterFatalError) {
            purgeFatal = true
        }
        assertTrue(purgeFatal)
    }

    @Test
    fun gatewayDecryptionPropagatesCancellationAndFatalErrorsWhileCleaningDekAndPlaintext() = runBlocking {
        class ControlledGatewayFatalError(message: String) : Error(message)

        val signingKeyPair = TinkEd25519Support.generateRawKeyPair()
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
            InMemoryAesKeyProtectionProvider(),
            InMemoryHpkeKeyRecordStore(),
        )
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)
        val dekGenerator = SecureRandomDekGenerator()
        val aeadCipher = TinkAesGcmPayloadCipher()

        try {
            val senderPub = SigningPublicKey(signingKeyPair.rawPublicKeyBytes)
            val gatewayHandle = DecryptionKeyHandle(KeyAlias("gw.exception.hardening"))
            val gatewayPub = (hpkeManager.getOrCreateRecipientKey(gatewayHandle) as SecurityOutcome.Success).value.publicKey!!
            val plaintext = "GATEWAY-EXCEPTION-OWNERSHIP-TEST".encodeToByteArray()
            val aad = "HDR|V1|EXC".encodeToByteArray()
            val contextInfo = "RESQNET|HPKE|EXC".encodeToByteArray()
            val signedHeader = "SIGNED-HEADER-EXC".encodeToByteArray()
            val sig = SignatureBytes(
                TinkEd25519Support.signRaw(signingKeyPair.privateSeedBytes, signingKeyPair.rawPublicKeyBytes, signedHeader),
            )
            val (sealedPayload, encapDek) = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
                val sealed = (aeadCipher.encrypt(dek, plaintext, aad) as SecurityOutcome.Success).value
                val encap = (hpkeCipher.encapsulateDek(gatewayPub, dek, contextInfo) as SecurityOutcome.Success).value
                sealed to encap
            }

            fun makeRequest(msgId: String): GatewayDecryptionRequest = GatewayDecryptionRequest(
                verificationRequest = SecurityVerificationRequest(
                    senderPublicKey = senderPub,
                    canonicalPayload = signedHeader,
                    signature = sig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest(msgId, 49_000L, 120_000L),
                ),
                decryptionKey = gatewayHandle,
                encapsulatedDek = encapDek,
                sealedPayload = sealedPayload,
                hpkeContextInfo = contextInfo,
                payloadAssociatedData = aad,
            )

            val trackedDeks = mutableListOf<SecretKeyMaterial>()
            val trackingHpkeCipher = object : com.resqnet.app.security.crypto.HpkeDekCipher {
                override suspend fun encapsulateDek(
                    recipientPublicKey: com.resqnet.app.security.key.EncryptionPublicKey,
                    dek: SecretKeyMaterial,
                    contextInfo: ByteArray?,
                ) = hpkeCipher.encapsulateDek(recipientPublicKey, dek, contextInfo)

                override suspend fun decapsulateDek(
                    recipientKey: DecryptionKeyHandle,
                    encapsulatedDek: HpkeEncapsulatedDek,
                    contextInfo: ByteArray?,
                ): SecurityOutcome<SecretKeyMaterial> {
                    val outcome = hpkeCipher.decapsulateDek(recipientKey, encapsulatedDek, contextInfo)
                    if (outcome is SecurityOutcome.Success) {
                        trackedDeks.add(outcome.value)
                    }
                    return outcome
                }
            }

            // 1. Cancellation during payloadCipher.decrypt wipes DEK and propagates CancellationException
            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { 50_000L }),
            )
            val cancellingCipher = object : DekPayloadCipher {
                override suspend fun encrypt(dek: SecretKeyMaterial, plaintext: ByteArray, associatedData: ByteArray?) =
                    aeadCipher.encrypt(dek, plaintext, associatedData)

                override suspend fun decrypt(
                    dek: SecretKeyMaterial,
                    encryptedData: AesGcmSealedPayload,
                    associatedData: ByteArray?,
                ): SecurityOutcome<ByteArray> = throw CancellationException("Gateway decrypt cancelled")
            }
            var cancelPropagated = false
            try {
                CoordinatorGatewayDecryptionPort(coordinator, trackingHpkeCipher, cancellingCipher)
                    .verifyAndDecrypt(makeRequest("gw-cancel-1"))
            } catch (_: CancellationException) {
                cancelPropagated = true
            }
            assertTrue(cancelPropagated)
            assertEquals(1, trackedDeks.size)
            assertTrue(trackedDeks[0].isClosed)

            // 2. Fatal Error during payloadCipher.decrypt wipes DEK and propagates Error
            val fatalCipher = object : DekPayloadCipher {
                override suspend fun encrypt(dek: SecretKeyMaterial, plaintext: ByteArray, associatedData: ByteArray?) =
                    aeadCipher.encrypt(dek, plaintext, associatedData)

                override suspend fun decrypt(
                    dek: SecretKeyMaterial,
                    encryptedData: AesGcmSealedPayload,
                    associatedData: ByteArray?,
                ): SecurityOutcome<ByteArray> = throw ControlledGatewayFatalError("Controlled fatal cipher error")
            }
            var fatalPropagated = false
            try {
                CoordinatorGatewayDecryptionPort(coordinator, trackingHpkeCipher, fatalCipher)
                    .verifyAndDecrypt(makeRequest("gw-fatal-1"))
            } catch (_: ControlledGatewayFatalError) {
                fatalPropagated = true
            }
            assertTrue(fatalPropagated)
            assertEquals(2, trackedDeks.size)
            assertTrue(trackedDeks[1].isClosed)

            // 3. Ownership cleanup when caller throws inside Decrypted.use {}
            val okOutcome = CoordinatorGatewayDecryptionPort(coordinator, trackingHpkeCipher, aeadCipher)
                .verifyAndDecrypt(makeRequest("gw-owned-ok")) as GatewayDecryptionOutcome.Decrypted
            assertEquals(3, trackedDeks.size)
            assertTrue(trackedDeks[2].isClosed)
            lateinit var exposedBuffer: ByteArray
            var callerErrorPropagated = false
            try {
                okOutcome.use { dec ->
                    dec.useBytes { buf ->
                        exposedBuffer = buf
                        assertArrayEquals(plaintext, buf)
                        throw IllegalStateException("Simulated downstream caller failure")
                    }
                }
            } catch (_: IllegalStateException) {
                callerErrorPropagated = true
            }
            assertTrue(callerErrorPropagated)
            assertTrue(okOutcome.isClosed)
            assertTrue(exposedBuffer.all { it == 0.toByte() })
        } finally {
            signingKeyPair.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun gatewayDecryptionPortVerifiesBeforeDecryptingAndRejectsTamperedInputsCleanly() = runBlocking {
        val signingKeyPair = TinkEd25519Support.generateRawKeyPair()
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
            InMemoryAesKeyProtectionProvider(),
            InMemoryHpkeKeyRecordStore(),
        )
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)
        val dekGenerator = SecureRandomDekGenerator()
        val aeadCipher = TinkAesGcmPayloadCipher()

        try {
            val senderPub = SigningPublicKey(signingKeyPair.rawPublicKeyBytes)
            val gatewayHandle = DecryptionKeyHandle(KeyAlias("gw.decrypt.1"))
            val gatewayPub = (hpkeManager.getOrCreateRecipientKey(gatewayHandle) as SecurityOutcome.Success).value.publicKey!!

            val secretIncidentText = "MEDICAL:LAT=12.9716:LON=77.5946:VICTIM_NAME=CONFIDENTIAL"
            val plaintext = secretIncidentText.encodeToByteArray()
            val aad = "HDR|V1|GW-BOUND".encodeToByteArray()
            val contextInfo = "RESQNET|HPKE|GW".encodeToByteArray()
            val signedHeader = "SIGNED-ENVELOPE-CANONICAL".encodeToByteArray()
            val signature = SignatureBytes(
                TinkEd25519Support.signRaw(signingKeyPair.privateSeedBytes, signingKeyPair.rawPublicKeyBytes, signedHeader),
            )

            val (sealedPayload, encapDek) = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
                val sealed = (aeadCipher.encrypt(dek, plaintext, aad) as SecurityOutcome.Success).value
                val encap = (hpkeCipher.encapsulateDek(gatewayPub, dek, contextInfo) as SecurityOutcome.Success).value
                sealed to encap
            }

            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { 50_000L }),
            )
            val gatewayPort = CoordinatorGatewayDecryptionPort(coordinator, hpkeCipher, aeadCipher)

            // 1. Tampered signature -> rejected BEFORE HPKE/AES decryption
            val badSig = SignatureBytes(signature.toByteArray().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() })
            val badSigResult = gatewayPort.verifyAndDecrypt(
                GatewayDecryptionRequest(
                    verificationRequest = SecurityVerificationRequest(
                        senderPublicKey = senderPub,
                        canonicalPayload = signedHeader,
                        signature = badSig,
                        claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                        requestedOperation = SecurityOperation.SEND_SOS,
                        replayCheckRequest = ReplayCheckRequest("gw-msg-bad-sig", 49_000L, 120_000L),
                    ),
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = encapDek,
                    sealedPayload = sealedPayload,
                    hpkeContextInfo = contextInfo,
                    payloadAssociatedData = aad,
                ),
            )
            assertTrue(badSigResult is GatewayDecryptionOutcome.Rejected)
            assertEquals(PayloadDecryptionOutcome.NOT_ATTEMPTED, badSigResult.verificationOutcome.payloadDecryptionOutcome)
            assertFalse(badSigResult.toString().contains(secretIncidentText))

            // 2. Tampered AES ciphertext -> rejected with DECRYPTION_FAILED and sanitized report
            val badSealed = AesGcmSealedPayload(
                nonce = sealedPayload.nonceBytes(),
                ciphertext = sealedPayload.ciphertextBytes().apply { this[0] = (this[0].toInt() xor 0x01).toByte() },
                authenticationTag = sealedPayload.authenticationTagBytes(),
            )
            val badCtResult = gatewayPort.verifyAndDecrypt(
                GatewayDecryptionRequest(
                    verificationRequest = SecurityVerificationRequest(
                        senderPublicKey = senderPub,
                        canonicalPayload = signedHeader,
                        signature = signature,
                        claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                        requestedOperation = SecurityOperation.SEND_SOS,
                        replayCheckRequest = ReplayCheckRequest("gw-msg-bad-ct", 49_000L, 120_000L),
                    ),
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = encapDek,
                    sealedPayload = badSealed,
                    hpkeContextInfo = contextInfo,
                    payloadAssociatedData = aad,
                ),
            )
            assertTrue(badCtResult is GatewayDecryptionOutcome.Rejected)
            assertEquals(PayloadDecryptionOutcome.DECRYPTION_FAILED, badCtResult.verificationOutcome.payloadDecryptionOutcome)
            assertEquals(SecurityUiMessageCode.DECRYPTION_FAILED, badCtResult.securityReport.uiMessageCode)
            assertEquals(SosDeliveryState.REJECTED_OR_FAILED, badCtResult.securityReport.suggestedFailureDeliveryState)

            // 3. Valid gateway verification and decryption -> succeeds cleanly with closeable wipeable container
            val successResult = gatewayPort.verifyAndDecrypt(
                GatewayDecryptionRequest(
                    verificationRequest = SecurityVerificationRequest(
                        senderPublicKey = senderPub,
                        canonicalPayload = signedHeader,
                        signature = signature,
                        claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                        requestedOperation = SecurityOperation.SEND_SOS,
                        replayCheckRequest = ReplayCheckRequest("gw-msg-ok", 49_000L, 120_000L),
                    ),
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = encapDek,
                    sealedPayload = sealedPayload,
                    hpkeContextInfo = contextInfo,
                    payloadAssociatedData = aad,
                ),
            )
            assertTrue(successResult is GatewayDecryptionOutcome.Decrypted)
            val decrypted = successResult as GatewayDecryptionOutcome.Decrypted
            assertFalse(decrypted.isClosed)
            assertEquals(plaintext.size, decrypted.sizeBytes)
            assertArrayEquals(plaintext, decrypted.toByteArray())
            assertEquals(PayloadDecryptionOutcome.DECRYPTED_SUCCESS, decrypted.verificationOutcome.payloadDecryptionOutcome)
            assertEquals(SecurityUiMessageCode.NONE, decrypted.securityReport.uiMessageCode)
            assertNull(decrypted.securityReport.suggestedFailureDeliveryState)
            assertFalse(decrypted.toString().contains(secretIncidentText))

            lateinit var backingSlice: ByteArray
            decrypted.use { result ->
                result.useBytes { borrowed ->
                    backingSlice = borrowed
                    assertArrayEquals(plaintext, borrowed)
                }
                // Mutating defensive copy must not mutate holder before close
                val copy = result.toByteArray()
                copy.fill(0)
                assertArrayEquals(plaintext, result.toByteArray())
            }
            // Backing buffer wiped in place on close; repeated close/wipe is idempotent
            assertTrue(decrypted.isClosed)
            assertTrue(backingSlice.all { it == 0.toByte() })
            decrypted.close()
            decrypted.wipe()
            assertTrue(decrypted.isClosed)
            assertFalse(decrypted.toString().contains(secretIncidentText))

            // Accessing data after close must fail safely
            assertThrowsIllegalState { decrypted.toByteArray() }
            assertThrowsIllegalState { decrypted.sizeBytes }
            assertThrowsIllegalState { decrypted.useBytes { } }

            // 4. PlaintextPayload convenience overload wipes intermediate decrypted array & preserves non-empty payload
            (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
                lateinit var trackedIntermediate: ByteArray
                val trackingCipher = object : DekPayloadCipher {
                    override suspend fun encrypt(
                        dek: SecretKeyMaterial,
                        plaintext: ByteArray,
                        associatedData: ByteArray?,
                    ): SecurityOutcome<AesGcmSealedPayload> = aeadCipher.encrypt(dek, plaintext, associatedData)

                    override suspend fun decrypt(
                        dek: SecretKeyMaterial,
                        encryptedData: AesGcmSealedPayload,
                        associatedData: ByteArray?,
                    ): SecurityOutcome<ByteArray> {
                        val res = aeadCipher.decrypt(dek, encryptedData, associatedData)
                        if (res is SecurityOutcome.Success) {
                            trackedIntermediate = res.value
                        }
                        return res
                    }
                }
                val sealedForOverload = (trackingCipher.encrypt(dek, PlaintextPayload(plaintext), null) as SecurityOutcome.Success).value
                val recoveredOverload = (trackingCipher.decryptToPlaintextPayload(dek, sealedForOverload, null) as SecurityOutcome.Success).value
                assertArrayEquals(plaintext, recoveredOverload.toByteArray())
                assertTrue(trackedIntermediate.all { it == 0.toByte() })
            }
        } finally {
            signingKeyPair.privateSeedBytes.fill(0)
        }
    }

    private inline fun assertThrowsIllegalState(block: () -> Unit) {
        var threw = false
        try {
            block()
        } catch (_: IllegalStateException) {
            threw = true
        }
        assertTrue(threw)
    }

    @Test
    fun sanitizerMapsExpiredAndAuthenticationFailuresCleanlyWithoutControlChars() {
        val expiredReport = SecurityFailureSanitizer.fromFailure(
            ReplayFailure(SecurityFailureCode.MESSAGE_EXPIRED, "Expired\nwith\tcontrol\u0000chars"),
        )
        assertEquals(SecurityUiMessageCode.MESSAGE_EXPIRED, expiredReport.uiMessageCode)
        assertEquals(SosDeliveryState.EXPIRED, expiredReport.suggestedFailureDeliveryState)
        assertFalse(expiredReport.sanitizedMessage!!.any { it.isISOControl() })

        val badSigReport = SecurityFailureSanitizer.fromFailure(
            AuthenticationFailure(SecurityFailureCode.INVALID_SIGNATURE, "Signature invalid"),
        )
        assertEquals(SecurityUiMessageCode.INVALID_INPUT_OR_SIGNATURE, badSigReport.uiMessageCode)
        assertEquals(SosDeliveryState.REJECTED_OR_FAILED, badSigReport.suggestedFailureDeliveryState)
    }

    @Test
    fun gatewayDecryptionModelsEnforceSecurityInvariantsOnDirectConstructionAndStage5Failure() = runBlocking {
        val validOutcome = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
            payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTED_SUCCESS,
            replayOutcome = ReplayOutcome.CLEAR,
            senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            failure = null,
        )
        val report = SecurityFailureSanitizer.toReport(validOutcome)

        // GatewayDecryptionOutcome.Decrypted.fromCopy must reject unverified, unauthorized, non-clear, or non-decrypted outcomes
        val invalidOutcomes = listOf(
            validOutcome.copy(
                signatureOutcome = SignatureOutcome.UNVERIFIED,
                authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
            ),
            validOutcome.copy(
                authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
            ),
            validOutcome.copy(
                replayOutcome = ReplayOutcome.NOT_CHECKED,
            ),
            validOutcome.copy(
                payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
            ),
        )
        for (badOutcome in invalidOutcomes) {
            var rejected = false
            try {
                GatewayDecryptionOutcome.Decrypted.fromCopy(
                    plaintext = byteArrayOf(1, 2, 3),
                    verificationOutcome = badOutcome,
                    securityReport = report,
                )
            } catch (_: IllegalArgumentException) {
                rejected = true
            }
            assertTrue("Expected Decrypted.fromCopy to reject $badOutcome", rejected)
        }

        // GatewayDecryptionOutcome.Rejected must reject DECRYPTED_SUCCESS
        var rejectedSuccessClaim = false
        try {
            GatewayDecryptionOutcome.Rejected(validOutcome, report)
        } catch (_: IllegalArgumentException) {
            rejectedSuccessClaim = true
        }
        assertTrue(rejectedSuccessClaim)

        // CoordinatorGatewayDecryptionPort normalizes unexpected Stage 5 HPKE failure categories cleanly
        val signingKeyPair = TinkEd25519Support.generateRawKeyPair()
        try {
            val pub = SigningPublicKey(signingKeyPair.rawPublicKeyBytes)
            val signed = "GW-STAGE5-NORM".encodeToByteArray()
            val sig = SignatureBytes(
                TinkEd25519Support.signRaw(signingKeyPair.privateSeedBytes, signingKeyPair.rawPublicKeyBytes, signed),
            )
            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { 50_000L }),
            )
            val oddHpkeCipher = object : com.resqnet.app.security.crypto.HpkeDekCipher {
                override suspend fun encapsulateDek(
                    recipientPublicKey: com.resqnet.app.security.key.EncryptionPublicKey,
                    dek: SecretKeyMaterial,
                    contextInfo: ByteArray?,
                ) = throw AssertionError("Unused")

                override suspend fun decapsulateDek(
                    recipientKey: DecryptionKeyHandle,
                    encapsulatedDek: HpkeEncapsulatedDek,
                    contextInfo: ByteArray?,
                ): SecurityOutcome<SecretKeyMaterial> = SecurityOutcome.Failure(
                    AuthorizationFailure(SecurityFailureCode.UNAUTHORIZED_SENDER, "Unexpected category"),
                )
            }
            val result = CoordinatorGatewayDecryptionPort(coordinator, oddHpkeCipher, TinkAesGcmPayloadCipher())
                .verifyAndDecrypt(
                    GatewayDecryptionRequest(
                        verificationRequest = SecurityVerificationRequest(
                            senderPublicKey = pub,
                            canonicalPayload = signed,
                            signature = sig,
                            claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                            requestedOperation = SecurityOperation.SEND_SOS,
                            replayCheckRequest = ReplayCheckRequest("gw-norm-1", 49_000L, 120_000L),
                        ),
                        decryptionKey = DecryptionKeyHandle(KeyAlias("gw.norm")),
                        encapsulatedDek = HpkeEncapsulatedDek(ByteArray(80) { 0x11 }),
                        sealedPayload = AesGcmSealedPayload(ByteArray(12) { 1 }, ByteArray(16) { 2 }, ByteArray(16) { 3 }),
                    ),
                )
            assertTrue(result is GatewayDecryptionOutcome.Rejected)
            assertEquals(PayloadDecryptionOutcome.DECRYPTION_FAILED, result.verificationOutcome.payloadDecryptionOutcome)
            assertEquals(SecurityFailureCode.DECRYPTION_FAILED, result.verificationOutcome.failure?.code)
        } finally {
            signingKeyPair.privateSeedBytes.fill(0)
        }
    }

    /**
     * Minimal Phase 6 unit test double for Phase 2.2A [KeyProtectionProvider].
     */
    private class InMemoryAesKeyProtectionProvider : KeyProtectionProvider {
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
