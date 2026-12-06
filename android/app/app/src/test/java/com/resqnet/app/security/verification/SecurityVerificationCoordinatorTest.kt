package com.resqnet.app.security.verification

import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.SignatureVerificationResult
import com.resqnet.app.security.crypto.SignatureVerificationStatus
import com.resqnet.app.security.crypto.SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.replay.ReplayEntry
import com.resqnet.app.security.replay.ReplayRecordStore
import com.resqnet.app.security.replay.ReplayStoreRecordOutcome
import com.resqnet.app.security.trust.AuthorizationStatus
import com.resqnet.app.security.trust.CredentialValidationResult
import com.resqnet.app.security.trust.CredentialValidationStatus
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.InMemoryOfflineRevocationChecker
import com.resqnet.app.security.trust.ResponderCredentialValidator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderAuthorizationDecision
import com.resqnet.app.security.trust.SenderAuthorizationRequest
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.trust.SenderTrustEvaluator
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityVerificationCoordinatorTest {

    private val verifier = TinkEd25519SignatureVerifier()

    @Test
    fun anonymousAndRegisteredCitizenSosPassPipelineWithoutResponderPrivileges() = runBlocking {
        val keyPair = TinkEd25519Support.generateRawKeyPair()
        try {
            val pubKey = SigningPublicKey(keyPair.rawPublicKeyBytes)
            val payload = "RESQNET:SOS:CITIZEN:V1".encodeToByteArray()
            val signature = SignatureBytes(
                TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, payload),
            )

            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { 20_000L }),
            )

            val anonReport = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = pubKey,
                    canonicalPayload = payload,
                    signature = signature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest("sos-anon-1", 19_000L, 60_000L),
                ),
            )
            assertEquals(SecurityOperation.SEND_SOS, anonReport.requestedOperation)
            assertTrue(anonReport.isSignatureValid)
            assertTrue(anonReport.isSenderAuthorized)
            assertTrue(anonReport.isEligibleForRelayForwarding)
            assertFalse(anonReport.responderPrivilegesGranted)
            assertFalse(anonReport.outcome.provesRealWorldIdentity)
            assertEquals(PayloadDecryptionOutcome.NOT_ATTEMPTED, anonReport.outcome.payloadDecryptionOutcome)
            assertNull(anonReport.outcome.failure)

            val regReport = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = pubKey,
                    canonicalPayload = payload,
                    signature = signature,
                    claimedCategory = SenderCategory.REGISTERED_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest("sos-reg-1", 19_000L, 60_000L),
                ),
            )
            assertTrue(regReport.isEligibleForRelayForwarding)
            assertFalse(regReport.responderPrivilegesGranted)
            assertEquals(SenderCategory.REGISTERED_CITIZEN, regReport.outcome.senderCategory)
        } finally {
            keyPair.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun invalidSignatureFailsBeforePoisoningReplayStore() = runBlocking {
        val keyPair = TinkEd25519Support.generateRawKeyPair()
        try {
            val pubKey = SigningPublicKey(keyPair.rawPublicKeyBytes)
            val payload = "RESQNET:SOS:INTEGRITY".encodeToByteArray()
            val validSig = TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, payload)
            val forgedSig = validSig.copyOf().apply { this[0] = (this[0].toInt() xor 0xFF).toByte() }

            val replayStore = InMemoryReplayRecordStore()
            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 20_000L }),
            )

            val forgedReport = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = pubKey,
                    canonicalPayload = payload,
                    signature = SignatureBytes(forgedSig),
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest("msg-protected-id", 19_000L, 60_000L),
                ),
            )
            assertFalse(forgedReport.isSignatureValid)
            assertFalse(forgedReport.isSenderAuthorized)
            assertFalse(forgedReport.isEligibleForRelayForwarding)
            assertEquals(SignatureOutcome.SIGNATURE_INVALID, forgedReport.outcome.signatureOutcome)
            assertEquals(ReplayOutcome.NOT_CHECKED, forgedReport.outcome.replayOutcome)
            assertEquals(0, replayStore.size())

            val genuineReport = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = pubKey,
                    canonicalPayload = payload,
                    signature = SignatureBytes(validSig),
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest("msg-protected-id", 19_000L, 60_000L),
                ),
            )
            assertTrue(genuineReport.isEligibleForRelayForwarding)
            assertEquals(1, replayStore.size())
        } finally {
            keyPair.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun unauthorizedAndRevokedSendersCannotReserveReplayIds() = runBlocking {
        val attackerPair = TinkEd25519Support.generateRawKeyPair()
        val revokedPair = TinkEd25519Support.generateRawKeyPair()
        val legitimatePair = TinkEd25519Support.generateRawKeyPair()
        try {
            val attackerPub = SigningPublicKey(attackerPair.rawPublicKeyBytes)
            val revokedPub = SigningPublicKey(revokedPair.rawPublicKeyBytes)
            val legitimatePub = SigningPublicKey(legitimatePair.rawPublicKeyBytes)

            val payload = "RESQNET:PROTECTED-COMMAND".encodeToByteArray()
            val attackerSig = SignatureBytes(TinkEd25519Support.signRaw(attackerPair.privateSeedBytes, attackerPair.rawPublicKeyBytes, payload))
            val revokedSig = SignatureBytes(TinkEd25519Support.signRaw(revokedPair.privateSeedBytes, revokedPair.rawPublicKeyBytes, payload))
            val legitimateSig = SignatureBytes(TinkEd25519Support.signRaw(legitimatePair.privateSeedBytes, legitimatePair.rawPublicKeyBytes, payload))

            val replayStore = InMemoryReplayRecordStore()
            val revocationChecker = InMemoryOfflineRevocationChecker().apply {
                revokeKey(revokedPub)
            }
            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(
                    credentialValidator = object : ResponderCredentialValidator {
                        override suspend fun validate(
                            senderPublicKey: SigningPublicKey,
                            rawCredentialEvidence: ByteArray?,
                            requestedOperation: SecurityOperation,
                        ): CredentialValidationResult {
                            return if (senderPublicKey == legitimatePub &&
                                rawCredentialEvidence?.decodeToString() == "AUTH-CERT"
                            ) {
                                CredentialValidationResult(
                                    status = CredentialValidationStatus.VALID,
                                    verifiedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                                    responderPrivilegesGranted = true,
                                    provesRealWorldIdentity = true,
                                )
                            } else {
                                CredentialValidationResult(
                                    status = CredentialValidationStatus.INVALID,
                                    failure = AuthorizationFailure(SecurityFailureCode.UNAUTHORIZED_SENDER, "Unauthorized"),
                                )
                            }
                        }
                    },
                    revocationChecker = revocationChecker,
                ),
                replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 20_000L }),
            )

            // 1. Validly signed unauthorized attacker attempts to squat on responder ID "shared-cmd-1"
            val attackerAttempt = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = attackerPub,
                    canonicalPayload = payload,
                    signature = attackerSig,
                    claimedCategory = SenderCategory.REGISTERED_CITIZEN,
                    requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                    replayCheckRequest = ReplayCheckRequest("shared-cmd-1", 19_000L, 60_000L),
                ),
            )
            assertTrue(attackerAttempt.isSignatureValid)
            assertFalse(attackerAttempt.isSenderAuthorized)
            assertFalse(attackerAttempt.isEligibleForRelayForwarding)
            assertEquals(ReplayOutcome.NOT_CHECKED, attackerAttempt.outcome.replayOutcome)
            assertEquals(0, replayStore.size())

            // 2. Validly signed revoked sender attempts to squat on ID "shared-cmd-1"
            val revokedAttempt = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = revokedPub,
                    canonicalPayload = payload,
                    signature = revokedSig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest("shared-cmd-1", 19_000L, 60_000L),
                ),
            )
            assertTrue(revokedAttempt.isSignatureValid)
            assertFalse(revokedAttempt.isSenderAuthorized)
            assertFalse(revokedAttempt.isEligibleForRelayForwarding)
            assertEquals(SecurityFailureCode.CREDENTIAL_REVOKED, revokedAttempt.outcome.failure?.code)
            assertEquals(ReplayOutcome.NOT_CHECKED, revokedAttempt.outcome.replayOutcome)
            assertEquals(0, replayStore.size())

            // 3. Legitimate authorized responder arrives with "shared-cmd-1" -> succeeds cleanly!
            val legitimateAttempt = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = legitimatePub,
                    canonicalPayload = payload,
                    signature = legitimateSig,
                    claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                    requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                    replayCheckRequest = ReplayCheckRequest("shared-cmd-1", 19_000L, 60_000L),
                    rawCredentialEvidence = "AUTH-CERT".encodeToByteArray(),
                ),
            )
            assertTrue(legitimateAttempt.isSignatureValid)
            assertTrue(legitimateAttempt.isSenderAuthorized)
            assertTrue(legitimateAttempt.responderPrivilegesGranted)
            assertTrue(legitimateAttempt.isEligibleForRelayForwarding)
            assertEquals(ReplayOutcome.CLEAR, legitimateAttempt.outcome.replayOutcome)
            assertEquals(1, replayStore.size())
        } finally {
            attackerPair.privateSeedBytes.fill(0)
            revokedPair.privateSeedBytes.fill(0)
            legitimatePair.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun responderOperationRequiresValidAuthorityCredentialAndConcurrentDuplicatesAreCaught() = runBlocking {
        val keyPair = TinkEd25519Support.generateRawKeyPair()
        try {
            val pubKey = SigningPublicKey(keyPair.rawPublicKeyBytes)
            val payload = "RESQNET:RESPONDER:COMMAND".encodeToByteArray()
            val sig = SignatureBytes(
                TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, payload),
            )

            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(
                    credentialValidator = object : ResponderCredentialValidator {
                        override suspend fun validate(
                            senderPublicKey: SigningPublicKey,
                            rawCredentialEvidence: ByteArray?,
                            requestedOperation: SecurityOperation,
                        ): CredentialValidationResult {
                            return when (rawCredentialEvidence?.decodeToString()) {
                                "VALID-CRED" -> CredentialValidationResult(
                                    status = CredentialValidationStatus.VALID,
                                    verifiedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                                    responderPrivilegesGranted = true,
                                    provesRealWorldIdentity = true,
                                )

                                "EXPIRED-CRED" -> CredentialValidationResult(
                                    status = CredentialValidationStatus.EXPIRED,
                                    failure = AuthorizationFailure(SecurityFailureCode.CREDENTIAL_EXPIRED, "Expired"),
                                )

                                else -> CredentialValidationResult(
                                    status = CredentialValidationStatus.INVALID,
                                    failure = AuthorizationFailure(SecurityFailureCode.UNAUTHORIZED_SENDER, "Invalid"),
                                )
                            }
                        }
                    },
                ),
                replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { 20_000L }),
            )

            // Expired responder credential -> rejected before replay
            val expiredReport = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = pubKey,
                    canonicalPayload = payload,
                    signature = sig,
                    claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                    requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                    replayCheckRequest = ReplayCheckRequest("resp-2", 19_000L, 60_000L),
                    rawCredentialEvidence = "EXPIRED-CRED".encodeToByteArray(),
                ),
            )
            assertFalse(expiredReport.isSenderAuthorized)
            assertEquals(SecurityFailureCode.CREDENTIAL_EXPIRED, expiredReport.outcome.failure?.code)

            // Concurrent valid duplicate submissions -> strictly 1 CLEAR and 15 REPLAY_DETECTED
            val concurrentRequest = SecurityVerificationRequest(
                senderPublicKey = pubKey,
                canonicalPayload = payload,
                signature = sig,
                claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                replayCheckRequest = ReplayCheckRequest("resp-concurrent", 19_000L, 60_000L),
                rawCredentialEvidence = "VALID-CRED".encodeToByteArray(),
            )
            val reports = (1..16).map {
                async(Dispatchers.Default) {
                    coordinator.verify(concurrentRequest)
                }
            }.awaitAll()

            assertEquals(1, reports.count { it.isEligibleForRelayForwarding && it.outcome.replayOutcome == ReplayOutcome.CLEAR })
            assertEquals(15, reports.count { !it.isEligibleForRelayForwarding && it.outcome.replayOutcome == ReplayOutcome.REPLAY_DETECTED })
        } finally {
            keyPair.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun mandatoryReplayDetectorMissingMetadataStoreFailureAndRedactionFailClosed() = runBlocking {
        val keyPair = TinkEd25519Support.generateRawKeyPair()
        try {
            val pubKey = SigningPublicKey(keyPair.rawPublicKeyBytes)
            val payload = "RESQNET:FAIL-CLOSED".encodeToByteArray()
            val sig = SignatureBytes(
                TinkEd25519Support.signRaw(keyPair.privateSeedBytes, keyPair.rawPublicKeyBytes, payload),
            )

            // 1. Internal missing ReplayDetector guard -> fails closed (public API requires non-null ReplayDetector)
            val missingDetectorCoordinator = SecurityVerificationCoordinator.forMissingReplayDetectorTest(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            )
            val missingDetectorReport = missingDetectorCoordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = pubKey,
                    canonicalPayload = payload,
                    signature = sig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest("id-1"),
                ),
            )
            assertFalse(missingDetectorReport.isEligibleForRelayForwarding)
            assertEquals(ReplayOutcome.NOT_CHECKED, missingDetectorReport.outcome.replayOutcome)
            assertEquals(PayloadDecryptionOutcome.NOT_ATTEMPTED, missingDetectorReport.outcome.payloadDecryptionOutcome)
            assertEquals(SecurityFailureCode.UNSUPPORTED_OPERATION, missingDetectorReport.outcome.failure?.code)

            // 2. Missing replayCheckRequest -> fails closed in Stage 1 input validation
            val storeCoordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore(), currentTimeMillis = { 10_000L }),
            )
            val missingMetadataReport = storeCoordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = pubKey,
                    canonicalPayload = payload,
                    signature = sig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = null,
                ),
            )
            assertFalse(missingMetadataReport.isEligibleForRelayForwarding)
            assertEquals(SignatureOutcome.UNVERIFIED, missingMetadataReport.outcome.signatureOutcome)
            assertEquals(ReplayOutcome.NOT_CHECKED, missingMetadataReport.outcome.replayOutcome)
            assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, missingMetadataReport.outcome.failure?.code)

            // 3. Failing ReplayRecordStore -> fails closed cleanly
            val failingStoreCoordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(
                    object : ReplayRecordStore {
                        override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> =
                            SecurityOutcome.Failure(
                                CryptographicOperationFailure(
                                    SecurityFailureCode.UNSUPPORTED_OPERATION,
                                    "Storage offline",
                                ),
                            )
                    },
                    currentTimeMillis = { 10_000L },
                ),
            )
            val storeFailureReport = failingStoreCoordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = pubKey,
                    canonicalPayload = payload,
                    signature = sig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest("id-2"),
                ),
            )
            assertFalse(storeFailureReport.isEligibleForRelayForwarding)
            assertEquals(ReplayOutcome.NOT_CHECKED, storeFailureReport.outcome.replayOutcome)

            // 4. Request redacts credential evidence and malformed pubkey fails in Stage 1
            val sensitiveSecret = "TOP_SECRET_CREDENTIAL_TOKEN_VALUE"
            val req = SecurityVerificationRequest(
                senderPublicKey = pubKey,
                canonicalPayload = payload,
                signature = sig,
                claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                replayCheckRequest = ReplayCheckRequest("id-3"),
                rawCredentialEvidence = sensitiveSecret.encodeToByteArray(),
            )
            assertFalse(req.toString().contains(sensitiveSecret))

            val badInputReport = storeCoordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = SigningPublicKey(ByteArray(31) { 1 }),
                    canonicalPayload = payload,
                    signature = sig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest("id-4"),
                ),
            )
            assertFalse(badInputReport.isSignatureValid)
            assertTrue(badInputReport.outcome.failure is AuthenticationFailure)
            assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, badInputReport.outcome.failure?.code)
        } finally {
            keyPair.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun stageExceptionsAndContractMismatchesFailClosedBeforeReplayWhilePropagatingCancellation() = runBlocking {
        val senderKey = SigningPublicKey(ByteArray(32) { 0x11 })
        val otherKey = SigningPublicKey(ByteArray(32) { 0x22 })
        val replayStore = InMemoryReplayRecordStore()
        val request = SecurityVerificationRequest(
            senderPublicKey = senderKey,
            canonicalPayload = "CONTRACT-GUARD".encodeToByteArray(),
            signature = SignatureBytes(ByteArray(64) { 0x33 }),
            claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
            replayCheckRequest = ReplayCheckRequest("contract-guard-id"),
        )

        // 1. SignatureVerifier returning mismatched signerPublicKey fails closed before Stage 3/4
        val mismatchedKeyReport = SecurityVerificationCoordinator(
            signatureVerifier = object : SignatureVerifier {
                override suspend fun verify(
                    publicKey: SigningPublicKey,
                    canonicalPayload: ByteArray,
                    signature: SignatureBytes,
                ): SignatureVerificationResult = SignatureVerificationResult(
                    status = SignatureVerificationStatus.VALID,
                    signerPublicKey = otherKey,
                )
            },
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 10_000L }),
        ).verify(request)
        assertFalse(mismatchedKeyReport.isSignatureValid)
        assertFalse(mismatchedKeyReport.isEligibleForRelayForwarding)
        assertEquals(0, replayStore.size())

        // 2. Stage 2 exception fails closed; Stage 2 CancellationException propagates
        val throwingVerifierReport = SecurityVerificationCoordinator(
            signatureVerifier = object : SignatureVerifier {
                override suspend fun verify(
                    publicKey: SigningPublicKey,
                    canonicalPayload: ByteArray,
                    signature: SignatureBytes,
                ): SignatureVerificationResult = throw IllegalStateException("Verifier internal failure")
            },
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 10_000L }),
        ).verify(request)
        assertFalse(throwingVerifierReport.isSignatureValid)
        assertFalse(throwingVerifierReport.isEligibleForRelayForwarding)
        assertEquals(0, replayStore.size())

        // 3. Stage 3 evaluator returning wrong requestedOperation or throwing fails closed before Stage 4
        val validSigVerifier = object : SignatureVerifier {
            override suspend fun verify(
                publicKey: SigningPublicKey,
                canonicalPayload: ByteArray,
                signature: SignatureBytes,
            ): SignatureVerificationResult = SignatureVerificationResult(
                status = SignatureVerificationStatus.VALID,
                signerPublicKey = publicKey,
            )
        }
        val mismatchedOpReport = SecurityVerificationCoordinator(
            signatureVerifier = validSigVerifier,
            senderTrustEvaluator = object : SenderTrustEvaluator {
                override suspend fun evaluate(request: SenderAuthorizationRequest): SenderAuthorizationDecision =
                    SenderAuthorizationDecision(
                        status = AuthorizationStatus.AUTHORIZED,
                        resolvedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                        requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                        responderPrivilegesGranted = true,
                    )
            },
            replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 10_000L }),
        ).verify(request)
        assertFalse(mismatchedOpReport.isSenderAuthorized)
        assertFalse(mismatchedOpReport.isEligibleForRelayForwarding)
        assertEquals(0, replayStore.size())

        val throwingEvalReport = SecurityVerificationCoordinator(
            signatureVerifier = validSigVerifier,
            senderTrustEvaluator = object : SenderTrustEvaluator {
                override suspend fun evaluate(request: SenderAuthorizationRequest): SenderAuthorizationDecision =
                    throw IllegalStateException("Trust provider fault")
            },
            replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 10_000L }),
        ).verify(request)
        assertFalse(throwingEvalReport.isSenderAuthorized)
        assertFalse(throwingEvalReport.isEligibleForRelayForwarding)
        assertEquals(0, replayStore.size())

        // 4. Cancellation in Stage 3 propagates untouched without touching replayStore
        var cancellationPropagated = false
        try {
            SecurityVerificationCoordinator(
                signatureVerifier = validSigVerifier,
                senderTrustEvaluator = object : SenderTrustEvaluator {
                    override suspend fun evaluate(request: SenderAuthorizationRequest): SenderAuthorizationDecision =
                        throw CancellationException("Trust check cancelled")
                },
                replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 10_000L }),
            ).verify(request)
        } catch (_: CancellationException) {
            cancellationPropagated = true
        }
        assertTrue(cancellationPropagated)
        assertEquals(0, replayStore.size())
    }
}
