package com.resqnet.app.security

import android.content.Context
import androidx.test.core.app.ApplicationProvider
import androidx.test.ext.junit.runners.AndroidJUnit4
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.keystore.AndroidKeystoreKeyProtectionProvider
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import com.resqnet.app.security.verification.SecurityVerificationRequest
import kotlinx.coroutines.runBlocking
import org.junit.After
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Before
import org.junit.Test
import org.junit.runner.RunWith
import java.util.UUID

/**
 * End-to-end instrumented security pipeline test combining Phase 2.2A/2.2B signing,
 * Ed25519 verification, Phase 4/5 replay detection, and DEC-01 fail-closed authorization.
 */
@RunWith(AndroidJUnit4::class)
class TrustReplayCoordinatorInstrumentedTest {

    private lateinit var context: Context
    private lateinit var signingProvider: HybridEd25519SigningProvider
    private lateinit var testHandle: SigningKeyHandle

    @Before
    fun setUp() {
        context = ApplicationProvider.getApplicationContext()
        signingProvider = HybridEd25519SigningProvider(context, AndroidKeystoreKeyProtectionProvider(context))
        testHandle = SigningKeyHandle(KeyAlias("resqnet_pipeline_${UUID.randomUUID()}"))
    }

    @After
    fun tearDown() {
        runBlocking {
            signingProvider.deleteSigningKey(testHandle)
        }
    }

    @Test
    fun signedCitizenSosVerifiesAndDeduplicatesWhileResponderEscalationFailsClosed() = runBlocking {
        val descriptor = (signingProvider.getOrCreateSigningKey(testHandle) as SecurityOutcome.Success).value
        val payload = "RESQNET-INSTRUMENTED-PIPELINE-SOS".encodeToByteArray()
        val signature = (signingProvider.sign(testHandle, payload) as SecurityOutcome.Success).value

        val coordinator = SecurityVerificationCoordinator(
            signatureVerifier = TinkEd25519SignatureVerifier(),
            senderTrustEvaluator = DefaultSenderTrustEvaluator(),
            replayDetector = DefaultReplayDetector(InMemoryReplayRecordStore()),
        )

        val firstCitizenSos = coordinator.verify(
            SecurityVerificationRequest(
                senderPublicKey = descriptor.publicKey,
                canonicalPayload = payload,
                signature = signature,
                claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
                replayCheckRequest = ReplayCheckRequest("inst-sos-1"),
            ),
        )
        assertTrue(firstCitizenSos.isSignatureValid)
        assertTrue(firstCitizenSos.isSenderAuthorized)
        assertTrue(firstCitizenSos.isEligibleForRelayForwarding)
        assertFalse(firstCitizenSos.responderPrivilegesGranted)

        val duplicateCitizenSos = coordinator.verify(
            SecurityVerificationRequest(
                senderPublicKey = descriptor.publicKey,
                canonicalPayload = payload,
                signature = signature,
                claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
                replayCheckRequest = ReplayCheckRequest("inst-sos-1"),
            ),
        )
        assertFalse(duplicateCitizenSos.isEligibleForRelayForwarding)
        assertEquals(ReplayOutcome.REPLAY_DETECTED, duplicateCitizenSos.outcome.replayOutcome)
        assertEquals(SecurityFailureCode.REPLAY_DETECTED, duplicateCitizenSos.outcome.failure?.code)

        val responderEscalation = coordinator.verify(
            SecurityVerificationRequest(
                senderPublicKey = descriptor.publicKey,
                canonicalPayload = payload,
                signature = signature,
                claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                replayCheckRequest = ReplayCheckRequest("inst-resp-1"),
            ),
        )
        assertTrue(responderEscalation.isSignatureValid)
        assertFalse(responderEscalation.isSenderAuthorized)
        assertFalse(responderEscalation.responderPrivilegesGranted)
        assertFalse(responderEscalation.isEligibleForRelayForwarding)
        assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, responderEscalation.outcome.failure?.code)
    }
}
