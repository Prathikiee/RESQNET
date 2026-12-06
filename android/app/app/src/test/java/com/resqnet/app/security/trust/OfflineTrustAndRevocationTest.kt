package com.resqnet.app.security.trust

import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.replay.ProposedDtnFreshnessPolicies
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.replay.ReplayFreshnessPolicy
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import com.resqnet.app.security.verification.SecurityVerificationRequest
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class OfflineTrustAndRevocationTest {

    @get:Rule
    val tempFolder = TemporaryFolder()

    private val verifier = TinkEd25519SignatureVerifier()

    @Test
    fun authoritySignedResponderCredentialValidatesSignatureBindingExpiryAndPermissions() = runBlocking {
        val authorityKeys = TinkEd25519Support.generateRawKeyPair()
        val responderKeys = TinkEd25519Support.generateRawKeyPair()
        val impostorKeys = TinkEd25519Support.generateRawKeyPair()
        try {
            val authorityId = KeyId("agency-ca-01")
            val authorityPub = SigningPublicKey(authorityKeys.rawPublicKeyBytes)
            val responderPub = SigningPublicKey(responderKeys.rawPublicKeyBytes)
            val impostorPub = SigningPublicKey(impostorKeys.rawPublicKeyBytes)

            val claims = OfflineResponderCredentialClaims(
                authorityKeyId = authorityId,
                subjectPublicKey = responderPub,
                serialNumber = 42L,
                keyEpoch = 1,
                issuedAtMillis = 100_000L,
                expiresAtMillis = 500_000L,
                permittedOperations = setOf(SecurityOperation.SEND_SOS, SecurityOperation.RESPONDER_ONLY_OPERATION),
            )
            val body = (AuthorityResponderCredentialCodec.encodeCredentialBody(claims) as SecurityOutcome.Success).value
            val authSig = SignatureBytes(
                TinkEd25519Support.signRaw(authorityKeys.privateSeedBytes, authorityKeys.rawPublicKeyBytes, body),
            )
            val signedEvidence = (
                AuthorityResponderCredentialCodec.encodeSignedCredential(claims, authSig) as SecurityOutcome.Success
                ).value

            var now = 200_000L
            val trustAnchorProvider = OfflineAuthorityTrustAnchorProvider { keyId ->
                if (keyId == authorityId) authorityPub else null
            }
            val validator = AuthoritySignedResponderCredentialValidator(
                trustAnchorProvider = trustAnchorProvider,
                signatureVerifier = verifier,
                currentTimeMillis = { now },
            )

            // 1. Valid credential succeeds and grants responder privilege (without proving real-world identity)
            val validRes = validator.validate(responderPub, signedEvidence, SecurityOperation.RESPONDER_ONLY_OPERATION)
            assertTrue(validRes.isValid)
            assertEquals(SenderCategory.AUTHORIZED_RESPONDER, validRes.verifiedCategory)
            assertTrue(validRes.responderPrivilegesGranted)
            assertFalse(validRes.provesRealWorldIdentity)

            // 2. Unprovisioned trust anchor fails closed
            val unprovisioned = AuthoritySignedResponderCredentialValidator(
                trustAnchorProvider = UnprovisionedAuthorityTrustAnchorProvider(),
                signatureVerifier = verifier,
                currentTimeMillis = { now },
            ).validate(responderPub, signedEvidence, SecurityOperation.RESPONDER_ONLY_OPERATION)
            assertEquals(CredentialValidationStatus.INVALID, unprovisioned.status)
            assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, unprovisioned.failure?.code)

            // 3. Wrong sender key (hijacked credential evidence) fails closed
            val hijacked = validator.validate(impostorPub, signedEvidence, SecurityOperation.RESPONDER_ONLY_OPERATION)
            assertEquals(CredentialValidationStatus.INVALID, hijacked.status)
            assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, hijacked.failure?.code)

            // 4. Tampered credential signature fails closed
            val badEvidence = signedEvidence.copyOf().apply { this[size - 1] = (this[size - 1].toInt() xor 0xFF).toByte() }
            val badSigRes = validator.validate(responderPub, badEvidence, SecurityOperation.RESPONDER_ONLY_OPERATION)
            assertEquals(CredentialValidationStatus.INVALID, badSigRes.status)
            assertEquals(SecurityFailureCode.INVALID_SIGNATURE, badSigRes.failure?.code)

            // 5. Missing evidence fails closed
            val missing = validator.validate(responderPub, null, SecurityOperation.RESPONDER_ONLY_OPERATION)
            assertEquals(CredentialValidationStatus.MISSING, missing.status)

            // 6. Expired credential rejected
            now = 500_000L
            val expired = validator.validate(responderPub, signedEvidence, SecurityOperation.RESPONDER_ONLY_OPERATION)
            assertEquals(CredentialValidationStatus.EXPIRED, expired.status)
            assertEquals(SecurityFailureCode.CREDENTIAL_EXPIRED, expired.failure?.code)

            // 7. SOS-only credential cannot perform responder-only operations
            now = 200_000L
            val limitedClaims = claims.copy(permittedOperations = setOf(SecurityOperation.SEND_SOS))
            val limitedBody = (AuthorityResponderCredentialCodec.encodeCredentialBody(limitedClaims) as SecurityOutcome.Success).value
            val limitedSig = SignatureBytes(
                TinkEd25519Support.signRaw(authorityKeys.privateSeedBytes, authorityKeys.rawPublicKeyBytes, limitedBody),
            )
            val limitedEvidence = (
                AuthorityResponderCredentialCodec.encodeSignedCredential(limitedClaims, limitedSig) as SecurityOutcome.Success
                ).value
            val insufficient = validator.validate(responderPub, limitedEvidence, SecurityOperation.RESPONDER_ONLY_OPERATION)
            assertEquals(CredentialValidationStatus.INVALID, insufficient.status)
            assertEquals(SecurityFailureCode.INSUFFICIENT_PRIVILEGE, insufficient.failure?.code)
        } finally {
            authorityKeys.privateSeedBytes.fill(0)
            responderKeys.privateSeedBytes.fill(0)
            impostorKeys.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun persistentOfflineRevocationStoreHandlesRestartFreshnessRollbackAndKeyRotation() = runBlocking {
        val revokedKeyPair = TinkEd25519Support.generateRawKeyPair()
        val activeKeyPair = TinkEd25519Support.generateRawKeyPair()
        val replacementKeyPair = TinkEd25519Support.generateRawKeyPair()
        val authorityKeys = TinkEd25519Support.generateRawKeyPair()
        try {
            val revokedPub = SigningPublicKey(revokedKeyPair.rawPublicKeyBytes)
            val activePub = SigningPublicKey(activeKeyPair.rawPublicKeyBytes)
            val replacementPub = SigningPublicKey(replacementKeyPair.rawPublicKeyBytes)
            val authorityId = KeyId("ca-1")
            val authorityPub = SigningPublicKey(authorityKeys.rawPublicKeyBytes)

            val trustDir = File(tempFolder.root, FileOfflineRevocationStore.DEFAULT_SUBDIRECTORY)
            var now = 1_000_000L
            val store1 = FileOfflineRevocationStore(
                trustDirectory = trustDir,
                currentTimeMillis = { now },
                maxSnapshotStalenessMillis = 100_000L,
            )

            // Unprovisioned store returns STATUS_UNAVAILABLE (fail closed for responder claims)
            assertEquals(RevocationCheckStatus.STATUS_UNAVAILABLE, store1.checkPublicKeyRevocation(activePub).status)

            val snapshot = OfflineRevocationSnapshot(
                sequenceNumber = 5L,
                issuedAtMillis = 990_000L,
                expiresAtMillis = 1_500_000L,
                revokedPublicKeys = listOf(revokedPub),
            )
            assertEquals(SecurityOutcome.Success(Unit), store1.updateSnapshot(snapshot))

            // Monotonic rollback attempt is rejected
            val rollbackAttempt = store1.updateSnapshot(snapshot.copy(sequenceNumber = 4L))
            assertTrue(rollbackAttempt is SecurityOutcome.Failure)

            // New instance simulates process restart and preserves revocation state
            val store2 = FileOfflineRevocationStore(
                trustDirectory = trustDir,
                currentTimeMillis = { now },
                maxSnapshotStalenessMillis = 100_000L,
            )
            assertEquals(RevocationCheckStatus.REVOKED, store2.checkPublicKeyRevocation(revokedPub).status)
            assertEquals(RevocationCheckStatus.NOT_REVOKED, store2.checkPublicKeyRevocation(activePub).status)

            // Stale revocation snapshot (> maxSnapshotStalenessMillis) fails closed as STATUS_UNAVAILABLE
            now = 1_100_000L // 110,000 ms since issuedAt (990,000) > 100,000 max staleness
            assertEquals(RevocationCheckStatus.STATUS_UNAVAILABLE, store2.checkPublicKeyRevocation(activePub).status)
            now = 1_000_000L

            // Key replacement revokes previous key and binds replacement key cleanly in DefaultSenderTrustEvaluator
            val bindingResolver = InMemorySenderPublicKeyBindingResolver()
            bindingResolver.putBinding(
                SenderKeyBinding(
                    publicKey = activePub,
                    boundCategory = SenderCategory.AUTHORIZED_RESPONDER,
                    responderPrivilegesPermitted = true,
                ),
            )
            bindingResolver.replaceAndRevokePriorKey(
                previousKey = activePub,
                replacementKey = replacementPub,
                boundCategory = SenderCategory.AUTHORIZED_RESPONDER,
                responderPrivilegesPermitted = true,
            )

            val credClaims = OfflineResponderCredentialClaims(
                authorityKeyId = authorityId,
                subjectPublicKey = replacementPub,
                serialNumber = 99L,
                keyEpoch = 2,
                issuedAtMillis = 950_000L,
                expiresAtMillis = 1_400_000L,
                permittedOperations = setOf(SecurityOperation.SEND_SOS, SecurityOperation.RESPONDER_ONLY_OPERATION),
            )
            val body = (AuthorityResponderCredentialCodec.encodeCredentialBody(credClaims) as SecurityOutcome.Success).value
            val authSig = SignatureBytes(
                TinkEd25519Support.signRaw(authorityKeys.privateSeedBytes, authorityKeys.rawPublicKeyBytes, body),
            )
            val evidence = (
                AuthorityResponderCredentialCodec.encodeSignedCredential(credClaims, authSig) as SecurityOutcome.Success
                ).value

            val trustEvaluator = DefaultSenderTrustEvaluator(
                credentialValidator = AuthoritySignedResponderCredentialValidator(
                    trustAnchorProvider = { if (it == authorityId) authorityPub else null },
                    signatureVerifier = verifier,
                    currentTimeMillis = { now },
                ),
                keyBindingResolver = bindingResolver,
                revocationChecker = store2,
            )

            val coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = trustEvaluator,
                replayDetector = DefaultReplayDetector(
                    replayStore = InMemoryReplayRecordStore(),
                    currentTimeMillis = { now },
                    freshnessPolicy = ProposedDtnFreshnessPolicies.RECOMMENDED_DTN_FRESHNESS_POLICY,
                ),
            )

            val msg = "RESQNET-RESPONDER-ROTATION".encodeToByteArray()
            val oldSig = SignatureBytes(
                TinkEd25519Support.signRaw(activeKeyPair.privateSeedBytes, activeKeyPair.rawPublicKeyBytes, msg),
            )
            val newSig = SignatureBytes(
                TinkEd25519Support.signRaw(replacementKeyPair.privateSeedBytes, replacementKeyPair.rawPublicKeyBytes, msg),
            )

            // Superseded key fails closed as CREDENTIAL_REVOKED before replay check
            val oldKeyOutcome = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = activePub,
                    canonicalPayload = msg,
                    signature = oldSig,
                    claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                    requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                    replayCheckRequest = ReplayCheckRequest("resp-cmd-1", 999_000L, 1_100_000L),
                    rawCredentialEvidence = evidence,
                ),
            )
            assertFalse(oldKeyOutcome.isSenderAuthorized)
            assertEquals(SecurityFailureCode.CREDENTIAL_REVOKED, oldKeyOutcome.outcome.failure?.code)
            assertEquals(ReplayOutcome.NOT_CHECKED, oldKeyOutcome.outcome.replayOutcome)

            // Replacement key with valid credential passes full pipeline
            val newKeyOutcome = coordinator.verify(
                SecurityVerificationRequest(
                    senderPublicKey = replacementPub,
                    canonicalPayload = msg,
                    signature = newSig,
                    claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                    requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                    replayCheckRequest = ReplayCheckRequest("resp-cmd-1", 999_000L, 1_100_000L),
                    rawCredentialEvidence = evidence,
                ),
            )
            assertTrue(newKeyOutcome.isEligibleForRelayForwarding)
            assertTrue(newKeyOutcome.responderPrivilegesGranted)

            // Corrupted revocation file fails closed cleanly
            File(trustDir, FileOfflineRevocationStore.SNAPSHOT_FILENAME).writeBytes("CORRUPT".encodeToByteArray())
            assertEquals(RevocationCheckStatus.STATUS_UNAVAILABLE, store2.checkPublicKeyRevocation(replacementPub).status)
        } finally {
            revokedKeyPair.privateSeedBytes.fill(0)
            activeKeyPair.privateSeedBytes.fill(0)
            replacementKeyPair.privateSeedBytes.fill(0)
            authorityKeys.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun proposedFreshnessPolicyRejectsMissingTimestampsExcessiveAgeFutureSkewAndBom() = runBlocking {
        val now = 1_000_000_000L
        val detector = DefaultReplayDetector(
            replayStore = InMemoryReplayRecordStore(),
            currentTimeMillis = { now },
            freshnessPolicy = ProposedDtnFreshnessPolicies.RECOMMENDED_DTN_FRESHNESS_POLICY,
        )

        // Missing timestamps fail closed under strict proposed policy
        val missingTs = detector.checkAndRecord(ReplayCheckRequest("id-1", null, now + 60_000L))
        assertTrue(missingTs is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (missingTs as SecurityOutcome.Failure).failure.code)

        val missingExp = detector.checkAndRecord(ReplayCheckRequest("id-1", now - 1_000L, null))
        assertTrue(missingExp is SecurityOutcome.Failure)

        // BOM or Unicode whitespace rejected
        assertTrue(detector.checkAndRecord(ReplayCheckRequest("\uFEFFid-1", now, now + 60_000L)) is SecurityOutcome.Failure)
        assertTrue(detector.checkAndRecord(ReplayCheckRequest("\u00A0id-1", now, now + 60_000L)) is SecurityOutcome.Failure)

        // Older than 72 hours rejected as MESSAGE_EXPIRED
        val staleCreation = now - ProposedDtnFreshnessPolicies.PROPOSED_MAX_MESSAGE_AGE_MILLIS - 1L
        val staleOutcome = (detector.checkAndRecord(ReplayCheckRequest("id-stale", staleCreation, now + 60_000L)) as SecurityOutcome.Success).value
        assertEquals(SecurityFailureCode.MESSAGE_EXPIRED, staleOutcome.failure?.code)

        // Future skew > 5 minutes rejected as MALFORMED_CRYPTOGRAPHIC_INPUT
        val futureTs = now + ProposedDtnFreshnessPolicies.PROPOSED_MAX_FUTURE_CLOCK_SKEW_MILLIS + 1L
        val skewOutcome = detector.checkAndRecord(ReplayCheckRequest("id-skew", futureTs, futureTs + 60_000L))
        assertTrue(skewOutcome is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (skewOutcome as SecurityOutcome.Failure).failure.code)

        // Within policy bounds succeeds cleanly
        val ok = (detector.checkAndRecord(ReplayCheckRequest("id-fresh", now - 60_000L, now + 60_000L)) as SecurityOutcome.Success).value
        assertTrue(ok.isClear)
    }
}
