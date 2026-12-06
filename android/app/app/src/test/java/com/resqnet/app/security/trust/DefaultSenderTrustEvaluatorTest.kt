package com.resqnet.app.security.trust

import com.resqnet.app.security.crypto.SignatureVerificationResult
import com.resqnet.app.security.crypto.SignatureVerificationStatus
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.key.SigningPublicKey
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class DefaultSenderTrustEvaluatorTest {

    private val publicKey = SigningPublicKey(ByteArray(32) { (it + 1).toByte() })
    private val validSig = SignatureVerificationResult(SignatureVerificationStatus.VALID, publicKey)
    private val invalidSig = SignatureVerificationResult(
        status = SignatureVerificationStatus.INVALID,
        signerPublicKey = publicKey,
        failure = AuthenticationFailure(SecurityFailureCode.INVALID_SIGNATURE, "Bad signature"),
    )

    @Test
    fun invalidSignatureAlwaysDeniesEvenWithResponderClaimAndEvidence() = runBlocking {
        val evaluator = DefaultSenderTrustEvaluator(
            credentialValidator = AlwaysValidResponderValidator(),
        )
        val decision = evaluator.evaluate(
            SenderAuthorizationRequest(
                senderPublicKey = publicKey,
                signatureVerification = invalidSig,
                claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                rawCredentialEvidence = "evidence".encodeToByteArray(),
            ),
        )
        assertEquals(AuthorizationStatus.DENIED, decision.status)
        assertFalse(decision.responderPrivilegesGranted)
        assertFalse(decision.provesRealWorldIdentity)
        assertEquals(SecurityFailureCode.INVALID_SIGNATURE, decision.failure?.code)
    }

    @Test
    fun anonymousAndRegisteredCitizenSosAuthorizedWithoutResponderPrivilegesEvenIfRevocationUnavailable() = runBlocking {
        val revocationChecker = InMemoryOfflineRevocationChecker(revocationStateAvailable = false)
        val evaluator = DefaultSenderTrustEvaluator(revocationChecker = revocationChecker)

        for (citizenCategory in listOf(SenderCategory.ANONYMOUS_CITIZEN, SenderCategory.REGISTERED_CITIZEN)) {
            val decision = evaluator.evaluate(
                SenderAuthorizationRequest(
                    senderPublicKey = publicKey,
                    signatureVerification = validSig,
                    claimedCategory = citizenCategory,
                    requestedOperation = SecurityOperation.SEND_SOS,
                ),
            )
            assertEquals(AuthorizationStatus.AUTHORIZED, decision.status)
            assertEquals(citizenCategory, decision.resolvedCategory)
            assertEquals(SecurityOperation.SEND_SOS, decision.requestedOperation)
            assertFalse(decision.responderPrivilegesGranted)
            assertFalse(decision.provesRealWorldIdentity)
            assertNull(decision.failure)

            // Citizen categories MUST fail closed on RESPONDER_ONLY_OPERATION
            val escalation = evaluator.evaluate(
                SenderAuthorizationRequest(
                    senderPublicKey = publicKey,
                    signatureVerification = validSig,
                    claimedCategory = citizenCategory,
                    requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                ),
            )
            assertEquals(AuthorizationStatus.DENIED, escalation.status)
            assertFalse(escalation.responderPrivilegesGranted)
            assertEquals(SecurityFailureCode.INSUFFICIENT_PRIVILEGE, escalation.failure?.code)
        }
    }

    @Test
    fun unprovisionedDec01DefaultFailsClosedForResponderClaims() = runBlocking {
        val evaluator = DefaultSenderTrustEvaluator()

        val missingEvidence = evaluator.evaluate(
            SenderAuthorizationRequest(
                senderPublicKey = publicKey,
                signatureVerification = validSig,
                claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                rawCredentialEvidence = null,
            ),
        )
        assertEquals(AuthorizationStatus.DENIED, missingEvidence.status)
        assertFalse(missingEvidence.responderPrivilegesGranted)
        assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, missingEvidence.failure?.code)

        val unprovisionedAuthority = evaluator.evaluate(
            SenderAuthorizationRequest(
                senderPublicKey = publicKey,
                signatureVerification = validSig,
                claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                rawCredentialEvidence = "responder-token".encodeToByteArray(),
            ),
        )
        assertEquals(AuthorizationStatus.DENIED, unprovisionedAuthority.status)
        assertFalse(unprovisionedAuthority.responderPrivilegesGranted)
        assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, unprovisionedAuthority.failure?.code)
    }

    @Test
    fun responderCredentialStatesAndOfflineRevocationEnforced() = runBlocking {
        val revocationChecker = InMemoryOfflineRevocationChecker(revocationStateAvailable = true)
        val bindingResolver = InMemorySenderPublicKeyBindingResolver()

        // 1. Valid credential -> authorizes responder
        val validEvaluator = DefaultSenderTrustEvaluator(
            credentialValidator = AlwaysValidResponderValidator(),
            keyBindingResolver = bindingResolver,
            revocationChecker = revocationChecker,
        )
        val request = SenderAuthorizationRequest(
            senderPublicKey = publicKey,
            signatureVerification = validSig,
            claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
            requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
            rawCredentialEvidence = "valid-cert".encodeToByteArray(),
        )
        val approved = validEvaluator.evaluate(request)
        assertEquals(AuthorizationStatus.AUTHORIZED, approved.status)
        assertEquals(SenderCategory.AUTHORIZED_RESPONDER, approved.resolvedCategory)
        assertTrue(approved.responderPrivilegesGranted)

        // 2. Revoked offline key -> immediately denies even with valid credential & even citizen SOS
        revocationChecker.revokeKey(publicKey)
        val revokedResponder = validEvaluator.evaluate(request)
        assertEquals(AuthorizationStatus.DENIED, revokedResponder.status)
        assertFalse(revokedResponder.responderPrivilegesGranted)
        assertEquals(SecurityFailureCode.CREDENTIAL_REVOKED, revokedResponder.failure?.code)

        val revokedCitizen = validEvaluator.evaluate(
            SenderAuthorizationRequest(
                senderPublicKey = publicKey,
                signatureVerification = validSig,
                claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
            ),
        )
        assertEquals(AuthorizationStatus.DENIED, revokedCitizen.status)
        assertEquals(SecurityFailureCode.CREDENTIAL_REVOKED, revokedCitizen.failure?.code)

        // 3. Revocation unavailable -> fails closed for responder claims
        revocationChecker.clearRevocation(publicKey)
        revocationChecker.revocationStateAvailable = false
        val unavailableRevocation = validEvaluator.evaluate(request)
        assertEquals(AuthorizationStatus.DENIED, unavailableRevocation.status)
        assertFalse(unavailableRevocation.responderPrivilegesGranted)
        assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, unavailableRevocation.failure?.code)

        // 4. Expired or invalid credential -> denied with preserved failure code
        revocationChecker.revocationStateAvailable = true
        val expiredEvaluator = DefaultSenderTrustEvaluator(
            credentialValidator = FixedFailureValidator(
                status = CredentialValidationStatus.EXPIRED,
                code = SecurityFailureCode.CREDENTIAL_EXPIRED,
            ),
        )
        val expiredDecision = expiredEvaluator.evaluate(request)
        assertEquals(AuthorizationStatus.DENIED, expiredDecision.status)
        assertEquals(SecurityFailureCode.CREDENTIAL_EXPIRED, expiredDecision.failure?.code)

        // 5. Key bound as citizen cannot escalate to responder even if validator returns valid
        bindingResolver.putBinding(
            SenderKeyBinding(
                publicKey = publicKey,
                boundCategory = SenderCategory.REGISTERED_CITIZEN,
                responderPrivilegesPermitted = false,
            ),
        )
        val boundCitizenDenied = validEvaluator.evaluate(request)
        assertEquals(AuthorizationStatus.DENIED, boundCitizenDenied.status)
        assertEquals(SecurityFailureCode.INSUFFICIENT_PRIVILEGE, boundCitizenDenied.failure?.code)
    }

    @Test
    fun unknownSenderFailsClosedUnlessBoundToCitizenForSos() = runBlocking {
        val resolver = InMemorySenderPublicKeyBindingResolver()
        val evaluator = DefaultSenderTrustEvaluator(keyBindingResolver = resolver)

        val unboundUnknown = evaluator.evaluate(
            SenderAuthorizationRequest(
                senderPublicKey = publicKey,
                signatureVerification = validSig,
                claimedCategory = SenderCategory.UNKNOWN,
                requestedOperation = SecurityOperation.SEND_SOS,
            ),
        )
        assertEquals(AuthorizationStatus.DENIED, unboundUnknown.status)
        assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, unboundUnknown.failure?.code)

        resolver.putBinding(
            SenderKeyBinding(
                publicKey = publicKey,
                boundCategory = SenderCategory.REGISTERED_CITIZEN,
            ),
        )
        val boundCitizen = evaluator.evaluate(
            SenderAuthorizationRequest(
                senderPublicKey = publicKey,
                signatureVerification = validSig,
                claimedCategory = SenderCategory.UNKNOWN,
                requestedOperation = SecurityOperation.SEND_SOS,
            ),
        )
        assertEquals(AuthorizationStatus.AUTHORIZED, boundCitizen.status)
        assertEquals(SenderCategory.REGISTERED_CITIZEN, boundCitizen.resolvedCategory)
        assertFalse(boundCitizen.responderPrivilegesGranted)
    }

    @Test
    fun trustProviderExceptionsFailClosedAndCancellationPropagates() = runBlocking {
        val sosRequest = SenderAuthorizationRequest(
            senderPublicKey = publicKey,
            signatureVerification = validSig,
            claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
        )

        val failingRevocationEvaluator = DefaultSenderTrustEvaluator(
            revocationChecker = object : OfflineRevocationChecker {
                override suspend fun checkPublicKeyRevocation(publicKey: SigningPublicKey): RevocationCheckOutcome =
                    throw IllegalStateException("Revocation DB error")
            },
        )
        val revDenied = failingRevocationEvaluator.evaluate(sosRequest)
        assertEquals(AuthorizationStatus.DENIED, revDenied.status)
        assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, revDenied.failure?.code)

        val cancellingCredentialEvaluator = DefaultSenderTrustEvaluator(
            credentialValidator = object : ResponderCredentialValidator {
                override suspend fun validate(
                    senderPublicKey: SigningPublicKey,
                    rawCredentialEvidence: ByteArray?,
                    requestedOperation: SecurityOperation,
                ): CredentialValidationResult = throw CancellationException("Validator cancelled")
            },
        )
        var cancelledPropagated = false
        try {
            cancellingCredentialEvaluator.evaluate(
                SenderAuthorizationRequest(
                    senderPublicKey = publicKey,
                    signatureVerification = validSig,
                    claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                    requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                    rawCredentialEvidence = "CERT".encodeToByteArray(),
                ),
            )
        } catch (_: CancellationException) {
            cancelledPropagated = true
        }
        assertTrue(cancelledPropagated)
    }

    private class AlwaysValidResponderValidator : ResponderCredentialValidator {
        override suspend fun validate(
            senderPublicKey: SigningPublicKey,
            rawCredentialEvidence: ByteArray?,
            requestedOperation: SecurityOperation,
        ): CredentialValidationResult = CredentialValidationResult(
            status = CredentialValidationStatus.VALID,
            verifiedCategory = SenderCategory.AUTHORIZED_RESPONDER,
            responderPrivilegesGranted = true,
            provesRealWorldIdentity = true,
        )
    }

    private class FixedFailureValidator(
        private val status: CredentialValidationStatus,
        private val code: SecurityFailureCode,
    ) : ResponderCredentialValidator {
        override suspend fun validate(
            senderPublicKey: SigningPublicKey,
            rawCredentialEvidence: ByteArray?,
            requestedOperation: SecurityOperation,
        ): CredentialValidationResult = CredentialValidationResult(
            status = status,
            verifiedCategory = SenderCategory.UNKNOWN,
            failure = AuthorizationFailure(
                code = code,
                safeMessage = "Credential check failed with $status",
            ),
        )
    }
}
