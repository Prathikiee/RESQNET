package com.resqnet.app.security.trust

import com.resqnet.app.security.crypto.SignatureVerificationResult
import com.resqnet.app.security.crypto.SignatureVerificationStatus
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.ReplayFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.verification.AuthorizationOutcome
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationOutcome
import com.resqnet.app.security.verification.SignatureOutcome
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class TrustAndVerificationModelsTest {

    @Test
    fun unverifiedSignature_cannotCoexistWithSuccessfulAuthorizationOrDecryption() {
        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.UNVERIFIED,
                authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.UNVERIFIED,
                authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTED_SUCCESS,
                senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            )
        }
    }

    @Test
    fun invalidSignature_blocksSuccessfulAuthorizationAndDecryptionAndRequiresAuthenticationFailure() {
        val authFailure = AuthenticationFailure(
            code = SecurityFailureCode.INVALID_SIGNATURE,
            safeMessage = "Invalid Ed25519 signature",
        )

        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_INVALID,
                authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                senderCategory = SenderCategory.AUTHORIZED_RESPONDER,
                failure = authFailure,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_INVALID,
                authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTED_SUCCESS,
                failure = authFailure,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_INVALID,
                authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                failure = null,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_INVALID,
                authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Wrong failure category",
                ),
            )
        }

        val invalidOutcome = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_INVALID,
            authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
            failure = authFailure,
        )
        assertFalse(invalidOutcome.isSignatureValid)
        assertFalse(invalidOutcome.isSenderAuthorized)
        assertFalse(invalidOutcome.isEligibleForRelayForwarding)
    }

    @Test
    fun relayForwarding_rejectsUncheckedReplayExpiredFailedAndUnauthorizedOutcomes() {
        val uncheckedReplay = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
            replayOutcome = ReplayOutcome.NOT_CHECKED,
            senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
        )
        assertFalse(uncheckedReplay.isEligibleForRelayForwarding)

        val replayDetected = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
            replayOutcome = ReplayOutcome.REPLAY_DETECTED,
            failure = ReplayFailure(
                code = SecurityFailureCode.REPLAY_DETECTED,
                safeMessage = "Duplicate message detected",
            ),
        )
        assertFalse(replayDetected.isEligibleForRelayForwarding)

        val expiredOutcome = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
            replayOutcome = ReplayOutcome.NOT_CHECKED,
            senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            failure = ReplayFailure(
                code = SecurityFailureCode.MESSAGE_EXPIRED,
                safeMessage = "Envelope TTL expired",
            ),
        )
        assertFalse(expiredOutcome.isEligibleForRelayForwarding)

        val unauthorizedOutcome = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.UNAUTHORIZED_SENDER,
            replayOutcome = ReplayOutcome.CLEAR,
            senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            failure = AuthorizationFailure(
                code = SecurityFailureCode.INSUFFICIENT_PRIVILEGE,
                safeMessage = "Unauthorized responder-only attempt",
                senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            ),
        )
        assertFalse(unauthorizedOutcome.isEligibleForRelayForwarding)

        val notEvaluatedAuthorization = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
            replayOutcome = ReplayOutcome.CLEAR,
            senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            responderPrivilegesGranted = false,
            provesRealWorldIdentity = false,
            failure = null,
        )
        assertFalse(notEvaluatedAuthorization.isEligibleForRelayForwarding)

        val activeFailureWithAuthorizedClear = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
            payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTION_FAILED,
            replayOutcome = ReplayOutcome.CLEAR,
            senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            failure = CryptographicOperationFailure(
                code = SecurityFailureCode.DECRYPTION_FAILED,
                safeMessage = "Active decryption failure blocks relay eligibility",
            ),
        )
        assertFalse(activeFailureWithAuthorizedClear.isEligibleForRelayForwarding)
    }

    @Test
    fun ordinaryAnonymousAndRegisteredCitizenSos_areAllowedWithoutResponderPrivileges() {
        val anonSosAuthorizedOutcome = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
            replayOutcome = ReplayOutcome.CLEAR,
            senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            responderPrivilegesGranted = false,
            provesRealWorldIdentity = false,
            failure = null,
        )
        assertTrue(anonSosAuthorizedOutcome.isSignatureValid)
        assertTrue(anonSosAuthorizedOutcome.isSenderAuthorized)
        assertTrue(anonSosAuthorizedOutcome.isEligibleForRelayForwarding)
        assertFalse(anonSosAuthorizedOutcome.responderPrivilegesGranted)
        assertFalse(anonSosAuthorizedOutcome.provesRealWorldIdentity)

        val registeredSosAuthorizedOutcome = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
            replayOutcome = ReplayOutcome.CLEAR,
            senderCategory = SenderCategory.REGISTERED_CITIZEN,
            responderPrivilegesGranted = false,
            provesRealWorldIdentity = false,
            failure = null,
        )
        assertTrue(registeredSosAuthorizedOutcome.isEligibleForRelayForwarding)
        assertFalse(registeredSosAuthorizedOutcome.responderPrivilegesGranted)

        val anonDecision = SenderAuthorizationDecision(
            status = AuthorizationStatus.AUTHORIZED,
            resolvedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
            responderPrivilegesGranted = false,
            provesRealWorldIdentity = false,
        )
        val registeredDecision = SenderAuthorizationDecision(
            status = AuthorizationStatus.AUTHORIZED,
            resolvedCategory = SenderCategory.REGISTERED_CITIZEN,
            requestedOperation = SecurityOperation.SEND_SOS,
            responderPrivilegesGranted = false,
            provesRealWorldIdentity = false,
        )
        assertTrue(anonDecision.isAuthorized)
        assertFalse(anonDecision.responderPrivilegesGranted)
        assertTrue(registeredDecision.isAuthorized)
        assertFalse(registeredDecision.responderPrivilegesGranted)
    }

    @Test
    fun responderOnlyOperations_requireAuthorizedResponderPrivileges() {
        listOf(
            SenderCategory.ANONYMOUS_CITIZEN,
            SenderCategory.REGISTERED_CITIZEN,
            SenderCategory.UNKNOWN,
        ).forEach { nonResponderCategory ->
            assertThrows(IllegalArgumentException::class.java) {
                SenderAuthorizationDecision(
                    status = AuthorizationStatus.AUTHORIZED,
                    resolvedCategory = nonResponderCategory,
                    requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                    responderPrivilegesGranted = false,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SenderAuthorizationDecision(
                    status = AuthorizationStatus.AUTHORIZED,
                    resolvedCategory = nonResponderCategory,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    responderPrivilegesGranted = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SenderAuthorizationDecision(
                    status = AuthorizationStatus.AUTHORIZED,
                    resolvedCategory = nonResponderCategory,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    provesRealWorldIdentity = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SecurityVerificationOutcome(
                    signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                    authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                    senderCategory = nonResponderCategory,
                    responderPrivilegesGranted = true,
                )
            }
            assertThrows(IllegalArgumentException::class.java) {
                SecurityVerificationOutcome(
                    signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                    authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                    senderCategory = nonResponderCategory,
                    provesRealWorldIdentity = true,
                )
            }
        }

        // Even AUTHORIZED_RESPONDER cannot authorize RESPONDER_ONLY_OPERATION with responderPrivilegesGranted=false
        assertThrows(IllegalArgumentException::class.java) {
            SenderAuthorizationDecision(
                status = AuthorizationStatus.AUTHORIZED,
                resolvedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                responderPrivilegesGranted = false,
            )
        }

        val validResponderDecision = SenderAuthorizationDecision(
            status = AuthorizationStatus.AUTHORIZED,
            resolvedCategory = SenderCategory.AUTHORIZED_RESPONDER,
            requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
            responderPrivilegesGranted = true,
            provesRealWorldIdentity = false,
        )
        assertTrue(validResponderDecision.isAuthorized)
        assertTrue(validResponderDecision.responderPrivilegesGranted)
        assertFalse(validResponderDecision.provesRealWorldIdentity)

        val validResponderOutcome = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
            authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
            replayOutcome = ReplayOutcome.CLEAR,
            senderCategory = SenderCategory.AUTHORIZED_RESPONDER,
            responderPrivilegesGranted = true,
            provesRealWorldIdentity = true,
            failure = null,
        )
        assertTrue(validResponderOutcome.isEligibleForRelayForwarding)
    }

    @Test
    fun authorizationDecisions_enforceDeniedAndAuthorizedFailureInvariants() {
        // DENIED requires non-null failure in AUTHORIZATION or AUTHENTICATION category
        assertThrows(IllegalArgumentException::class.java) {
            SenderAuthorizationDecision(
                status = AuthorizationStatus.DENIED,
                resolvedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                failure = null,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SenderAuthorizationDecision(
                status = AuthorizationStatus.DENIED,
                resolvedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                failure = ReplayFailure(
                    code = SecurityFailureCode.REPLAY_DETECTED,
                    safeMessage = "Wrong failure category for DENIED",
                ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SenderAuthorizationDecision(
                status = AuthorizationStatus.DENIED,
                resolvedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                responderPrivilegesGranted = true,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.CREDENTIAL_REVOKED,
                    safeMessage = "Revoked credential",
                ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SenderAuthorizationDecision(
                status = AuthorizationStatus.DENIED,
                resolvedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                provesRealWorldIdentity = true,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.CREDENTIAL_EXPIRED,
                    safeMessage = "Expired credential",
                ),
            )
        }

        // AUTHORIZED cannot carry a failure or UNKNOWN category
        assertThrows(IllegalArgumentException::class.java) {
            SenderAuthorizationDecision(
                status = AuthorizationStatus.AUTHORIZED,
                resolvedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Cannot carry denial failure on AUTHORIZED",
                ),
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SenderAuthorizationDecision(
                status = AuthorizationStatus.AUTHORIZED,
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = SecurityOperation.SEND_SOS,
            )
        }

        val denied = SenderAuthorizationDecision(
            status = AuthorizationStatus.DENIED,
            resolvedCategory = SenderCategory.ANONYMOUS_CITIZEN,
            requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
            failure = AuthorizationFailure(
                code = SecurityFailureCode.INSUFFICIENT_PRIVILEGE,
                safeMessage = "Anonymous citizen cannot perform responder-only operation",
                senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
            ),
        )
        assertFalse(denied.isAuthorized)
        assertFalse(denied.responderPrivilegesGranted)
    }

    @Test
    fun verificationOutcome_enforcesFailureCategoriesAndRejectsStraySuccessFailures() {
        // UNAUTHORIZED_SENDER requires AUTHORIZATION or AUTHENTICATION failure
        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                authorizationOutcome = AuthorizationOutcome.UNAUTHORIZED_SENDER,
                senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
                failure = ReplayFailure(
                    code = SecurityFailureCode.REPLAY_DETECTED,
                    safeMessage = "Wrong failure category",
                ),
            )
        }
        // DECRYPTION_FAILED requires CRYPTOGRAPHIC_OPERATION, AUTHENTICATION, or KEY_MANAGEMENT failure
        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTION_FAILED,
                senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
                failure = ReplayFailure(
                    code = SecurityFailureCode.REPLAY_DETECTED,
                    safeMessage = "Wrong failure category",
                ),
            )
        }
        // REPLAY_DETECTED requires REPLAY_OR_FRESHNESS failure
        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                replayOutcome = ReplayOutcome.REPLAY_DETECTED,
                failure = CryptographicOperationFailure(
                    code = SecurityFailureCode.DECRYPTION_FAILED,
                    safeMessage = "Wrong failure category",
                ),
            )
        }
        // All-success outcome cannot carry an unrelated failure
        assertThrows(IllegalArgumentException::class.java) {
            SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTED_SUCCESS,
                replayOutcome = ReplayOutcome.CLEAR,
                senderCategory = SenderCategory.AUTHORIZED_RESPONDER,
                responderPrivilegesGranted = true,
                failure = KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Stray failure on success",
                ),
            )
        }
    }

    @Test
    fun senderAuthorizationRequest_validatesKeyChecksEqualityCopiesAndRedactsEvidence() {
        val keyA = SigningPublicKey(ByteArray(32) { 0x01 })
        val keyB = SigningPublicKey(ByteArray(32) { 0x02 })
        val sigResult = SignatureVerificationResult(
            status = SignatureVerificationStatus.VALID,
            signerPublicKey = keyA,
        )

        assertThrows(IllegalArgumentException::class.java) {
            SenderAuthorizationRequest(
                senderPublicKey = keyB,
                signatureVerification = sigResult,
                claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                requestedOperation = SecurityOperation.SEND_SOS,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SenderAuthorizationRequest(
                senderPublicKey = keyA,
                signatureVerification = sigResult,
                claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
                requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
                rawCredentialEvidence = ByteArray(0),
            )
        }

        val evidence = byteArrayOf(0x41, 0x42, 0x43)
        val request = SenderAuthorizationRequest(
            senderPublicKey = keyA,
            signatureVerification = sigResult,
            claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
            requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
            rawCredentialEvidence = evidence,
        )
        val sameRequest = SenderAuthorizationRequest(
            senderPublicKey = SigningPublicKey(ByteArray(32) { 0x01 }),
            signatureVerification = SignatureVerificationResult(
                status = SignatureVerificationStatus.VALID,
                signerPublicKey = SigningPublicKey(ByteArray(32) { 0x01 }),
            ),
            claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
            requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
            rawCredentialEvidence = byteArrayOf(0x41, 0x42, 0x43),
        )
        val diffRequest = SenderAuthorizationRequest(
            senderPublicKey = keyA,
            signatureVerification = sigResult,
            claimedCategory = SenderCategory.AUTHORIZED_RESPONDER,
            requestedOperation = SecurityOperation.RESPONDER_ONLY_OPERATION,
            rawCredentialEvidence = byteArrayOf(0x41, 0x42, 0x44),
        )

        // Mutating original input and returned copy does not mutate stored evidence
        evidence[0] = 0x7F
        assertArrayEquals(byteArrayOf(0x41, 0x42, 0x43), request.toCredentialEvidenceByteArray())
        request.toCredentialEvidenceByteArray()!![1] = 0x7F
        assertArrayEquals(byteArrayOf(0x41, 0x42, 0x43), request.toCredentialEvidenceByteArray())

        assertEquals(request, sameRequest)
        assertEquals(request.hashCode(), sameRequest.hashCode())
        assertNotEquals(request, diffRequest)
        assertTrue(request.hasCredentialEvidence)
        assertFalse(request.toString().contains("41"))
        assertFalse(request.toString().contains("ABC"))
    }
}
