package com.resqnet.app.security.verification

import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.SignatureVerificationResult
import com.resqnet.app.security.crypto.SignatureVerificationStatus
import com.resqnet.app.security.crypto.SignatureVerifier
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.replay.ReplayDetectionResult
import com.resqnet.app.security.replay.ReplayDetector
import com.resqnet.app.security.trust.AuthorizationStatus
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderAuthorizationDecision
import com.resqnet.app.security.trust.SenderAuthorizationRequest
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.trust.SenderTrustEvaluator
import kotlinx.coroutines.CancellationException

/**
 * Input bundle for [SecurityVerificationCoordinator], keeping signature verification,
 * mandatory replay checking, and sender authorization inputs cleanly separated and defensively copied.
 */
class SecurityVerificationRequest(
    val senderPublicKey: SigningPublicKey,
    canonicalPayload: ByteArray,
    val signature: SignatureBytes,
    val claimedCategory: SenderCategory,
    val requestedOperation: SecurityOperation,
    val replayCheckRequest: ReplayCheckRequest? = null,
    rawCredentialEvidence: ByteArray? = null,
) {
    private val encodedPayload: ByteArray = canonicalPayload.copyOf()
    private val encodedCredentialEvidence: ByteArray? = rawCredentialEvidence?.copyOf()

    val hasNonEmptyCredentialEvidence: Boolean
        get() = encodedCredentialEvidence != null && encodedCredentialEvidence.isNotEmpty()

    val hasEmptyCredentialEvidenceArray: Boolean
        get() = encodedCredentialEvidence != null && encodedCredentialEvidence.isEmpty()

    fun canonicalPayloadBytes(): ByteArray = encodedPayload.copyOf()

    fun credentialEvidenceBytes(): ByteArray? = encodedCredentialEvidence?.copyOf()

    override fun toString(): String =
        "SecurityVerificationRequest(claimedCategory=$claimedCategory, " +
            "requestedOperation=$requestedOperation, hasReplayRequest=${replayCheckRequest != null}, " +
            "hasEvidence=${encodedCredentialEvidence != null})"
}

/**
 * Aggregated pipeline report retaining the requested operation, stage-level results,
 * and final invariant-enforced [SecurityVerificationOutcome].
 */
data class SecurityVerificationReport(
    val requestedOperation: SecurityOperation,
    val outcome: SecurityVerificationOutcome,
    val signatureVerification: SignatureVerificationResult,
    val authorizationDecision: SenderAuthorizationDecision? = null,
    val replayResult: ReplayDetectionResult? = null,
) {
    val isSignatureValid: Boolean
        get() = outcome.isSignatureValid

    val isSenderAuthorized: Boolean
        get() = outcome.isSenderAuthorized

    val isEligibleForRelayForwarding: Boolean
        get() = outcome.isEligibleForRelayForwarding

    val responderPrivilegesGranted: Boolean
        get() = outcome.responderPrivilegesGranted
}

/**
 * Orchestrates independent security verification stages in strict fail-closed order:
 * 1. Input validation
 * 2. Ed25519 signature verification
 * 3. Sender trust evaluation & authorization decision
 * 4. Mandatory replay & freshness check (executed ONLY after both signature AND authorization succeed
 *    so unauthorized, revoked, or expired senders cannot reserve message IDs in the replay store)
 *
 * Payload decryption is intentionally NOT handled here (`PayloadDecryptionOutcome.NOT_ATTEMPTED`);
 * only [com.resqnet.app.security.integration.GatewayPayloadDecryptionPort] sets payload decryption outcomes.
 */
class SecurityVerificationCoordinator private constructor(
    private val signatureVerifier: SignatureVerifier,
    private val senderTrustEvaluator: SenderTrustEvaluator,
    private val replayDetector: ReplayDetector?,
    @Suppress("UNUSED_PARAMETER") allowNullableForTesting: Boolean,
) {
    constructor(
        signatureVerifier: SignatureVerifier,
        senderTrustEvaluator: SenderTrustEvaluator,
        replayDetector: ReplayDetector,
    ) : this(
        signatureVerifier = signatureVerifier,
        senderTrustEvaluator = senderTrustEvaluator,
        replayDetector = replayDetector,
        allowNullableForTesting = false,
    )

    internal companion object {
        fun forMissingReplayDetectorTest(
            signatureVerifier: SignatureVerifier,
            senderTrustEvaluator: SenderTrustEvaluator,
        ): SecurityVerificationCoordinator = SecurityVerificationCoordinator(
            signatureVerifier = signatureVerifier,
            senderTrustEvaluator = senderTrustEvaluator,
            replayDetector = null,
            allowNullableForTesting = true,
        )
    }

    suspend fun verify(
        request: SecurityVerificationRequest,
    ): SecurityVerificationReport {
        // Stage 1: Input validation
        val inputValidationFailure = validateInputs(request)
        if (inputValidationFailure != null) {
            val failedSigResult = SignatureVerificationResult(
                status = SignatureVerificationStatus.INVALID,
                signerPublicKey = request.senderPublicKey,
                failure = inputValidationFailure,
            )
            return SecurityVerificationReport(
                requestedOperation = request.requestedOperation,
                outcome = SecurityVerificationOutcome(
                    signatureOutcome = SignatureOutcome.UNVERIFIED,
                    authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                    payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
                    replayOutcome = ReplayOutcome.NOT_CHECKED,
                    senderCategory = SenderCategory.UNKNOWN,
                    failure = inputValidationFailure,
                ),
                signatureVerification = failedSigResult,
            )
        }

        // Stage 2: Ed25519 signature verification
        val sigResult = try {
            signatureVerifier.verify(
                publicKey = request.senderPublicKey,
                canonicalPayload = request.canonicalPayloadBytes(),
                signature = request.signature,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            SignatureVerificationResult(
                status = SignatureVerificationStatus.INVALID,
                signerPublicKey = request.senderPublicKey,
                failure = AuthenticationFailure(
                    code = SecurityFailureCode.INVALID_SIGNATURE,
                    safeMessage = "Sender Ed25519 signature verification failed",
                ),
            )
        }
        if (!sigResult.isCryptographicallyValid || sigResult.signerPublicKey != request.senderPublicKey) {
            val failure = if (sigResult.signerPublicKey != request.senderPublicKey) {
                AuthenticationFailure(
                    code = SecurityFailureCode.INVALID_SIGNATURE,
                    safeMessage = "Verified public key does not match request sender key",
                )
            } else {
                sigResult.failure
                    ?: AuthenticationFailure(
                        code = SecurityFailureCode.INVALID_SIGNATURE,
                        safeMessage = "Sender Ed25519 signature verification failed",
                    )
            }
            val failedSigResult = if (sigResult.signerPublicKey != request.senderPublicKey) {
                SignatureVerificationResult(
                    status = SignatureVerificationStatus.INVALID,
                    signerPublicKey = request.senderPublicKey,
                    failure = failure,
                )
            } else {
                sigResult
            }
            return SecurityVerificationReport(
                requestedOperation = request.requestedOperation,
                outcome = SecurityVerificationOutcome(
                    signatureOutcome = SignatureOutcome.SIGNATURE_INVALID,
                    authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
                    payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
                    replayOutcome = ReplayOutcome.NOT_CHECKED,
                    senderCategory = SenderCategory.UNKNOWN,
                    failure = failure,
                ),
                signatureVerification = failedSigResult,
            )
        }

        // Stage 3: Sender trust evaluation & authorization BEFORE any mutating replay-store write.
        if (request.hasEmptyCredentialEvidenceArray) {
            val emptyEvidenceFailure = AuthorizationFailure(
                code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                safeMessage = "Credential evidence must not be empty when supplied",
                senderCategory = request.claimedCategory,
            )
            return SecurityVerificationReport(
                requestedOperation = request.requestedOperation,
                outcome = SecurityVerificationOutcome(
                    signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                    authorizationOutcome = AuthorizationOutcome.UNAUTHORIZED_SENDER,
                    payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
                    replayOutcome = ReplayOutcome.NOT_CHECKED,
                    senderCategory = SenderCategory.UNKNOWN,
                    failure = emptyEvidenceFailure,
                ),
                signatureVerification = sigResult,
            )
        }

        val evidenceBytes = request.credentialEvidenceBytes()
        val authDecision = try {
            val authRequest = SenderAuthorizationRequest(
                senderPublicKey = request.senderPublicKey,
                signatureVerification = sigResult,
                claimedCategory = request.claimedCategory,
                requestedOperation = request.requestedOperation,
                rawCredentialEvidence = evidenceBytes,
            )
            senderTrustEvaluator.evaluate(authRequest)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            SenderAuthorizationDecision(
                status = AuthorizationStatus.DENIED,
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Sender authorization evaluation failed",
                    senderCategory = request.claimedCategory,
                ),
            )
        } finally {
            evidenceBytes?.fill(0)
        }

        if (authDecision.status == AuthorizationStatus.DENIED ||
            authDecision.requestedOperation != request.requestedOperation
        ) {
            val decisionFailure = if (authDecision.status == AuthorizationStatus.DENIED) {
                authDecision.failure
            } else {
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Authorization decision operation mismatch",
                    senderCategory = authDecision.resolvedCategory,
                )
            }
            return SecurityVerificationReport(
                requestedOperation = request.requestedOperation,
                outcome = SecurityVerificationOutcome(
                    signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                    authorizationOutcome = AuthorizationOutcome.UNAUTHORIZED_SENDER,
                    payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
                    replayOutcome = ReplayOutcome.NOT_CHECKED,
                    senderCategory = authDecision.resolvedCategory,
                    responderPrivilegesGranted = false,
                    provesRealWorldIdentity = false,
                    failure = decisionFailure,
                ),
                signatureVerification = sigResult,
                authorizationDecision = authDecision,
            )
        }

        // Stage 4: Mandatory atomic replay & freshness verification (authorized senders only)
        val detector = replayDetector ?: return failClosedReplayStage(
            request = request,
            sigResult = sigResult,
            authDecision = authDecision,
            failure = CryptographicOperationFailure(
                code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                safeMessage = "Replay verification is mandatory but no ReplayDetector is configured",
            ),
        )
        val replayReq = request.replayCheckRequest ?: return failClosedReplayStage(
            request = request,
            sigResult = sigResult,
            authDecision = authDecision,
            failure = CryptographicOperationFailure(
                code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                safeMessage = "Replay verification is mandatory but message identifier metadata is missing",
            ),
        )

        val replayResult: ReplayDetectionResult
        val replayOutcome: ReplayOutcome
        when (val replayCheck = detector.checkAndRecord(replayReq)) {
            is SecurityOutcome.Failure -> {
                return failClosedReplayStage(
                    request = request,
                    sigResult = sigResult,
                    authDecision = authDecision,
                    failure = replayCheck.failure,
                )
            }

            is SecurityOutcome.Success -> {
                replayResult = replayCheck.value
                replayOutcome = replayCheck.value.outcome
                if (!replayCheck.value.isClear) {
                    val replayFailure = replayCheck.value.failure
                        ?: CryptographicOperationFailure(
                            code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                            safeMessage = "Replay verification did not clear message",
                        )
                    return SecurityVerificationReport(
                        requestedOperation = request.requestedOperation,
                        outcome = SecurityVerificationOutcome(
                            signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                            authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                            payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
                            replayOutcome = replayOutcome,
                            senderCategory = authDecision.resolvedCategory,
                            responderPrivilegesGranted = authDecision.responderPrivilegesGranted,
                            provesRealWorldIdentity = authDecision.provesRealWorldIdentity,
                            failure = replayFailure,
                        ),
                        signatureVerification = sigResult,
                        authorizationDecision = authDecision,
                        replayResult = replayResult,
                    )
                }
            }
        }

        return SecurityVerificationReport(
            requestedOperation = request.requestedOperation,
            outcome = SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
                replayOutcome = replayOutcome,
                senderCategory = authDecision.resolvedCategory,
                responderPrivilegesGranted = authDecision.responderPrivilegesGranted,
                provesRealWorldIdentity = authDecision.provesRealWorldIdentity,
                failure = null,
            ),
            signatureVerification = sigResult,
            authorizationDecision = authDecision,
            replayResult = replayResult,
        )
    }

    private fun validateInputs(request: SecurityVerificationRequest): AuthenticationFailure? {
        if (request.senderPublicKey.sizeBytes != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
            return AuthenticationFailure(
                code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                safeMessage = "Expected 32-byte raw Ed25519 sender public key",
            )
        }
        if (request.signature.sizeBytes != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
            return AuthenticationFailure(
                code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                safeMessage = "Expected 64-byte Ed25519 signature",
            )
        }
        if (request.replayCheckRequest == null) {
            return AuthenticationFailure(
                code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                safeMessage = "Replay verification is required but message identifier metadata is missing",
            )
        }
        return null
    }

    private fun failClosedReplayStage(
        request: SecurityVerificationRequest,
        sigResult: SignatureVerificationResult,
        authDecision: SenderAuthorizationDecision,
        failure: SecurityFailure,
    ): SecurityVerificationReport {
        val safeFailure = if (failure.category == SecurityFailureCategory.AUTHENTICATION) {
            CryptographicOperationFailure(
                code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                safeMessage = failure.safeMessage,
            )
        } else {
            failure
        }
        return SecurityVerificationReport(
            requestedOperation = request.requestedOperation,
            outcome = SecurityVerificationOutcome(
                signatureOutcome = SignatureOutcome.SIGNATURE_VERIFIED,
                authorizationOutcome = AuthorizationOutcome.SENDER_AUTHORIZED,
                payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
                replayOutcome = ReplayOutcome.NOT_CHECKED,
                senderCategory = authDecision.resolvedCategory,
                responderPrivilegesGranted = authDecision.responderPrivilegesGranted,
                provesRealWorldIdentity = authDecision.provesRealWorldIdentity,
                failure = safeFailure,
            ),
            signatureVerification = sigResult,
            authorizationDecision = authDecision,
            replayResult = null,
        )
    }
}
