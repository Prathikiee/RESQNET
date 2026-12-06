package com.resqnet.app.security.trust

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import kotlinx.coroutines.CancellationException

/**
 * Policy-independent [SenderTrustEvaluator] enforcing RESQNET's DEC-01 trust invariants:
 * - Signature validity never grants responder privileges or real-world identity by itself.
 * - Citizen [SenderCategory.ANONYMOUS_CITIZEN] and [SenderCategory.REGISTERED_CITIZEN] SOS
 *   origination ([SecurityOperation.SEND_SOS]) is allowed offline unless the sender key is
 *   explicitly revoked.
 * - [SecurityOperation.RESPONDER_ONLY_OPERATION] and [SenderCategory.AUTHORIZED_RESPONDER]
 *   claims fail closed unless revocation status is available & clear, offline responder credential
 *   validation succeeds, and any known local binding does not deny responder privilege.
 */
class DefaultSenderTrustEvaluator(
    private val credentialValidator: ResponderCredentialValidator = UnprovisionedResponderCredentialValidator(),
    private val keyBindingResolver: SenderPublicKeyBindingResolver? = null,
    private val revocationChecker: OfflineRevocationChecker = InMemoryOfflineRevocationChecker(),
) : SenderTrustEvaluator {

    override suspend fun evaluate(request: SenderAuthorizationRequest): SenderAuthorizationDecision {
        // 1. Cryptographic signature validity is a mandatory prerequisite, never sufficient alone.
        if (!request.signatureVerification.isCryptographicallyValid) {
            return denied(
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = request.signatureVerification.failure
                    ?: AuthenticationFailure(
                        code = SecurityFailureCode.INVALID_SIGNATURE,
                        safeMessage = "Sender signature is invalid",
                    ),
            )
        }

        val revocationOutcome = try {
            revocationChecker.checkPublicKeyRevocation(request.senderPublicKey)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return denied(
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Offline revocation check failed",
                ),
            )
        }
        if (revocationOutcome.status == RevocationCheckStatus.REVOKED) {
            return denied(
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = revocationOutcome.failure
                    ?: AuthorizationFailure(
                        code = SecurityFailureCode.CREDENTIAL_REVOKED,
                        safeMessage = "Sender key is revoked",
                    ),
            )
        }

        val bindingOutcome = try {
            keyBindingResolver?.resolveBinding(request.senderPublicKey)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return denied(
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Sender key binding check failed",
                ),
            )
        }
        if (bindingOutcome is SecurityOutcome.Failure) {
            return denied(
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = toDecisionFailure(bindingOutcome.failure, request.claimedCategory),
            )
        }
        val keyBinding = (bindingOutcome as? SecurityOutcome.Success)?.value
        if (keyBinding?.status == KeyBindingStatus.REVOKED) {
            return denied(
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.CREDENTIAL_REVOKED,
                    safeMessage = "Bound sender key has been revoked",
                ),
            )
        }

        // 2. Responder-only operations and responder category claims always require fail-closed authority checks.
        if (request.requestedOperation == SecurityOperation.RESPONDER_ONLY_OPERATION ||
            request.claimedCategory == SenderCategory.AUTHORIZED_RESPONDER
        ) {
            return evaluateResponderClaim(
                request = request,
                revocationOutcome = revocationOutcome,
                keyBinding = keyBinding,
            )
        }

        // 3. Citizen SEND_SOS path (allowed offline without responder privileges or identity claims).
        if (request.claimedCategory.isCitizenCategory) {
            return SenderAuthorizationDecision(
                status = AuthorizationStatus.AUTHORIZED,
                resolvedCategory = request.claimedCategory,
                requestedOperation = SecurityOperation.SEND_SOS,
                responderPrivilegesGranted = false,
                provesRealWorldIdentity = false,
                failure = null,
            )
        }

        // 4. UNKNOWN claimed category for SEND_SOS succeeds only if a local binding resolves a citizen category.
        if (keyBinding != null &&
            keyBinding.status == KeyBindingStatus.BOUND &&
            keyBinding.boundCategory.isCitizenCategory
        ) {
            return SenderAuthorizationDecision(
                status = AuthorizationStatus.AUTHORIZED,
                resolvedCategory = keyBinding.boundCategory,
                requestedOperation = SecurityOperation.SEND_SOS,
                responderPrivilegesGranted = false,
                provesRealWorldIdentity = false,
                failure = null,
            )
        }

        return denied(
            resolvedCategory = SenderCategory.UNKNOWN,
            requestedOperation = request.requestedOperation,
            failure = AuthorizationFailure(
                code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                safeMessage = "Sender category is unknown and cannot be authorized",
                senderCategory = request.claimedCategory,
            ),
        )
    }

    private suspend fun evaluateResponderClaim(
        request: SenderAuthorizationRequest,
        revocationOutcome: RevocationCheckOutcome,
        keyBinding: SenderKeyBinding?,
    ): SenderAuthorizationDecision {
        if (request.claimedCategory.isCitizenCategory &&
            request.requestedOperation == SecurityOperation.RESPONDER_ONLY_OPERATION
        ) {
            return denied(
                resolvedCategory = request.claimedCategory,
                requestedOperation = request.requestedOperation,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.INSUFFICIENT_PRIVILEGE,
                    safeMessage = "Citizen senders are not permitted to perform responder-only operations",
                    senderCategory = request.claimedCategory,
                ),
            )
        }

        if (revocationOutcome.status == RevocationCheckStatus.STATUS_UNAVAILABLE) {
            return denied(
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = revocationOutcome.failure
                    ?: AuthorizationFailure(
                        code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                        safeMessage = "Offline revocation state is required for responder authorization",
                    ),
            )
        }

        if (keyBinding != null &&
            keyBinding.status == KeyBindingStatus.BOUND &&
            (keyBinding.boundCategory != SenderCategory.AUTHORIZED_RESPONDER || !keyBinding.responderPrivilegesPermitted)
        ) {
            return denied(
                resolvedCategory = keyBinding.boundCategory,
                requestedOperation = request.requestedOperation,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.INSUFFICIENT_PRIVILEGE,
                    safeMessage = "Bound sender key does not hold responder privileges",
                    senderCategory = keyBinding.boundCategory,
                ),
            )
        }

        val evidence = request.toCredentialEvidenceByteArray()
        val credentialOutcome = try {
            credentialValidator.validate(
                senderPublicKey = request.senderPublicKey,
                rawCredentialEvidence = evidence,
                requestedOperation = request.requestedOperation,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            return denied(
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Responder credential validation failed",
                ),
            )
        } finally {
            evidence?.fill(0)
        }

        if (!credentialOutcome.isValid ||
            credentialOutcome.verifiedCategory != SenderCategory.AUTHORIZED_RESPONDER ||
            !credentialOutcome.responderPrivilegesGranted
        ) {
            return denied(
                resolvedCategory = SenderCategory.UNKNOWN,
                requestedOperation = request.requestedOperation,
                failure = credentialOutcome.failure
                    ?: AuthorizationFailure(
                        code = SecurityFailureCode.INSUFFICIENT_PRIVILEGE,
                        safeMessage = "Responder credential validation did not authorize responder privileges",
                    ),
            )
        }

        return SenderAuthorizationDecision(
            status = AuthorizationStatus.AUTHORIZED,
            resolvedCategory = SenderCategory.AUTHORIZED_RESPONDER,
            requestedOperation = request.requestedOperation,
            responderPrivilegesGranted = true,
            provesRealWorldIdentity = credentialOutcome.provesRealWorldIdentity,
            failure = null,
        )
    }

    private fun denied(
        resolvedCategory: SenderCategory,
        requestedOperation: SecurityOperation,
        failure: SecurityFailure,
    ): SenderAuthorizationDecision = SenderAuthorizationDecision(
        status = AuthorizationStatus.DENIED,
        resolvedCategory = resolvedCategory,
        requestedOperation = requestedOperation,
        responderPrivilegesGranted = false,
        provesRealWorldIdentity = false,
        failure = toDecisionFailure(failure, resolvedCategory),
    )

    private fun toDecisionFailure(
        failure: SecurityFailure,
        category: SenderCategory,
    ): SecurityFailure =
        if (failure.category == SecurityFailureCategory.AUTHORIZATION ||
            failure.category == SecurityFailureCategory.AUTHENTICATION
        ) {
            failure
        } else {
            AuthorizationFailure(
                code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                safeMessage = failure.safeMessage,
                senderCategory = category,
            )
        }
}
