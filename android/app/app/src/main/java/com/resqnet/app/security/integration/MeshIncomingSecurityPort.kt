package com.resqnet.app.security.integration

import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import com.resqnet.app.security.verification.SecurityVerificationOutcome
import com.resqnet.app.security.verification.SecurityVerificationRequest

/**
 * Explicit relay forwarding policy outcome enforcing that relay nodes forward verified
 * ciphertext only and never drop verification checks to optimize throughput.
 */
enum class RelayForwardingDisposition {
    ALLOW_CIPHERTEXT_FORWARD,
    REJECT_DROP,
}

data class RelayVerificationDecision(
    val messageId: String?,
    val requestedOperation: SecurityOperation,
    val verificationOutcome: SecurityVerificationOutcome,
    val forwardingDisposition: RelayForwardingDisposition,
    val securityReport: SanitizedSecurityReport,
) {
    val isEligibleForRelayForwarding: Boolean
        get() = forwardingDisposition == RelayForwardingDisposition.ALLOW_CIPHERTEXT_FORWARD

    init {
        if (forwardingDisposition == RelayForwardingDisposition.ALLOW_CIPHERTEXT_FORWARD) {
            require(!messageId.isNullOrBlank()) {
                "ALLOW_CIPHERTEXT_FORWARD requires a non-blank messageId"
            }
            require(verificationOutcome.isEligibleForRelayForwarding) {
                "ALLOW_CIPHERTEXT_FORWARD requires verificationOutcome.isEligibleForRelayForwarding=true"
            }
            require(verificationOutcome.payloadDecryptionOutcome == PayloadDecryptionOutcome.NOT_ATTEMPTED) {
                "Relay nodes must not attempt payload decryption before forwarding ciphertext"
            }
            require(verificationOutcome.failure == null) {
                "ALLOW_CIPHERTEXT_FORWARD must not carry an active SecurityFailure"
            }
        }
    }
}

/**
 * Security boundary for Prathik's Mesh Transport and Pooja's DTN enqueue gate.
 * Accepts reassembled packet inputs wrapped in [SecurityVerificationRequest] once DEC-03/DEC-06
 * envelope parsing exists, and returns an authoritative forwarding disposition.
 */
interface MeshIncomingSecurityPort {
    suspend fun verifyIncomingForRelay(request: SecurityVerificationRequest): RelayVerificationDecision
}

/**
 * Default [MeshIncomingSecurityPort] backed by [SecurityVerificationCoordinator].
 * Fails closed whenever replay verification is missing, disabled, expired, or unauthorized,
 * and ensures relays operate strictly on encrypted payloads (`NOT_ATTEMPTED` decryption).
 */
class CoordinatorMeshIncomingSecurityPort(
    private val coordinator: SecurityVerificationCoordinator,
) : MeshIncomingSecurityPort {

    override suspend fun verifyIncomingForRelay(
        request: SecurityVerificationRequest,
    ): RelayVerificationDecision {
        val report = coordinator.verify(request)
        val outcome = report.outcome
        val disposition = if (
            outcome.isEligibleForRelayForwarding &&
            outcome.payloadDecryptionOutcome == PayloadDecryptionOutcome.NOT_ATTEMPTED
        ) {
            RelayForwardingDisposition.ALLOW_CIPHERTEXT_FORWARD
        } else {
            RelayForwardingDisposition.REJECT_DROP
        }

        return RelayVerificationDecision(
            messageId = request.replayCheckRequest?.messageId,
            requestedOperation = report.requestedOperation,
            verificationOutcome = outcome,
            forwardingDisposition = disposition,
            securityReport = SecurityFailureSanitizer.toReport(outcome),
        )
    }
}
