package com.resqnet.app.dtn.ingress

import androidx.room.withTransaction
import com.resqnet.app.dtn.db.DtnDatabase
import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.security.integration.MeshIncomingSecurityPort
import com.resqnet.app.security.integration.RelayForwardingDisposition
import com.resqnet.app.security.integration.RelayVerificationDecision
import com.resqnet.app.security.verification.SecurityVerificationRequest
import kotlinx.coroutines.CancellationException

sealed interface DtnIngressResult {
    data class Enqueued(
        val envelope: DtnEnvelope,
        val decision: RelayVerificationDecision,
    ) : DtnIngressResult

    data class Rejected(
        val decision: RelayVerificationDecision,
        val reason: String,
    ) : DtnIngressResult

    data class Failed(
        val cause: Throwable,
    ) : DtnIngressResult
}

class SecurityVerificationRejectedException(
    val decision: RelayVerificationDecision,
    message: String,
) : Exception(message)

class EnvelopePersistenceFailedException(
    message: String,
) : Exception(message)

/**
 * Ingress gate ensuring incoming messages pass cryptographic verification before DTN persistence.
 *
 * Verification, deduplication recording, and envelope persistence execute within a single atomic
 * Room transaction. If verification fails or envelope insertion fails, the entire transaction rolls
 * back so rejected or un-enqueued messages leave no residual deduplication state.
 */
class SecureDtnIngress(
    private val database: DtnDatabase,
    private val securityPort: MeshIncomingSecurityPort,
) {
    suspend fun processIncomingEnvelope(
        envelope: DtnEnvelope,
        verificationRequest: SecurityVerificationRequest,
    ): DtnIngressResult {
        return try {
            var decision: RelayVerificationDecision? = null

            database.withTransaction {
                val verDecision = securityPort.verifyIncomingForRelay(verificationRequest)
                decision = verDecision

                if (verDecision.forwardingDisposition != RelayForwardingDisposition.ALLOW_CIPHERTEXT_FORWARD) {
                    throw SecurityVerificationRejectedException(
                        decision = verDecision,
                        message = "Security verification rejected envelope messageId=${envelope.messageId}",
                    )
                }

                val rowId = database.envelopeDao().insertEnvelope(envelope.toEntity())
                if (rowId == -1L) {
                    throw EnvelopePersistenceFailedException(
                        "Failed to insert envelope into database for messageId=${envelope.messageId}",
                    )
                }
            }

            val finalDecision = decision ?: throw IllegalStateException("Verification decision null")
            DtnIngressResult.Enqueued(
                envelope = envelope,
                decision = finalDecision,
            )
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (rejected: SecurityVerificationRejectedException) {
            DtnIngressResult.Rejected(
                decision = rejected.decision,
                reason = rejected.message ?: "Security verification rejected envelope",
            )
        } catch (persistFail: EnvelopePersistenceFailedException) {
            DtnIngressResult.Failed(persistFail)
        } catch (e: Exception) {
            DtnIngressResult.Failed(e)
        }
    }
}
