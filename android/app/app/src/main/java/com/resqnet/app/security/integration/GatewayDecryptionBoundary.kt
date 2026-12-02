package com.resqnet.app.security.integration

import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.DekPayloadCipher
import com.resqnet.app.security.crypto.HpkeDekCipher
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import com.resqnet.app.security.verification.SecurityVerificationOutcome
import com.resqnet.app.security.verification.SecurityVerificationRequest

/**
 * Policy-independent gateway decryption input bundle combining an already-parsed envelope's
 * security verification inputs with HPKE DEK encapsulation and AES-256-GCM ciphertext.
 *
 * Key distribution and wire header extraction remain OPEN under DEC-02, DEC-03, and DEC-12.
 */
class GatewayDecryptionRequest(
    val verificationRequest: SecurityVerificationRequest,
    val decryptionKey: DecryptionKeyHandle,
    val encapsulatedDek: HpkeEncapsulatedDek,
    val sealedPayload: AesGcmSealedPayload,
    hpkeContextInfo: ByteArray? = null,
    payloadAssociatedData: ByteArray? = null,
) {
    private val encodedContextInfo: ByteArray? = hpkeContextInfo?.copyOf()
    private val encodedAad: ByteArray? = payloadAssociatedData?.copyOf()

    fun hpkeContextInfoBytes(): ByteArray? = encodedContextInfo?.copyOf()

    fun payloadAssociatedDataBytes(): ByteArray? = encodedAad?.copyOf()

    override fun toString(): String =
        "GatewayDecryptionRequest(decryptionKey=$decryptionKey, sealedPayload=$sealedPayload, encapsulatedDek=$encapsulatedDek)"
}

/**
 * Result of executing the full gateway verification-then-decryption security boundary.
 */
sealed interface GatewayDecryptionOutcome {
    val verificationOutcome: SecurityVerificationOutcome
    val securityReport: SanitizedSecurityReport

    /**
     * Wipeable container holding authenticated decrypted SOS plaintext bytes for authorized
     * gateway processing. Callers must close via `use { ... }` or [wipe] once consumed.
     *
     * JVM limitation: clearing the owned backing [ByteArray] performs best-effort zeroization of
     * this holder only; JVM garbage collection, defensive caller copies returned by [toByteArray],
     * or internal copies inside underlying crypto providers cannot be deterministically erased.
     */
    class Decrypted private constructor(
        private val buffer: ByteArray,
        override val verificationOutcome: SecurityVerificationOutcome,
        override val securityReport: SanitizedSecurityReport,
    ) : GatewayDecryptionOutcome, AutoCloseable {
        private val lock = Any()

        @Volatile
        private var closed: Boolean = false

        val isClosed: Boolean
            get() = closed

        val sizeBytes: Int
            get() = synchronized(lock) {
                checkNotClosed()
                buffer.size
            }

        /**
         * Grants scoped access to the owned plaintext buffer without allocating an extra copy.
         * Callers must not retain the provided [ByteArray] reference outside [block].
         */
        inline fun <R> useBytes(block: (ByteArray) -> R): R {
            val owned = borrowBufferForScopedUse()
            return block(owned)
        }

        fun toByteArray(): ByteArray = synchronized(lock) {
            checkNotClosed()
            buffer.copyOf()
        }

        @PublishedApi
        internal fun borrowBufferForScopedUse(): ByteArray = synchronized(lock) {
            checkNotClosed()
            buffer
        }

        fun wipe() {
            synchronized(lock) {
                if (!closed) {
                    closed = true
                    buffer.fill(0)
                }
            }
        }

        override fun close() {
            wipe()
        }

        private fun checkNotClosed() {
            check(!closed) { "Decrypted payload has already been closed and wiped" }
        }

        override fun toString(): String =
            if (closed) {
                "GatewayDecryptionOutcome.Decrypted(closed=true, outcome=$verificationOutcome)"
            } else {
                "GatewayDecryptionOutcome.Decrypted(closed=false, sizeBytes=${buffer.size}, outcome=$verificationOutcome)"
            }

        companion object {
            fun fromCopy(
                plaintext: ByteArray,
                verificationOutcome: SecurityVerificationOutcome,
                securityReport: SanitizedSecurityReport,
            ): Decrypted = Decrypted(
                buffer = plaintext.copyOf(),
                verificationOutcome = verificationOutcome,
                securityReport = securityReport,
            )

            internal fun takeOwnership(
                plaintext: ByteArray,
                verificationOutcome: SecurityVerificationOutcome,
                securityReport: SanitizedSecurityReport,
            ): Decrypted = Decrypted(
                buffer = plaintext,
                verificationOutcome = verificationOutcome,
                securityReport = securityReport,
            )
        }
    }

    data class Rejected(
        override val verificationOutcome: SecurityVerificationOutcome,
        override val securityReport: SanitizedSecurityReport,
    ) : GatewayDecryptionOutcome
}

/**
 * Gateway decryption port separating cryptographic/trust verification from transport/HTTP upload
 * (DEC-12 Option A vs Option B remains OPEN).
 */
interface GatewayPayloadDecryptionPort {
    suspend fun verifyAndDecrypt(request: GatewayDecryptionRequest): GatewayDecryptionOutcome
}

/**
 * Enforces fail-closed gateway decryption sequence:
 * 1. Signature verification, mandatory replay verification, and sender authorization via [SecurityVerificationCoordinator].
 * 2. HPKE DEK decapsulation via [HpkeDekCipher] into transient wipeable [com.resqnet.app.security.key.SecretKeyMaterial].
 * 3. AES-256-GCM authenticated decryption via [DekPayloadCipher] binding AAD.
 *
 * Never attempts private-key HPKE operations or AES decryption unless upstream verification passes,
 * and never exposes plaintext DEKs or unauthenticated plaintext bytes.
 */
class CoordinatorGatewayDecryptionPort(
    private val coordinator: SecurityVerificationCoordinator,
    private val hpkeDekCipher: HpkeDekCipher,
    private val payloadCipher: DekPayloadCipher,
) : GatewayPayloadDecryptionPort {

    override suspend fun verifyAndDecrypt(request: GatewayDecryptionRequest): GatewayDecryptionOutcome {
        // Stage 1-4: Verify signature, authorization, and mandatory replay state before touching gateway decryption keys.
        val verificationReport = coordinator.verify(request.verificationRequest)
        val preOutcome = verificationReport.outcome
        if (!preOutcome.isSignatureValid ||
            !preOutcome.isSenderAuthorized ||
            preOutcome.replayOutcome != ReplayOutcome.CLEAR ||
            preOutcome.failure != null
        ) {
            return GatewayDecryptionOutcome.Rejected(
                verificationOutcome = preOutcome,
                securityReport = SecurityFailureSanitizer.toReport(preOutcome),
            )
        }

        // Stage 5: HPKE DEK decapsulation
        val dekOutcome = hpkeDekCipher.decapsulateDek(
            recipientKey = request.decryptionKey,
            encapsulatedDek = request.encapsulatedDek,
            contextInfo = request.hpkeContextInfoBytes(),
        )
        val dekMaterial = when (dekOutcome) {
            is SecurityOutcome.Success -> dekOutcome.value
            is SecurityOutcome.Failure -> {
                val failedOutcome = preOutcome.copy(
                    payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTION_FAILED,
                    failure = dekOutcome.failure,
                )
                return GatewayDecryptionOutcome.Rejected(
                    verificationOutcome = failedOutcome,
                    securityReport = SecurityFailureSanitizer.toReport(failedOutcome),
                )
            }
        }

        // Stage 6: AES-256-GCM authenticated decryption under scoped DEK lifetime
        return dekMaterial.use { dek ->
            when (
                val decryptOutcome = payloadCipher.decrypt(
                    dek = dek,
                    encryptedData = request.sealedPayload,
                    associatedData = request.payloadAssociatedDataBytes(),
                )
            ) {
                is SecurityOutcome.Failure -> {
                    val safeFailure = if (
                        decryptOutcome.failure.code == SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH ||
                        decryptOutcome.failure.code == SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT ||
                        decryptOutcome.failure.code == SecurityFailureCode.DECRYPTION_FAILED ||
                        decryptOutcome.failure.code == SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE
                    ) {
                        decryptOutcome.failure
                    } else {
                        AuthenticationFailure(
                            code = SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
                            safeMessage = "Gateway payload decryption failed",
                        )
                    }
                    val failedOutcome = preOutcome.copy(
                        payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTION_FAILED,
                        failure = safeFailure,
                    )
                    GatewayDecryptionOutcome.Rejected(
                        verificationOutcome = failedOutcome,
                        securityReport = SecurityFailureSanitizer.toReport(failedOutcome),
                    )
                }

                is SecurityOutcome.Success -> {
                    val plaintext = decryptOutcome.value
                    var ownershipTransferred = false
                    try {
                        val successOutcome = preOutcome.copy(
                            payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTED_SUCCESS,
                            failure = null,
                        )
                        val decrypted = GatewayDecryptionOutcome.Decrypted.takeOwnership(
                            plaintext = plaintext,
                            verificationOutcome = successOutcome,
                            securityReport = SecurityFailureSanitizer.toReport(successOutcome),
                        )
                        ownershipTransferred = true
                        decrypted
                    } finally {
                        // Wipe only if ownership was NOT transferred into Decrypted.
                        if (!ownershipTransferred) {
                            plaintext.fill(0)
                        }
                    }
                }
            }
        }
    }
}
