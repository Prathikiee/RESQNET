package com.resqnet.app.security.integration

import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.DekPayloadCipher
import com.resqnet.app.security.crypto.HpkeCipherSuite
import com.resqnet.app.security.crypto.HpkeDekCipher
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.SymmetricPayloadAlgorithm
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailure
import com.resqnet.app.security.failure.SecurityFailureCategory
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.AuthorizationOutcome
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import com.resqnet.app.security.verification.SecurityVerificationOutcome
import com.resqnet.app.security.verification.SecurityVerificationRequest
import com.resqnet.app.security.verification.SignatureOutcome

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

        init {
            requireValidDecryptedOutcome(verificationOutcome)
        }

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
            ): Decrypted {
                requireValidDecryptedOutcome(verificationOutcome)
                return Decrypted(
                    buffer = plaintext.copyOf(),
                    verificationOutcome = verificationOutcome,
                    securityReport = securityReport,
                )
            }

            internal fun takeOwnership(
                plaintext: ByteArray,
                verificationOutcome: SecurityVerificationOutcome,
                securityReport: SanitizedSecurityReport,
            ): Decrypted {
                requireValidDecryptedOutcome(verificationOutcome)
                return Decrypted(
                    buffer = plaintext,
                    verificationOutcome = verificationOutcome,
                    securityReport = securityReport,
                )
            }

            private fun requireValidDecryptedOutcome(outcome: SecurityVerificationOutcome) {
                require(outcome.isSignatureValid) {
                    "Decrypted payload requires verified signature"
                }
                require(outcome.isSenderAuthorized) {
                    "Decrypted payload requires explicit sender authorization"
                }
                require(outcome.replayOutcome == ReplayOutcome.CLEAR) {
                    "Decrypted payload requires ReplayOutcome.CLEAR"
                }
                require(outcome.payloadDecryptionOutcome == PayloadDecryptionOutcome.DECRYPTED_SUCCESS) {
                    "Decrypted payload requires PayloadDecryptionOutcome.DECRYPTED_SUCCESS"
                }
                require(outcome.failure == null) {
                    "Decrypted payload must not carry an active SecurityFailure"
                }
            }
        }
    }

    data class Rejected(
        override val verificationOutcome: SecurityVerificationOutcome,
        override val securityReport: SanitizedSecurityReport,
    ) : GatewayDecryptionOutcome {
        init {
            require(verificationOutcome.payloadDecryptionOutcome != PayloadDecryptionOutcome.DECRYPTED_SUCCESS) {
                "Rejected outcome must not claim PayloadDecryptionOutcome.DECRYPTED_SUCCESS"
            }
        }
    }
}

/**
 * Gateway decryption port separating cryptographic/trust verification from transport/HTTP upload
 * (DEC-12 Option A vs Option B remains OPEN).
 */
interface GatewayPayloadDecryptionPort {
    suspend fun verifyAndDecrypt(request: GatewayDecryptionRequest): GatewayDecryptionOutcome
}

/**
 * Strict, non-fallback gateway request enforcing `DEC-03-SIG-V1` and `DEC-03-AAD-V1`
 * consistency across parsed header fields, HPKE DEK encapsulation, AES-256-GCM sealed payload,
 * replay metadata, and recipient key handle (`DEC-03` remains PROPOSED — PENDING TEAM REVIEW).
 */
class Dec03GatewayDecryptionRequest(
    val header: CanonicalHeaderMetadata,
    val signature: SignatureBytes,
    val claimedCategory: SenderCategory,
    val requestedOperation: SecurityOperation,
    val decryptionKey: DecryptionKeyHandle,
    val encapsulatedDek: HpkeEncapsulatedDek,
    val sealedPayload: AesGcmSealedPayload,
    hpkeContextInfo: ByteArray? = null,
    rawCredentialEvidence: ByteArray? = null,
    receivedCanonicalSignedBytes: ByteArray? = null,
    receivedAssociatedData: ByteArray? = null,
) {
    private val encodedContextInfo: ByteArray? = hpkeContextInfo?.copyOf()
    private val encodedCredentialEvidence: ByteArray? = rawCredentialEvidence?.copyOf()
    private val encodedReceivedSignedBytes: ByteArray? = receivedCanonicalSignedBytes?.copyOf()
    private val encodedReceivedAad: ByteArray? = receivedAssociatedData?.copyOf()

    fun hpkeContextInfoBytes(): ByteArray? = encodedContextInfo?.copyOf()

    fun rawCredentialEvidenceBytes(): ByteArray? = encodedCredentialEvidence?.copyOf()

    fun receivedCanonicalSignedBytesOrNull(): ByteArray? = encodedReceivedSignedBytes?.copyOf()

    fun receivedAssociatedDataOrNull(): ByteArray? = encodedReceivedAad?.copyOf()

    override fun toString(): String =
        "Dec03GatewayDecryptionRequest(header=$header, decryptionKey=$decryptionKey, " +
            "sealedPayload=$sealedPayload, encapsulatedDek=$encapsulatedDek, " +
            "hasReceivedSignedBytes=${encodedReceivedSignedBytes != null}, " +
            "hasReceivedAad=${encodedReceivedAad != null})"
}

/**
 * Extension port for strict `DEC-03` canonical gateway verification and decryption where the
 * gateway independently reconstructs `DEC-03-SIG-V1` and `DEC-03-AAD-V1` from parsed envelope fields
 * and rejects any caller/wire disagreement before touching replay state or private decryption keys.
 */
interface Dec03GatewayPayloadDecryptionPort {
    suspend fun verifyAndDecryptDec03(request: Dec03GatewayDecryptionRequest): GatewayDecryptionOutcome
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
) : GatewayPayloadDecryptionPort, Dec03GatewayPayloadDecryptionPort {

    override suspend fun verifyAndDecryptDec03(
        request: Dec03GatewayDecryptionRequest,
    ): GatewayDecryptionOutcome {
        val preFailure = validateAndBuildDec03Inputs(request)
        if (preFailure is SecurityOutcome.Failure) {
            return preCoordinatorRejected(preFailure.failure)
        }
        val validated = (preFailure as SecurityOutcome.Success).value
        return verifyAndDecrypt(validated)
    }

    private fun validateAndBuildDec03Inputs(
        request: Dec03GatewayDecryptionRequest,
    ): SecurityOutcome<GatewayDecryptionRequest> {
        if (request.sealedPayload.algorithm != SymmetricPayloadAlgorithm.AES_256_GCM_NO_PREFIX ||
            request.sealedPayload.formatVersion != AesGcmSealedPayload.CURRENT_FORMAT_VERSION
        ) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Unsupported sealed payload algorithm or format version",
                ),
            )
        }
        if (request.encapsulatedDek.suite != HpkeCipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_NO_PREFIX ||
            request.encapsulatedDek.formatVersion != HpkeEncapsulatedDek.CURRENT_FORMAT_VERSION
        ) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Unsupported HPKE cipher suite or format version",
                ),
            )
        }

        val expectedKeyId = request.header.recipientKeyId
        val actualHandleKeyId = request.decryptionKey.keyId?.value
        if (expectedKeyId != null && expectedKeyId != actualHandleKeyId) {
            return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_NOT_FOUND,
                    safeMessage = "Gateway decryption key identifier does not match envelope recipient_key_id",
                    keyAlias = request.decryptionKey.alias,
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        }
        if (expectedKeyId == null && actualHandleKeyId != null) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Envelope omits recipient_key_id expected by recipient key handle",
                ),
            )
        }

        val canonicalInput = CanonicalSignedEnvelopeInput.fromSealedPayload(
            header = request.header,
            sealedPayload = request.sealedPayload,
            encapsulatedDek = request.encapsulatedDek,
        )
        val expectedSignedOutcome = Dec03CanonicalCodec.encodeCanonicalSignedBytes(canonicalInput)
        if (expectedSignedOutcome is SecurityOutcome.Failure) {
            return expectedSignedOutcome
        }
        val expectedSignedBytes = (expectedSignedOutcome as SecurityOutcome.Success).value

        request.receivedCanonicalSignedBytesOrNull()?.let { receivedBytes ->
            val decoded = Dec03CanonicalCodec.decodeAndValidateCanonicalSignedBytes(receivedBytes)
            if (decoded is SecurityOutcome.Failure) {
                return decoded
            }
            val decodedInput = (decoded as SecurityOutcome.Success).value
            if (decodedInput != canonicalInput || !receivedBytes.contentEquals(expectedSignedBytes)) {
                return SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                        safeMessage = "Parsed envelope fields disagree with DEC-03-SIG-V1 canonical signed bytes",
                    ),
                )
            }
        }

        val expectedAadOutcome = Dec03CanonicalCodec.encodeAssociatedData(request.header)
        if (expectedAadOutcome is SecurityOutcome.Failure) {
            return expectedAadOutcome
        }
        val expectedAadBytes = (expectedAadOutcome as SecurityOutcome.Success).value

        request.receivedAssociatedDataOrNull()?.let { receivedAad ->
            val decodedAad = Dec03CanonicalCodec.decodeAndValidateAssociatedData(receivedAad)
            if (decodedAad is SecurityOutcome.Failure) {
                return decodedAad
            }
            if (!receivedAad.contentEquals(expectedAadBytes)) {
                return SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                        safeMessage = "Supplied AAD disagrees with independently reconstructed DEC-03-AAD-V1 bytes",
                    ),
                )
            }
        }

        val verificationRequest = SecurityVerificationRequest(
            senderPublicKey = SigningPublicKey(request.header.senderPublicKeyBytes()),
            canonicalPayload = expectedSignedBytes,
            signature = request.signature,
            claimedCategory = request.claimedCategory,
            requestedOperation = request.requestedOperation,
            replayCheckRequest = ReplayCheckRequest(
                messageId = request.header.messageId,
                messageTimestampMillis = request.header.creationTimeMillis,
                expirationTimeMillis = request.header.ttlExpiryMillis,
            ),
            rawCredentialEvidence = request.rawCredentialEvidenceBytes(),
        )
        return SecurityOutcome.Success(
            GatewayDecryptionRequest(
                verificationRequest = verificationRequest,
                decryptionKey = request.decryptionKey,
                encapsulatedDek = request.encapsulatedDek,
                sealedPayload = request.sealedPayload,
                hpkeContextInfo = request.hpkeContextInfoBytes(),
                payloadAssociatedData = expectedAadBytes,
            ),
        )
    }

    private fun preCoordinatorRejected(failure: SecurityFailure): GatewayDecryptionOutcome.Rejected {
        val outcome = SecurityVerificationOutcome(
            signatureOutcome = SignatureOutcome.UNVERIFIED,
            authorizationOutcome = AuthorizationOutcome.NOT_EVALUATED,
            payloadDecryptionOutcome = PayloadDecryptionOutcome.NOT_ATTEMPTED,
            replayOutcome = ReplayOutcome.NOT_CHECKED,
            senderCategory = SenderCategory.UNKNOWN,
            failure = failure,
        )
        return GatewayDecryptionOutcome.Rejected(
            verificationOutcome = outcome,
            securityReport = SecurityFailureSanitizer.toReport(outcome),
        )
    }

    override suspend fun verifyAndDecrypt(request: GatewayDecryptionRequest): GatewayDecryptionOutcome {
        // Stage 1-4: Verify signature, authorization, and mandatory replay state before touching gateway decryption keys.
        val verificationReport = coordinator.verify(request.verificationRequest)
        val preOutcome = verificationReport.outcome
        if (!preOutcome.isEligibleForRelayForwarding ||
            preOutcome.payloadDecryptionOutcome != PayloadDecryptionOutcome.NOT_ATTEMPTED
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
                val safeFailure = if (
                    dekOutcome.failure.category == SecurityFailureCategory.CRYPTOGRAPHIC_OPERATION ||
                    dekOutcome.failure.category == SecurityFailureCategory.AUTHENTICATION ||
                    dekOutcome.failure.category == SecurityFailureCategory.KEY_MANAGEMENT
                ) {
                    dekOutcome.failure
                } else {
                    CryptographicOperationFailure(
                        code = SecurityFailureCode.DECRYPTION_FAILED,
                        safeMessage = "Gateway DEK decapsulation failed",
                    )
                }
                val failedOutcome = preOutcome.copy(
                    payloadDecryptionOutcome = PayloadDecryptionOutcome.DECRYPTION_FAILED,
                    failure = safeFailure,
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
