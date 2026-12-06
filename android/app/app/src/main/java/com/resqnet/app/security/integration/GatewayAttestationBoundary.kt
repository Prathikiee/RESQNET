package com.resqnet.app.security.integration

import com.resqnet.app.dtn.model.DtnEnvelope
import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.crypto.MessageSigner
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.SignatureVerificationStatus
import com.resqnet.app.security.crypto.SignatureVerifier
import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.SigningKeyManager
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.AuthorizationOutcome
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SignatureOutcome
import kotlinx.coroutines.CancellationException
import java.io.ByteArrayInputStream
import java.io.ByteArrayOutputStream
import java.io.DataInputStream
import java.io.DataOutputStream
import java.io.EOFException
import java.io.IOException
import java.nio.ByteBuffer
import java.nio.charset.CharacterCodingException
import java.nio.charset.CodingErrorAction
import java.security.MessageDigest
import java.util.concurrent.atomic.AtomicLong

/**
 * Canonical `DEC-12` Option B gateway attestation claims binding gateway identity, monotonic
 * sequence, SHA-256 digests of the originating signed envelope and authenticated plaintext payload,
 * and boolean verification flags that can never assert checks that were not actually performed.
 */
class GatewayAttestationClaims(
    val protocolVersion: Int = Dec12GatewayAttestationCodec.ATTESTATION_VERSION_V1,
    val messageId: String,
    val gatewayId: String,
    val gatewayPublicKey: SigningPublicKey,
    val attestationTimestampMillis: Long,
    val sequenceNumber: Long,
    originEnvelopeSha256: ByteArray,
    canonicalPayloadSha256: ByteArray,
    val originSignatureVerified: Boolean,
    val senderAuthorized: Boolean,
    val replayCleared: Boolean,
    val payloadDecrypted: Boolean,
) {
    private val encodedOriginDigest: ByteArray = originEnvelopeSha256.copyOf()
    private val encodedPayloadDigest: ByteArray = canonicalPayloadSha256.copyOf()

    init {
        require(originSignatureVerified && senderAuthorized && replayCleared && payloadDecrypted) {
            "GatewayAttestationClaims cannot assert unverified or failed checks"
        }
        require(encodedOriginDigest.size == SHA256_SIZE_BYTES) {
            "originEnvelopeSha256 must be $SHA256_SIZE_BYTES bytes"
        }
        require(encodedPayloadDigest.size == SHA256_SIZE_BYTES) {
            "canonicalPayloadSha256 must be $SHA256_SIZE_BYTES bytes"
        }
        require(gatewayPublicKey.sizeBytes == Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
            "gatewayPublicKey must be 32 bytes"
        }
        require(messageId.isNotBlank() && gatewayId.isNotBlank()) {
            "messageId and gatewayId must not be blank"
        }
        require(attestationTimestampMillis >= 0L && sequenceNumber >= 0L) {
            "attestationTimestampMillis and sequenceNumber must be non-negative"
        }
    }

    fun originEnvelopeSha256Bytes(): ByteArray = encodedOriginDigest.copyOf()

    fun canonicalPayloadSha256Bytes(): ByteArray = encodedPayloadDigest.copyOf()

    override fun equals(other: Any?): Boolean =
        this === other || (
            other is GatewayAttestationClaims &&
                protocolVersion == other.protocolVersion &&
                messageId == other.messageId &&
                gatewayId == other.gatewayId &&
                gatewayPublicKey == other.gatewayPublicKey &&
                attestationTimestampMillis == other.attestationTimestampMillis &&
                sequenceNumber == other.sequenceNumber &&
                encodedOriginDigest.contentEquals(other.encodedOriginDigest) &&
                encodedPayloadDigest.contentEquals(other.encodedPayloadDigest) &&
                originSignatureVerified == other.originSignatureVerified &&
                senderAuthorized == other.senderAuthorized &&
                replayCleared == other.replayCleared &&
                payloadDecrypted == other.payloadDecrypted
            )

    override fun hashCode(): Int {
        var result = protocolVersion
        result = 31 * result + messageId.hashCode()
        result = 31 * result + gatewayId.hashCode()
        result = 31 * result + gatewayPublicKey.hashCode()
        result = 31 * result + attestationTimestampMillis.hashCode()
        result = 31 * result + sequenceNumber.hashCode()
        result = 31 * result + encodedOriginDigest.contentHashCode()
        result = 31 * result + encodedPayloadDigest.contentHashCode()
        return result
    }

    override fun toString(): String =
        "GatewayAttestationClaims(version=$protocolVersion, gatewayId=$gatewayId, sequence=$sequenceNumber, " +
            "originSig=$originSignatureVerified, senderAuth=$senderAuthorized, replay=$replayCleared, decrypted=$payloadDecrypted)"

    companion object {
        const val SHA256_SIZE_BYTES: Int = 32
    }
}

class SignedGatewayAttestation(
    val claims: GatewayAttestationClaims,
    canonicalAttestationBytes: ByteArray,
    val gatewaySignature: SignatureBytes,
) {
    private val encodedAttestationBytes: ByteArray = canonicalAttestationBytes.copyOf()

    fun canonicalAttestationBytes(): ByteArray = encodedAttestationBytes.copyOf()

    override fun toString(): String =
        "SignedGatewayAttestation(claims=$claims, gatewaySignature=$gatewaySignature)"
}

/**
 * Deterministic `DEC-12-ATT-V1` binary serializer and parser for gateway attestation evidence.
 */
object Dec12GatewayAttestationCodec {
    const val ATTESTATION_VERSION_V1: Int = 1
    private val DOMAIN_TAG: ByteArray = "RESQNET-ATT-V1".toByteArray(Charsets.US_ASCII)
    private const val MAX_ID_BYTES: Int = 256
    private const val BIT_ORIGIN_SIG: Int = 0x01
    private const val BIT_SENDER_AUTH: Int = 0x02
    private const val BIT_REPLAY_CLEAR: Int = 0x04
    private const val BIT_DECRYPTED: Int = 0x08
    private const val REQUIRED_ALL_FLAGS: Int =
        BIT_ORIGIN_SIG or BIT_SENDER_AUTH or BIT_REPLAY_CLEAR or BIT_DECRYPTED

    fun encodeCanonicalBytes(claims: GatewayAttestationClaims): SecurityOutcome<ByteArray> {
        if (claims.protocolVersion != ATTESTATION_VERSION_V1) {
            return malformed("Unsupported attestation protocolVersion=${claims.protocolVersion}")
        }
        val msgBytes = claims.messageId.toByteArray(Charsets.UTF_8)
        val gwBytes = claims.gatewayId.toByteArray(Charsets.UTF_8)
        if (msgBytes.size > MAX_ID_BYTES || gwBytes.size > MAX_ID_BYTES) {
            return malformed("Attestation identifiers exceed maximum byte length")
        }
        val out = ByteArrayOutputStream(192)
        DataOutputStream(out).use { d ->
            d.write(DOMAIN_TAG)
            d.writeShort(claims.protocolVersion)
            d.writeShort(msgBytes.size); d.write(msgBytes)
            d.writeShort(gwBytes.size); d.write(gwBytes)
            d.writeShort(Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES)
            d.write(claims.gatewayPublicKey.toByteArray())
            d.writeLong(claims.attestationTimestampMillis)
            d.writeLong(claims.sequenceNumber)
            d.write(claims.originEnvelopeSha256Bytes())
            d.write(claims.canonicalPayloadSha256Bytes())
            d.writeByte(REQUIRED_ALL_FLAGS)
            d.flush()
        }
        return SecurityOutcome.Success(out.toByteArray())
    }

    fun decodeAndValidate(canonicalBytes: ByteArray): SecurityOutcome<GatewayAttestationClaims> {
        return try {
            DataInputStream(ByteArrayInputStream(canonicalBytes)).use { d ->
                val tag = ByteArray(DOMAIN_TAG.size).also { d.readFully(it) }
                if (!tag.contentEquals(DOMAIN_TAG)) {
                    return malformed("Invalid DEC-12-ATT-V1 domain tag")
                }
                val version = d.readUnsignedShort()
                if (version != ATTESTATION_VERSION_V1) {
                    return malformed("Unsupported attestation protocolVersion=$version")
                }
                val messageId = readStrictUtf8(d, "message_id")
                    ?: return malformed("Malformed message_id in gateway attestation")
                val gatewayId = readStrictUtf8(d, "gateway_id")
                    ?: return malformed("Malformed gateway_id in gateway attestation")
                val pubLen = d.readUnsignedShort()
                if (pubLen != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
                    return malformed("Invalid gatewayPublicKey length in attestation")
                }
                val pubBytes = ByteArray(pubLen).also { d.readFully(it) }
                val ts = d.readLong()
                val seq = d.readLong()
                if (ts < 0L || seq < 0L) {
                    return malformed("Invalid attestation timestamp or sequence number")
                }
                val originSha = ByteArray(GatewayAttestationClaims.SHA256_SIZE_BYTES).also { d.readFully(it) }
                val payloadSha = ByteArray(GatewayAttestationClaims.SHA256_SIZE_BYTES).also { d.readFully(it) }
                val flags = d.readUnsignedByte()
                if (flags != REQUIRED_ALL_FLAGS) {
                    return malformed("Gateway attestation does not attest all required verification checks")
                }
                if (d.read() != -1) {
                    return malformed("Unexpected trailing bytes in DEC-12-ATT-V1 stream")
                }
                SecurityOutcome.Success(
                    GatewayAttestationClaims(
                        protocolVersion = version,
                        messageId = messageId,
                        gatewayId = gatewayId,
                        gatewayPublicKey = SigningPublicKey(pubBytes),
                        attestationTimestampMillis = ts,
                        sequenceNumber = seq,
                        originEnvelopeSha256 = originSha,
                        canonicalPayloadSha256 = payloadSha,
                        originSignatureVerified = true,
                        senderAuthorized = true,
                        replayCleared = true,
                        payloadDecrypted = true,
                    ),
                )
            }
        } catch (_: EOFException) {
            malformed("Truncated DEC-12-ATT-V1 gateway attestation")
        } catch (_: IOException) {
            malformed("Malformed DEC-12-ATT-V1 gateway attestation")
        } catch (_: IllegalArgumentException) {
            malformed("Invalid claims inside DEC-12-ATT-V1 gateway attestation")
        }
    }

    private fun readStrictUtf8(d: DataInputStream, @Suppress("UNUSED_PARAMETER") label: String): String? {
        val len = d.readUnsignedShort()
        if (len <= 0 || len > MAX_ID_BYTES) return null
        val bytes = ByteArray(len).also { d.readFully(it) }
        val decoded = try {
            Charsets.UTF_8
                .newDecoder()
                .onMalformedInput(CodingErrorAction.REPORT)
                .onUnmappableCharacter(CodingErrorAction.REPORT)
                .decode(ByteBuffer.wrap(bytes))
                .toString()
        } catch (_: CharacterCodingException) {
            return null
        }
        if (decoded.isBlank() || decoded.trim() != decoded || decoded.any { it.isISOControl() }) {
            return null
        }
        return decoded
    }

    private fun malformed(message: String): SecurityOutcome.Failure = SecurityOutcome.Failure(
        AuthenticationFailure(
            code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            safeMessage = message,
        ),
    )
}

/**
 * Backend/gateway attestation issuer & verifier ensuring gateway attestation evidence can ONLY be
 * minted from an authentic [GatewayDecryptionOutcome.Decrypted] outcome whose security state
 * confirms signature verification, sender authorization, clear replay state, and AEAD decryption.
 */
class GatewayAttestationService(
    private val gatewayId: String,
    private val gatewaySigningKeyHandle: SigningKeyHandle,
    private val signingKeyManager: SigningKeyManager,
    private val messageSigner: MessageSigner,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
    initialSequenceNumber: Long = 1L,
) {
    private val sequenceGenerator = AtomicLong(initialSequenceNumber)

    init {
        require(gatewayId.isNotBlank() && gatewayId.trim() == gatewayId) {
            "gatewayId must not be blank or padded"
        }
        require(initialSequenceNumber >= 0L) { "initialSequenceNumber must be >= 0" }
    }

    suspend fun issueAttestation(
        request: Dec03GatewayDecryptionRequest,
        decryptionOutcome: GatewayDecryptionOutcome,
    ): SecurityOutcome<SignedGatewayAttestation> {
        if (decryptionOutcome !is GatewayDecryptionOutcome.Decrypted) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Cannot issue gateway attestation for rejected envelope",
                ),
            )
        }
        val vo = decryptionOutcome.verificationOutcome
        if (vo.signatureOutcome != SignatureOutcome.SIGNATURE_VERIFIED ||
            vo.authorizationOutcome != AuthorizationOutcome.SENDER_AUTHORIZED ||
            vo.replayOutcome != ReplayOutcome.CLEAR ||
            vo.payloadDecryptionOutcome != PayloadDecryptionOutcome.DECRYPTED_SUCCESS ||
            vo.failure != null
        ) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Cannot issue gateway attestation when verification checks are incomplete",
                ),
            )
        }

        val canonicalSigned = when (
            val encoded = Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                CanonicalSignedEnvelopeInput.fromSealedPayload(
                    header = request.header,
                    sealedPayload = request.sealedPayload,
                    encapsulatedDek = request.encapsulatedDek,
                ),
            )
        ) {
            is SecurityOutcome.Failure -> return encoded
            is SecurityOutcome.Success -> encoded.value
        }
        val originEnvelopeSha = sha256(canonicalSigned + request.signature.toByteArray())
        val payloadSha = try {
            decryptionOutcome.useBytes { plaintext -> sha256(plaintext) }
        } catch (_: IllegalStateException) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.DECRYPTION_FAILED,
                    safeMessage = "Cannot attest already-wiped decrypted payload",
                ),
            )
        }

        val gwDesc = when (val keyRes = signingKeyManager.getOrCreateSigningKey(gatewaySigningKeyHandle)) {
            is SecurityOutcome.Failure -> return keyRes
            is SecurityOutcome.Success -> keyRes.value
        }

        val claims = try {
            GatewayAttestationClaims(
                protocolVersion = Dec12GatewayAttestationCodec.ATTESTATION_VERSION_V1,
                messageId = request.header.messageId,
                gatewayId = gatewayId,
                gatewayPublicKey = gwDesc.publicKey,
                attestationTimestampMillis = currentTimeMillis(),
                sequenceNumber = sequenceGenerator.getAndIncrement(),
                originEnvelopeSha256 = originEnvelopeSha,
                canonicalPayloadSha256 = payloadSha,
                originSignatureVerified = true,
                senderAuthorized = true,
                replayCleared = true,
                payloadDecrypted = true,
            )
        } catch (_: IllegalArgumentException) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Invalid claims when constructing gateway attestation",
                ),
            )
        }

        val attestationBytes = when (val enc = Dec12GatewayAttestationCodec.encodeCanonicalBytes(claims)) {
            is SecurityOutcome.Failure -> return enc
            is SecurityOutcome.Success -> enc.value
        }
        val gwSig = try {
            when (val signOutcome = messageSigner.sign(gatewaySigningKeyHandle, attestationBytes)) {
                is SecurityOutcome.Failure -> return signOutcome
                is SecurityOutcome.Success -> signOutcome.value
            }
        } catch (cancelled: CancellationException) {
            throw cancelled
        }
        return SecurityOutcome.Success(
            SignedGatewayAttestation(
                claims = claims,
                canonicalAttestationBytes = attestationBytes,
                gatewaySignature = gwSig,
            ),
        )
    }

    companion object {
        internal fun sha256(bytes: ByteArray): ByteArray =
            MessageDigest.getInstance("SHA-256").digest(bytes)
    }
}

/**
 * Verifies a [SignedGatewayAttestation] against an authorized gateway Ed25519 key and optional
 * expected origin-envelope & plaintext digests without performing any HTTP transport assumptions.
 */
class GatewayAttestationVerifier(
    private val signatureVerifier: SignatureVerifier,
    private val authorizedGatewayKeyProvider: suspend (gatewayId: String) -> SigningPublicKey?,
) {
    suspend fun verify(
        attestation: SignedGatewayAttestation,
        expectedOriginEnvelopeSha256: ByteArray? = null,
        expectedPayloadSha256: ByteArray? = null,
    ): SecurityOutcome<GatewayAttestationClaims> {
        val decoded = when (
            val dec = Dec12GatewayAttestationCodec.decodeAndValidate(attestation.canonicalAttestationBytes())
        ) {
            is SecurityOutcome.Failure -> return dec
            is SecurityOutcome.Success -> dec.value
        }
        if (decoded != attestation.claims) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Gateway attestation claims disagree with canonical attestation bytes",
                ),
            )
        }

        val trustedKey = try {
            authorizedGatewayKeyProvider(decoded.gatewayId)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: Exception) {
            null
        } ?: return SecurityOutcome.Failure(
            AuthorizationFailure(
                code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                safeMessage = "Gateway identity is not authorized for attestation",
            ),
        )

        if (trustedKey != decoded.gatewayPublicKey) {
            return SecurityOutcome.Failure(
                AuthorizationFailure(
                    code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                    safeMessage = "Gateway attestation public key does not match trusted gateway key",
                ),
            )
        }

        val sigResult = signatureVerifier.verify(
            publicKey = trustedKey,
            canonicalPayload = attestation.canonicalAttestationBytes(),
            signature = attestation.gatewaySignature,
        )
        if (sigResult.status != SignatureVerificationStatus.VALID) {
            return SecurityOutcome.Failure(
                sigResult.failure
                    ?: AuthenticationFailure(
                        code = SecurityFailureCode.INVALID_SIGNATURE,
                        safeMessage = "Gateway attestation signature verification failed",
                    ),
            )
        }

        if (expectedOriginEnvelopeSha256 != null &&
            !decoded.originEnvelopeSha256Bytes().contentEquals(expectedOriginEnvelopeSha256)
        ) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Origin envelope SHA-256 mismatch in gateway attestation",
                ),
            )
        }
        if (expectedPayloadSha256 != null &&
            !decoded.canonicalPayloadSha256Bytes().contentEquals(expectedPayloadSha256)
        ) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Canonical payload SHA-256 mismatch in gateway attestation",
                ),
            )
        }

        return SecurityOutcome.Success(decoded)
    }
}

/**
 * Combined security service contract for gateways verifying, decrypting, and optionally attesting
 * `DEC-03` SOS envelopes while wiping secrets once attestation completes.
 */
interface GatewayIngestionSecurityService {
    suspend fun ingestAndDecrypt(request: Dec03GatewayDecryptionRequest): GatewayDecryptionOutcome
}

data class GatewayAttestedDecryptionResult(
    val outcome: GatewayDecryptionOutcome,
    val attestationOutcome: SecurityOutcome<SignedGatewayAttestation>? = null,
)

/**
 * Production implementation of [GatewayIngestionSecurityService] combining fail-closed `DEC-03`
 * gateway signature/trust/replay/decryption verification with optional `DEC-12-ATT-V1`
 * gateway attestation issuance.
 */
class DefaultGatewayIngestionSecurityService(
    private val decryptionPort: Dec03GatewayPayloadDecryptionPort,
    private val attestationService: GatewayAttestationService? = null,
) : GatewayIngestionSecurityService {

    override suspend fun ingestAndDecrypt(request: Dec03GatewayDecryptionRequest): GatewayDecryptionOutcome {
        return decryptionPort.verifyAndDecryptDec03(request)
    }

    suspend fun ingestDecryptAndAttest(
        request: Dec03GatewayDecryptionRequest,
        wipePlaintextAfterAttestation: Boolean = false,
    ): GatewayAttestedDecryptionResult {
        val outcome = decryptionPort.verifyAndDecryptDec03(request)
        if (outcome !is GatewayDecryptionOutcome.Decrypted) {
            return GatewayAttestedDecryptionResult(
                outcome = outcome,
                attestationOutcome = null,
            )
        }
        val issuer = attestationService
            ?: return GatewayAttestedDecryptionResult(
                outcome = outcome,
                attestationOutcome = null,
            )

        return try {
            val attestationOutcome = issuer.issueAttestation(
                request = request,
                decryptionOutcome = outcome,
            )
            GatewayAttestedDecryptionResult(
                outcome = outcome,
                attestationOutcome = attestationOutcome,
            )
        } finally {
            if (wipePlaintextAfterAttestation) {
                outcome.wipe()
            }
        }
    }
}

/**
 * Deterministic converter bridging persisted [DtnEnvelope] records (Room v3 schema) into strict
 * [Dec03GatewayDecryptionRequest] instances. Fail-closed on legacy pre-v3 or unsealed records.
 */
object DtnEnvelopeGatewayMapper {
    private const val EXPECTED_HEX_SENDER_ID_CHARS: Int = Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES * 2

    fun toDec03GatewayDecryptionRequest(
        envelope: DtnEnvelope,
        decryptionKey: DecryptionKeyHandle,
        claimedCategory: SenderCategory = SenderCategory.ANONYMOUS_CITIZEN,
        requestedOperation: SecurityOperation = SecurityOperation.SEND_SOS,
        hpkeContextInfo: ByteArray? = DtnSecureSosSubmissionGateway.outboundHpkeContextInfoBytes(),
        rawCredentialEvidence: ByteArray? = null,
    ): SecurityOutcome<Dec03GatewayDecryptionRequest> {
        if (!envelope.hasValidDec03EncapsulationMetadata()) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Stored DTN envelope lacks valid DEC-03 encapsulated DEK metadata",
                ),
            )
        }
        val encapsulatedDekBytes = envelope.encapsulatedDek
            ?: return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Stored DTN envelope encapsulated DEK is null",
                ),
            )

        val senderPublicKeyBytes = decodeExactHex32(envelope.senderIdentity)
            ?: return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Stored DTN senderIdentity must be a 64-character hex Ed25519 public key",
                ),
            )

        val header = CanonicalHeaderMetadata(
            protocolVersion = envelope.protocolVersion,
            messageId = envelope.messageId,
            senderPublicKey = senderPublicKeyBytes,
            creationTimeMillis = envelope.creationTime,
            ttlExpiryMillis = envelope.ttlExpiry,
            priority = envelope.priority.rawValue,
            coarseCategory = envelope.coarseCategory,
            locationFlag = envelope.locationFlag,
            recipientKeyId = envelope.recipientKeyId,
        )

        return SecurityOutcome.Success(
            Dec03GatewayDecryptionRequest(
                header = header,
                signature = SignatureBytes(envelope.signature),
                claimedCategory = claimedCategory,
                requestedOperation = requestedOperation,
                decryptionKey = decryptionKey,
                encapsulatedDek = HpkeEncapsulatedDek(encapsulatedDekBytes),
                sealedPayload = AesGcmSealedPayload(
                    nonce = envelope.nonceIv,
                    ciphertext = envelope.encryptedPayload,
                    authenticationTag = envelope.authTag,
                ),
                hpkeContextInfo = hpkeContextInfo,
                rawCredentialEvidence = rawCredentialEvidence,
            ),
        )
    }

    private fun decodeExactHex32(hex: String): ByteArray? {
        if (hex.length != EXPECTED_HEX_SENDER_ID_CHARS) {
            return null
        }
        val out = ByteArray(Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES)
        for (i in out.indices) {
            val hi = hex[i * 2].digitToIntOrNull(16) ?: return null
            val lo = hex[i * 2 + 1].digitToIntOrNull(16) ?: return null
            out[i] = ((hi shl 4) or lo).toByte()
        }
        return out
    }
}
