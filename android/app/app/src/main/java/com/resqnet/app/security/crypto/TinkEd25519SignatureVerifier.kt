package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SigningPublicKey
import java.security.GeneralSecurityException

/**
 * Verifies raw 64-byte Ed25519 signatures against raw 32-byte [SigningPublicKey] instances
 * using Google Tink `NO_PREFIX` verification.
 *
 * Compatible with both Tink software signatures (API 26-32) and native Android Keystore
 * Ed25519 signatures (API 33+). Cryptographic validity proves key possession and message integrity
 * only; callers must separately perform sender authorization and replay checking.
 */
class TinkEd25519SignatureVerifier : SignatureVerifier {
    override suspend fun verify(
        publicKey: SigningPublicKey,
        canonicalPayload: ByteArray,
        signature: SignatureBytes,
    ): SignatureVerificationResult {
        val rawPublicKey = when (val pubOutcome = Ed25519PublicKeyCodec.extractValidatedRawBytes(publicKey)) {
            is SecurityOutcome.Success -> pubOutcome.value
            is SecurityOutcome.Failure -> {
                return SignatureVerificationResult(
                    status = SignatureVerificationStatus.INVALID,
                    signerPublicKey = publicKey,
                    failure = pubOutcome.failure,
                )
            }
        }

        val sigBytes = signature.toByteArray()
        if (sigBytes.size != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
            return SignatureVerificationResult(
                status = SignatureVerificationStatus.INVALID,
                signerPublicKey = publicKey,
                failure = AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Expected ${Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES}-byte Ed25519 signature, got ${sigBytes.size} bytes",
                ),
            )
        }

        return try {
            TinkEd25519Support.verifyRaw(
                rawPublicKeyBytes = rawPublicKey,
                payload = canonicalPayload,
                signatureBytes = sigBytes,
            )
            SignatureVerificationResult(
                status = SignatureVerificationStatus.VALID,
                signerPublicKey = publicKey,
                failure = null,
            )
        } catch (_: GeneralSecurityException) {
            SignatureVerificationResult(
                status = SignatureVerificationStatus.INVALID,
                signerPublicKey = publicKey,
                failure = AuthenticationFailure(
                    code = SecurityFailureCode.INVALID_SIGNATURE,
                    safeMessage = "Ed25519 signature verification failed",
                ),
            )
        } catch (_: IllegalArgumentException) {
            SignatureVerificationResult(
                status = SignatureVerificationStatus.INVALID,
                signerPublicKey = publicKey,
                failure = AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Malformed Ed25519 verification input",
                ),
            )
        }
    }
}
