package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.SigningPublicKey

/**
 * Signs canonical message bytes using a device-managed signing key (e.g., Ed25519).
 */
interface MessageSigner {
    suspend fun sign(
        signingKey: SigningKeyHandle,
        canonicalPayload: ByteArray,
    ): SecurityOutcome<SignatureBytes>
}

/**
 * Verifies a digital signature over canonical message bytes against a sender's public key.
 * Implementations establish cryptographic integrity and key possession only, not authorization.
 */
interface SignatureVerifier {
    suspend fun verify(
        publicKey: SigningPublicKey,
        canonicalPayload: ByteArray,
        signature: SignatureBytes,
    ): SignatureVerificationResult
}
