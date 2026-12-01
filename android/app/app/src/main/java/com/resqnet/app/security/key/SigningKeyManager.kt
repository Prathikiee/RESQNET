package com.resqnet.app.security.key

import com.resqnet.app.security.failure.SecurityOutcome

/**
 * Manages the lifecycle of device signing keys (e.g., Ed25519) without exposing
 * private key material or platform-specific Keystore classes to callers.
 */
interface SigningKeyManager {
    suspend fun getOrCreateSigningKey(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor>

    suspend fun getSigningKeyDescriptor(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor>

    suspend fun hasSigningKey(handle: SigningKeyHandle): SecurityOutcome<Boolean>

    suspend fun rotateSigningKey(handle: SigningKeyHandle): SecurityOutcome<SigningKeyDescriptor>

    suspend fun deleteSigningKey(handle: SigningKeyHandle): SecurityOutcome<Unit>
}
