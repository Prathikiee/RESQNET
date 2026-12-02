package com.resqnet.app.security.crypto

import com.google.crypto.tink.InsecureSecretKeyAccess
import com.google.crypto.tink.signature.Ed25519Parameters
import com.google.crypto.tink.signature.Ed25519PrivateKey
import com.google.crypto.tink.signature.Ed25519PublicKey
import com.google.crypto.tink.signature.SignatureConfig
import com.google.crypto.tink.subtle.Ed25519Sign
import com.google.crypto.tink.subtle.Ed25519Verify
import com.google.crypto.tink.util.Bytes
import com.google.crypto.tink.util.SecretBytes
import java.security.GeneralSecurityException

/**
 * Shared Google Tink Ed25519 primitives wrapper using `NO_PREFIX` raw output so software
 * signatures (API 26-32) and Android Keystore signatures (API 33+) are 100% wire-interoperable.
 */
internal object TinkEd25519Support {
    private val registrationLock = Any()

    @Volatile
    private var registered = false

    fun ensureRegistered() {
        if (!registered) {
            synchronized(registrationLock) {
                if (!registered) {
                    SignatureConfig.register()
                    registered = true
                }
            }
        }
    }

    /**
     * Generates a fresh Ed25519 key pair (32-byte private seed, 32-byte raw public key).
     * Callers are responsible for transferring ownership of [RawEd25519KeyPair.privateSeedBytes]
     * and zeroizing it promptly after wrapping.
     */
    @Throws(GeneralSecurityException::class)
    fun generateRawKeyPair(): RawEd25519KeyPair {
        ensureRegistered()
        val keyPair = Ed25519Sign.KeyPair.newKeyPair()
        val seed = keyPair.privateKey
        val pub = keyPair.publicKey
        if (seed.size != Ed25519PublicKeyCodec.ED25519_SEED_SIZE_BYTES ||
            pub.size != Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES
        ) {
            seed.fill(0)
            throw GeneralSecurityException("Generated Ed25519 key material has unexpected length")
        }
        return RawEd25519KeyPair(
            privateSeedBytes = seed,
            rawPublicKeyBytes = pub,
        )
    }

    /**
     * Produces a 64-byte raw RFC 8032 Ed25519 signature over [payload] using Tink's `NO_PREFIX` mode.
     */
    @Throws(GeneralSecurityException::class)
    fun signRaw(
        privateSeedBytes: ByteArray,
        rawPublicKeyBytes: ByteArray,
        payload: ByteArray,
    ): ByteArray {
        require(privateSeedBytes.size == Ed25519PublicKeyCodec.ED25519_SEED_SIZE_BYTES) {
            "Ed25519 private seed must be ${Ed25519PublicKeyCodec.ED25519_SEED_SIZE_BYTES} bytes"
        }
        require(rawPublicKeyBytes.size == Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
            "Ed25519 raw public key must be ${Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES} bytes"
        }
        ensureRegistered()
        val tinkPublicKey = Ed25519PublicKey.create(
            Ed25519Parameters.Variant.NO_PREFIX,
            Bytes.copyFrom(rawPublicKeyBytes),
            null,
        )
        val tinkPrivateKey = Ed25519PrivateKey.create(
            tinkPublicKey,
            SecretBytes.copyFrom(privateSeedBytes, InsecureSecretKeyAccess.get()),
        )
        val signer = Ed25519Sign.create(tinkPrivateKey)
        val signature = signer.sign(payload.copyOf())
        if (signature.size != Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
            throw GeneralSecurityException("Produced Ed25519 signature has unexpected length")
        }
        return signature
    }

    /**
     * Verifies a 64-byte raw RFC 8032 Ed25519 signature over [payload] using Tink's `NO_PREFIX` mode.
     * Throws [GeneralSecurityException] if verification fails.
     */
    @Throws(GeneralSecurityException::class)
    fun verifyRaw(
        rawPublicKeyBytes: ByteArray,
        payload: ByteArray,
        signatureBytes: ByteArray,
    ) {
        require(rawPublicKeyBytes.size == Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES) {
            "Ed25519 raw public key must be ${Ed25519PublicKeyCodec.RAW_PUBLIC_KEY_SIZE_BYTES} bytes"
        }
        require(signatureBytes.size == Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES) {
            "Ed25519 signature must be ${Ed25519PublicKeyCodec.ED25519_SIGNATURE_SIZE_BYTES} bytes"
        }
        ensureRegistered()
        val tinkPublicKey = Ed25519PublicKey.create(
            Ed25519Parameters.Variant.NO_PREFIX,
            Bytes.copyFrom(rawPublicKeyBytes),
            null,
        )
        val verifier = Ed25519Verify.create(tinkPublicKey)
        verifier.verify(signatureBytes.copyOf(), payload.copyOf())
    }
}

internal class RawEd25519KeyPair(
    val privateSeedBytes: ByteArray,
    val rawPublicKeyBytes: ByteArray,
)
