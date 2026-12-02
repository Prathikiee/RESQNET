package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.KeyManagementFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.EncryptionPublicKey
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.keystore.HpkePrivateKeySessionProvider
import java.security.GeneralSecurityException

/**
 * Protocol-independent RFC 9180 HPKE key-encapsulation primitive for protecting a per-payload DEK
 * for an individual authorized recipient key.
 *
 * Intentionally decoupled from DEC-02 distribution/escrow/rotation policy and DEC-03 wire serialization.
 */
interface HpkeDekCipher {
    suspend fun encapsulateDek(
        recipientPublicKey: EncryptionPublicKey,
        dek: SecretKeyMaterial,
        contextInfo: ByteArray? = null,
    ): SecurityOutcome<HpkeEncapsulatedDek>

    suspend fun decapsulateDek(
        recipientKey: DecryptionKeyHandle,
        encapsulatedDek: HpkeEncapsulatedDek,
        contextInfo: ByteArray? = null,
    ): SecurityOutcome<SecretKeyMaterial>
}

/**
 * Google Tink 1.24.0 RFC 9180 HPKE implementation using:
 * `DHKEM_X25519_HKDF_SHA256`, `HKDF_SHA256`, `AES_256_GCM`, and `NO_PREFIX`.
 */
class TinkHpkeDekCipher(
    private val recipientKeySessionProvider: HpkePrivateKeySessionProvider,
) : HpkeDekCipher {

    override suspend fun encapsulateDek(
        recipientPublicKey: EncryptionPublicKey,
        dek: SecretKeyMaterial,
        contextInfo: ByteArray?,
    ): SecurityOutcome<HpkeEncapsulatedDek> {
        val rawPublicBytes = recipientPublicKey.toByteArray()
        if (!TinkHpkeSupport.isValidX25519PublicKeyBytes(rawPublicBytes)) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Recipient public key must be a valid non-zero 32-byte X25519 key",
                ),
            )
        }
        if (dek.isClosed) {
            return SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "DEK material has already been wiped and closed",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        }

        val hybridEncrypt = try {
            TinkHpkeSupport.createHybridEncrypt(rawPublicBytes)
        } catch (_: GeneralSecurityException) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Invalid recipient X25519 HPKE public key",
                ),
            )
        }

        val contextCopy = contextInfo?.copyOf() ?: ByteArray(0)
        return try {
            dek.useBytes { dekBytes ->
                if (dekBytes.size != TinkHpkeSupport.EXPECTED_DEK_SIZE_BYTES) {
                    return@useBytes SecurityOutcome.Failure(
                        AuthenticationFailure(
                            code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                            safeMessage = "Expected ${TinkHpkeSupport.EXPECTED_DEK_SIZE_BYTES}-byte DEK, got ${dekBytes.size} bytes",
                        ),
                    )
                }
                val dekCopy = dekBytes.copyOf()
                try {
                    val encapsulated = hybridEncrypt.encrypt(dekCopy, contextCopy)
                    if (encapsulated.size < TinkHpkeSupport.MIN_ENCAPSULATED_SIZE_BYTES) {
                        return@useBytes SecurityOutcome.Failure(
                            CryptographicOperationFailure(
                                code = SecurityFailureCode.ENCRYPTION_FAILED,
                                safeMessage = "HPKE encapsulation produced malformed output length",
                            ),
                        )
                    }
                    SecurityOutcome.Success(
                        HpkeEncapsulatedDek(
                            encapsulatedBytes = encapsulated,
                            suite = HpkeCipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_NO_PREFIX,
                            formatVersion = HpkeEncapsulatedDek.CURRENT_FORMAT_VERSION,
                        ),
                    )
                } finally {
                    dekCopy.fill(0)
                }
            }
        } catch (_: IllegalStateException) {
            SecurityOutcome.Failure(
                KeyManagementFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "DEK material has already been wiped and closed",
                    keyRole = KeyRole.ENCRYPTION,
                ),
            )
        } catch (_: GeneralSecurityException) {
            SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.ENCRYPTION_FAILED,
                    safeMessage = "HPKE DEK encapsulation failed",
                ),
            )
        }
    }

    override suspend fun decapsulateDek(
        recipientKey: DecryptionKeyHandle,
        encapsulatedDek: HpkeEncapsulatedDek,
        contextInfo: ByteArray?,
    ): SecurityOutcome<SecretKeyMaterial> {
        if (encapsulatedDek.suite != HpkeCipherSuite.DHKEM_X25519_HKDF_SHA256_HKDF_SHA256_AES_256_GCM_NO_PREFIX ||
            encapsulatedDek.formatVersion != HpkeEncapsulatedDek.CURRENT_FORMAT_VERSION
        ) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Unsupported HPKE encapsulated DEK cipher suite or version",
                ),
            )
        }

        val encapsulatedBytes = encapsulatedDek.toByteArray()
        if (encapsulatedBytes.size < TinkHpkeSupport.MIN_ENCAPSULATED_SIZE_BYTES) {
            return SecurityOutcome.Failure(
                AuthenticationFailure(
                    code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                    safeMessage = "Encapsulated HPKE DEK payload is truncated",
                ),
            )
        }

        val contextCopy = contextInfo?.copyOf() ?: ByteArray(0)
        return recipientKeySessionProvider.withHybridDecrypt(recipientKey) { hybridDecrypt ->
            try {
                val recovered = hybridDecrypt.decrypt(encapsulatedBytes, contextCopy)
                if (recovered.size != TinkHpkeSupport.EXPECTED_DEK_SIZE_BYTES) {
                    recovered.fill(0)
                    SecurityOutcome.Failure(
                        AuthenticationFailure(
                            code = SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                            safeMessage = "Decapsulated HPKE payload does not match 32-byte DEK length",
                        ),
                    )
                } else {
                    SecurityOutcome.Success(SecretKeyMaterial.takeOwnership(recovered))
                }
            } catch (_: GeneralSecurityException) {
                SecurityOutcome.Failure(
                    AuthenticationFailure(
                        code = SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
                        safeMessage = "HPKE decapsulation authentication failed",
                    ),
                )
            }
        }
    }
}
