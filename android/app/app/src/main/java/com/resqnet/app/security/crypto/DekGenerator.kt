package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.SecretKeyMaterial
import kotlinx.coroutines.CancellationException
import java.security.GeneralSecurityException
import java.security.ProviderException
import java.security.SecureRandom

/**
 * Generates fresh, cryptographically random 256-bit Data Encryption Keys (DEKs)
 * for per-payload AES-256-GCM encryption.
 *
 * Distinct from Phase 2.2A Android Keystore local wrapping keys: payload DEKs are
 * ephemeral in memory, never persisted in plaintext, and never logged.
 */
interface DekGenerator {
    fun generateDek(): SecurityOutcome<SecretKeyMaterial>
}

/**
 * Default [DekGenerator] backed by [SecureRandom] generating 32-byte (256-bit) keys
 * wrapped immediately inside a wipeable [SecretKeyMaterial] holder.
 */
class SecureRandomDekGenerator(
    private val secureRandom: SecureRandom = SecureRandom(),
) : DekGenerator {

    override fun generateDek(): SecurityOutcome<SecretKeyMaterial> {
        val rawDek = ByteArray(DEK_SIZE_BYTES)
        var ownershipTransferred = false
        return try {
            secureRandom.nextBytes(rawDek)
            if (rawDek.all { it == 0.toByte() }) {
                return SecurityOutcome.Failure(
                    CryptographicOperationFailure(
                        code = SecurityFailureCode.ENCRYPTION_FAILED,
                        safeMessage = "Generated DEK failed entropy sanity check",
                    ),
                )
            }
            val material = SecretKeyMaterial.takeOwnership(rawDek)
            ownershipTransferred = true
            SecurityOutcome.Success(material)
        } catch (cancelled: CancellationException) {
            throw cancelled
        } catch (_: GeneralSecurityException) {
            rngFailure()
        } catch (_: ProviderException) {
            rngFailure()
        } catch (_: SecurityException) {
            rngFailure()
        } catch (_: IllegalStateException) {
            rngFailure()
        } finally {
            if (!ownershipTransferred) {
                rawDek.fill(0)
            }
        }
    }

    private fun rngFailure(): SecurityOutcome.Failure = SecurityOutcome.Failure(
        CryptographicOperationFailure(
            code = SecurityFailureCode.ENCRYPTION_FAILED,
            safeMessage = "Failed to generate payload encryption key",
        ),
    )

    companion object {
        const val DEK_SIZE_BYTES: Int = 32
    }
}
