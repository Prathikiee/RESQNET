package com.resqnet.app.security.keystore

import android.content.Context
import android.content.pm.PackageManager
import android.os.Build
import android.security.keystore.KeyGenParameterSpec
import android.security.keystore.KeyInfo
import android.security.keystore.KeyPermanentlyInvalidatedException
import android.security.keystore.KeyProperties
import android.security.keystore.StrongBoxUnavailableException
import androidx.annotation.RequiresApi
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyProtectionLevel
import java.io.IOException
import java.security.GeneralSecurityException
import java.security.KeyStore
import java.security.ProviderException
import java.security.UnrecoverableKeyException
import java.security.spec.AlgorithmParameterSpec
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.SecretKeyFactory
import javax.crypto.spec.GCMParameterSpec

/**
 * Verifiable protection metadata for an existing local wrapping key.
 */
data class WrappingKeyStatus(
    val alias: KeyAlias,
    val protectionLevel: KeyProtectionLevel,
    val isHardwareBacked: Boolean,
)

internal class EncryptedBlobParts(
    val iv: ByteArray,
    val ciphertextWithTag: ByteArray,
)

internal data class WrappingKeyMetadata(
    val algorithm: String,
    val keySizeBits: Int,
    val blockModes: Set<String>,
    val encryptionPaddings: Set<String>,
    val purposes: Int,
    val securityLevel: Int?,
    val isInsideSecureHardware: Boolean,
)

internal sealed interface WrappingKeyLoadResult {
    data class Found(
        val key: SecretKey,
        val protectionLevel: KeyProtectionLevel,
        val isHardwareBacked: Boolean,
    ) : WrappingKeyLoadResult

    data object NotFound : WrappingKeyLoadResult

    data object IncompatibleKey : WrappingKeyLoadResult

    data object PermanentlyInvalidated : WrappingKeyLoadResult

    data class Unavailable(val reason: String) : WrappingKeyLoadResult
}

internal sealed interface WrappingKeyGenerationResult {
    data class Created(
        val key: SecretKey,
        val protectionLevel: KeyProtectionLevel,
        val isHardwareBacked: Boolean,
    ) : WrappingKeyGenerationResult

    data object StrongBoxUnavailable : WrappingKeyGenerationResult

    data class Failed(val reason: String) : WrappingKeyGenerationResult
}

internal interface WrappingKeyBackend {
    fun isStrongBoxCandidateSupported(): Boolean

    fun loadExistingWrappingKey(alias: String): WrappingKeyLoadResult

    fun generateWrappingKey(
        alias: String,
        useStrongBox: Boolean,
    ): WrappingKeyGenerationResult

    fun deleteKey(alias: String): Boolean
}

internal interface AesGcmCipherEngine {
    fun encrypt(
        key: SecretKey,
        plaintext: ByteArray,
        aad: ByteArray,
    ): EncryptedBlobParts

    fun decrypt(
        key: SecretKey,
        iv: ByteArray,
        ciphertextWithTag: ByteArray,
        aad: ByteArray,
    ): ByteArray
}

internal class JcaAesGcmCipherEngine : AesGcmCipherEngine {
    override fun encrypt(
        key: SecretKey,
        plaintext: ByteArray,
        aad: ByteArray,
    ): EncryptedBlobParts {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        cipher.init(Cipher.ENCRYPT_MODE, key)
        if (aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        val iv = cipher.iv?.copyOf()
            ?: throw GeneralSecurityException("AES-GCM cipher did not produce an IV")
        val ciphertextWithTag = cipher.doFinal(plaintext)
        return EncryptedBlobParts(iv = iv, ciphertextWithTag = ciphertextWithTag)
    }

    override fun decrypt(
        key: SecretKey,
        iv: ByteArray,
        ciphertextWithTag: ByteArray,
        aad: ByteArray,
    ): ByteArray {
        val cipher = Cipher.getInstance(TRANSFORMATION)
        val gcmSpec = GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv)
        cipher.init(Cipher.DECRYPT_MODE, key, gcmSpec)
        if (aad.isNotEmpty()) {
            cipher.updateAAD(aad)
        }
        return cipher.doFinal(ciphertextWithTag)
    }

    private companion object {
        const val TRANSFORMATION = "AES/GCM/NoPadding"
        const val GCM_TAG_LENGTH_BITS = 128
    }
}

internal class AndroidKeystoreBackend private constructor(
    private val strongBoxSupportChecker: () -> Boolean,
    private val keyStoreProvider: () -> KeyStore,
    private val keyGeneratorProvider: () -> KeyGenerator,
    private val keySpecFactory: (alias: String, useStrongBox: Boolean) -> AlgorithmParameterSpec,
    private val metadataReader: ((SecretKey) -> WrappingKeyMetadata)?,
) : WrappingKeyBackend {

    constructor(context: Context) : this(
        strongBoxSupportChecker = strongBoxCheckerFor(context.applicationContext),
        keyStoreProvider = {
            KeyStore.getInstance(ANDROID_KEYSTORE_PROVIDER).apply {
                load(null)
            }
        },
        keyGeneratorProvider = {
            KeyGenerator.getInstance(
                KeyProperties.KEY_ALGORITHM_AES,
                ANDROID_KEYSTORE_PROVIDER,
            )
        },
        keySpecFactory = { alias, useStrongBox ->
            val specBuilder = KeyGenParameterSpec.Builder(
                alias,
                KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT,
            )
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM)
                .setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(AES_KEY_SIZE_BITS)
                .setRandomizedEncryptionRequired(true)

            if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P) {
                Api28StrongBoxSupport.enableStrongBox(specBuilder)
            }

            specBuilder.build()
        },
        metadataReader = null,
    )

    internal constructor(
        keyStoreProvider: () -> KeyStore,
        keyGeneratorProvider: () -> KeyGenerator,
        keySpecFactory: (alias: String, useStrongBox: Boolean) -> AlgorithmParameterSpec,
        metadataReader: (SecretKey) -> WrappingKeyMetadata,
    ) : this(
        strongBoxSupportChecker = { false },
        keyStoreProvider = keyStoreProvider,
        keyGeneratorProvider = keyGeneratorProvider,
        keySpecFactory = keySpecFactory,
        metadataReader = metadataReader,
    )

    override fun isStrongBoxCandidateSupported(): Boolean = strongBoxSupportChecker()

    override fun loadExistingWrappingKey(alias: String): WrappingKeyLoadResult {
        val keyStore = openKeyStore() ?: return WrappingKeyLoadResult.Unavailable(
            "Android Keystore could not be loaded",
        )

        val exists = try {
            keyStore.containsAlias(alias)
        } catch (_: GeneralSecurityException) {
            return WrappingKeyLoadResult.Unavailable("Failed to inspect Keystore alias")
        } catch (_: ProviderException) {
            return WrappingKeyLoadResult.Unavailable("Keystore provider failed inspecting alias")
        }
        if (!exists) {
            return WrappingKeyLoadResult.NotFound
        }

        val key = try {
            keyStore.getKey(alias, null)
        } catch (_: KeyPermanentlyInvalidatedException) {
            return WrappingKeyLoadResult.PermanentlyInvalidated
        } catch (_: UnrecoverableKeyException) {
            return WrappingKeyLoadResult.Unavailable("Keystore wrapping key is unrecoverable")
        } catch (_: GeneralSecurityException) {
            return WrappingKeyLoadResult.Unavailable("Keystore wrapping key could not be retrieved")
        } catch (_: ProviderException) {
            return WrappingKeyLoadResult.Unavailable("Keystore provider failed retrieving key")
        } ?: return WrappingKeyLoadResult.NotFound

        if (key !is SecretKey || !key.algorithm.equals(KeyProperties.KEY_ALGORITHM_AES, ignoreCase = true)) {
            return WrappingKeyLoadResult.IncompatibleKey
        }

        val metadata = try {
            readKeyMetadata(key)
        } catch (_: KeyPermanentlyInvalidatedException) {
            return WrappingKeyLoadResult.PermanentlyInvalidated
        } catch (_: GeneralSecurityException) {
            return WrappingKeyLoadResult.Unavailable("Failed to inspect Keystore key metadata")
        } catch (_: ProviderException) {
            return WrappingKeyLoadResult.Unavailable("Keystore provider failed inspecting key metadata")
        }

        if (!isCompatibleWrappingKey(metadata)) {
            return WrappingKeyLoadResult.IncompatibleKey
        }

        val (protectionLevel, isHardwareBacked) = classifyProtectionLevel(metadata)
        return WrappingKeyLoadResult.Found(
            key = key,
            protectionLevel = protectionLevel,
            isHardwareBacked = isHardwareBacked,
        )
    }

    /**
     * Generates a new AES-256-GCM wrapping key under [alias] when the alias does not already exist.
     *
     * Concurrency limitation: Java [KeyStore] and [KeyGenerator] provide no atomic create-if-absent
     * or ownership-token delete primitive (`containsAlias` -> `generateKey` -> `deleteEntry` is
     * non-atomic). Single-instance calls through `AndroidKeystoreKeyProtectionProvider` are
     * serialized by its mutex, and this backend restricts partial cleanup to when `!alreadyExists`
     * and `generateKey()` was actually entered, but cannot guarantee alias ownership if a separate
     * backend instance or external caller creates the same alias concurrently in that window.
     */
    override fun generateWrappingKey(
        alias: String,
        useStrongBox: Boolean,
    ): WrappingKeyGenerationResult {
        val keyStore = openKeyStore() ?: return WrappingKeyGenerationResult.Failed(
            "Android Keystore could not be loaded",
        )

        val alreadyExists = try {
            keyStore.containsAlias(alias)
        } catch (_: GeneralSecurityException) {
            return WrappingKeyGenerationResult.Failed("Failed to check existing Keystore alias")
        } catch (_: ProviderException) {
            return WrappingKeyGenerationResult.Failed("Keystore provider failed checking alias")
        }
        if (alreadyExists) {
            return WrappingKeyGenerationResult.Failed("Wrapping key alias already exists")
        }

        var generationSucceeded = false
        var mayHaveCreatedAlias = false
        var cleanupAttempted = false
        return try {
            val keyGenerator = keyGeneratorProvider()
            val spec = keySpecFactory(alias, useStrongBox)
            keyGenerator.init(spec)
            mayHaveCreatedAlias = true
            val secretKey = keyGenerator.generateKey()
            val metadata = readKeyMetadata(secretKey)
            if (!isCompatibleWrappingKey(metadata)) {
                cleanupAttempted = true
                val cleaned = cleanupPartialAlias(keyStore = keyStore, alias = alias)
                return if (cleaned) {
                    WrappingKeyGenerationResult.Failed("Generated wrapping key metadata was incompatible")
                } else {
                    WrappingKeyGenerationResult.Failed(
                        "Generated wrapping key metadata was incompatible and partial cleanup failed",
                    )
                }
            }
            val (protectionLevel, isHardwareBacked) = classifyProtectionLevel(metadata)
            generationSucceeded = true
            WrappingKeyGenerationResult.Created(
                key = secretKey,
                protectionLevel = protectionLevel,
                isHardwareBacked = isHardwareBacked,
            )
        } catch (e: GeneralSecurityException) {
            val cleaned = if (mayHaveCreatedAlias) {
                cleanupAttempted = true
                cleanupPartialAlias(keyStore = keyStore, alias = alias)
            } else {
                true
            }
            mapWrappingKeyGenerationFailure(
                useStrongBox = useStrongBox,
                error = e,
                cleanupSucceeded = cleaned,
            )
        } catch (e: ProviderException) {
            val cleaned = if (mayHaveCreatedAlias) {
                cleanupAttempted = true
                cleanupPartialAlias(keyStore = keyStore, alias = alias)
            } else {
                true
            }
            mapWrappingKeyGenerationFailure(
                useStrongBox = useStrongBox,
                error = e,
                cleanupSucceeded = cleaned,
            )
        } finally {
            if (!generationSucceeded && mayHaveCreatedAlias && !cleanupAttempted) {
                cleanupPartialAlias(keyStore = keyStore, alias = alias)
            }
        }
    }

    private fun mapWrappingKeyGenerationFailure(
        useStrongBox: Boolean,
        error: Exception,
        cleanupSucceeded: Boolean,
    ): WrappingKeyGenerationResult =
        if (!cleanupSucceeded) {
            WrappingKeyGenerationResult.Failed("Failed to clean up partial Keystore wrapping key")
        } else if (useStrongBox && Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
            Api28StrongBoxSupport.isStrongBoxUnavailable(error)
        ) {
            WrappingKeyGenerationResult.StrongBoxUnavailable
        } else {
            WrappingKeyGenerationResult.Failed("Failed to generate Keystore wrapping key")
        }

    override fun deleteKey(alias: String): Boolean {
        val keyStore = openKeyStore() ?: return false
        return try {
            if (!keyStore.containsAlias(alias)) {
                return true
            }
            when (loadExistingWrappingKey(alias)) {
                is WrappingKeyLoadResult.Found,
                WrappingKeyLoadResult.NotFound,
                WrappingKeyLoadResult.PermanentlyInvalidated,
                -> {
                    keyStore.deleteEntry(alias)
                    true
                }

                WrappingKeyLoadResult.IncompatibleKey,
                is WrappingKeyLoadResult.Unavailable,
                -> false
            }
        } catch (_: GeneralSecurityException) {
            false
        } catch (_: ProviderException) {
            false
        }
    }

    private fun openKeyStore(): KeyStore? = try {
        keyStoreProvider()
    } catch (_: GeneralSecurityException) {
        null
    } catch (_: ProviderException) {
        null
    } catch (_: IOException) {
        null
    }

    private fun cleanupPartialAlias(
        keyStore: KeyStore,
        alias: String,
    ): Boolean = try {
        if (keyStore.containsAlias(alias)) {
            keyStore.deleteEntry(alias)
            !keyStore.containsAlias(alias)
        } else {
            true
        }
    } catch (_: GeneralSecurityException) {
        false
    } catch (_: ProviderException) {
        false
    }

    private fun readKeyMetadata(
        secretKey: SecretKey,
        sdkInt: Int = Build.VERSION.SDK_INT,
    ): WrappingKeyMetadata {
        metadataReader?.let { reader ->
            return reader(secretKey)
        }
        val factory = SecretKeyFactory.getInstance(secretKey.algorithm, ANDROID_KEYSTORE_PROVIDER)
        val keyInfo = factory.getKeySpec(secretKey, KeyInfo::class.java) as KeyInfo
        val securityLevel = if (sdkInt >= Build.VERSION_CODES.Q) {
            Api29KeyInfoSupport.getSecurityLevel(keyInfo)
        } else {
            null
        }
        @Suppress("DEPRECATION")
        val insideSecureHardware = keyInfo.isInsideSecureHardware
        return WrappingKeyMetadata(
            algorithm = secretKey.algorithm,
            keySizeBits = keyInfo.keySize,
            blockModes = keyInfo.blockModes.toSet(),
            encryptionPaddings = keyInfo.encryptionPaddings.toSet(),
            purposes = keyInfo.purposes,
            securityLevel = securityLevel,
            isInsideSecureHardware = insideSecureHardware,
        )
    }

    internal companion object {
        const val ANDROID_KEYSTORE_PROVIDER = "AndroidKeyStore"
        const val AES_KEY_SIZE_BITS = 256
        const val REQUIRED_PURPOSES =
            KeyProperties.PURPOSE_ENCRYPT or KeyProperties.PURPOSE_DECRYPT

        private fun strongBoxCheckerFor(appContext: Context): () -> Boolean = {
            Build.VERSION.SDK_INT >= Build.VERSION_CODES.P &&
                Api28StrongBoxSupport.hasStrongBoxFeature(appContext)
        }

        @RequiresApi(Build.VERSION_CODES.P)
        internal fun isStrongBoxUnavailable(error: Throwable): Boolean =
            Api28StrongBoxSupport.isStrongBoxUnavailable(error)

        internal fun isCompatibleWrappingKey(metadata: WrappingKeyMetadata): Boolean {
            if (!metadata.algorithm.equals(KeyProperties.KEY_ALGORITHM_AES, ignoreCase = true)) {
                return false
            }
            if (metadata.keySizeBits != AES_KEY_SIZE_BITS) {
                return false
            }
            if (metadata.blockModes.none { it.equals(KeyProperties.BLOCK_MODE_GCM, ignoreCase = true) }) {
                return false
            }
            if (metadata.encryptionPaddings.none {
                    it.equals(KeyProperties.ENCRYPTION_PADDING_NONE, ignoreCase = true)
                }
            ) {
                return false
            }
            if ((metadata.purposes and REQUIRED_PURPOSES) != REQUIRED_PURPOSES) {
                return false
            }
            return true
        }

        internal fun classifyProtectionLevel(
            metadata: WrappingKeyMetadata,
            sdkInt: Int = Build.VERSION.SDK_INT,
        ): Pair<KeyProtectionLevel, Boolean> =
            if (sdkInt >= Build.VERSION_CODES.Q) {
                Api29KeyInfoSupport.classify(metadata.securityLevel)
            } else if (metadata.isInsideSecureHardware) {
                KeyProtectionLevel.HARDWARE_TEE to true
            } else {
                KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE to false
            }
    }

    @RequiresApi(Build.VERSION_CODES.P)
    private object Api28StrongBoxSupport {
        fun hasStrongBoxFeature(context: Context): Boolean =
            context.packageManager.hasSystemFeature(PackageManager.FEATURE_STRONGBOX_KEYSTORE)

        fun enableStrongBox(builder: KeyGenParameterSpec.Builder) {
            builder.setIsStrongBoxBacked(true)
        }

        fun isStrongBoxUnavailable(error: Throwable): Boolean =
            error is StrongBoxUnavailableException || error.cause is StrongBoxUnavailableException
    }

    @RequiresApi(Build.VERSION_CODES.Q)
    private object Api29KeyInfoSupport {
        fun getSecurityLevel(keyInfo: KeyInfo): Int = keyInfo.securityLevel

        fun classify(securityLevel: Int?): Pair<KeyProtectionLevel, Boolean> =
            when (securityLevel) {
                KeyProperties.SECURITY_LEVEL_STRONGBOX ->
                    KeyProtectionLevel.HARDWARE_STRONGBOX to true

                KeyProperties.SECURITY_LEVEL_TRUSTED_ENVIRONMENT ->
                    KeyProtectionLevel.HARDWARE_TEE to true

                // Do not infer hardware backing for SECURITY_LEVEL_UNKNOWN_SECURE, SOFTWARE, or UNKNOWN.
                else ->
                    KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE to false
            }
    }
}
