package com.resqnet.app.security.config

import com.resqnet.app.BuildConfig
import com.resqnet.app.security.crypto.Ed25519PublicKeyCodec
import com.resqnet.app.security.crypto.MessageSigner
import com.resqnet.app.security.failure.AuthorizationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.SigningKeyManager
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.keystore.HpkeRecipientKeyManager
import com.resqnet.app.security.trust.OfflineAuthorityTrustAnchorProvider
import com.resqnet.app.security.trust.UnprovisionedAuthorityTrustAnchorProvider
import kotlinx.coroutines.sync.Mutex
import kotlinx.coroutines.sync.withLock

/**
 * Explicit runtime distinction between production fail-closed/provisioned trust state and
 * debug-only local demo key provisioning.
 */
enum class TrustConfigurationMode {
    PRODUCTION_FAIL_CLOSED,
    PRODUCTION_PROVISIONED,
    LOCAL_DEMO_GENERATED,
}

data class TrustStatusSnapshot(
    val mode: TrustConfigurationMode,
    val isDebugBuild: Boolean,
    val isEncryptionProvisioned: Boolean,
    val activeRecipientKeyId: String?,
    val activeOrigin: KeyProvisioningOrigin?,
    val localGatewayDecryptionReady: Boolean,
    val statusSummary: String,
)

/**
 * Composite [OfflineAuthorityTrustAnchorProvider] that always prioritizes the production trust
 * anchor resolver and only falls back to a debug-only local demo authority anchor when
 * explicitly enabled in a debug build (`isDebugBuild == true`).
 */
class SwitchableAuthorityTrustAnchorProvider(
    private val productionProvider: OfflineAuthorityTrustAnchorProvider = UnprovisionedAuthorityTrustAnchorProvider(),
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
) : OfflineAuthorityTrustAnchorProvider {

    @Volatile
    private var demoAnchor: ProvisionedAuthorityTrustAnchor? = null

    fun setDemoAuthorityAnchor(anchor: ProvisionedAuthorityTrustAnchor?): SecurityOutcome<Unit> {
        if (anchor == null) {
            demoAnchor = null
            return SecurityOutcome.Success(Unit)
        }
        if (!isDebugBuild) {
            return SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Debug demo authority trust anchors are forbidden in release builds",
                ),
            )
        }
        val guard = SecurityProvisioningGuard.requireAllowedOrigin(
            origin = anchor.origin,
            isDebugBuild = isDebugBuild,
            contextLabel = "Local demo authority trust anchor",
        )
        if (guard is SecurityOutcome.Failure) {
            return guard
        }
        val pubValidation = Ed25519PublicKeyCodec.extractValidatedRawBytes(
            SigningPublicKey(anchor.authorityPublicKeyBytes),
        )
        if (pubValidation is SecurityOutcome.Failure) {
            return pubValidation
        }
        demoAnchor = anchor
        return SecurityOutcome.Success(Unit)
    }

    fun hasDemoAuthorityAnchor(): Boolean = isDebugBuild && demoAnchor != null

    override suspend fun resolveAuthorityPublicKey(authorityKeyId: KeyId): SigningPublicKey? {
        productionProvider.resolveAuthorityPublicKey(authorityKeyId)?.let { return it }
        if (!isDebugBuild) return null
        val activeDemo = demoAnchor ?: return null
        if (activeDemo.authorityKeyId != authorityKeyId.value) return null
        val candidate = SigningPublicKey(activeDemo.authorityPublicKeyBytes)
        return when (Ed25519PublicKeyCodec.extractValidatedRawBytes(candidate)) {
            is SecurityOutcome.Success -> candidate
            is SecurityOutcome.Failure -> null
        }
    }
}

data class LocalDemoProvisioningResult(
    val trustStatus: TrustStatusSnapshot,
    val recipientKeyId: KeyId,
    val decryptionKeyHandle: DecryptionKeyHandle,
    val gatewayId: String,
    val gatewayAttestationSigningHandle: SigningKeyHandle,
)

/**
 * Explicitly opt-in (`BuildConfig.DEBUG`-gated) Local Demo provisioning path that generates
 * device-local Ed25519 Demo Authority + Ed25519 Gateway Attestation + X25519 HPKE Gateway
 * keys protected by Android Keystore / `KeyProtectionProvider`, signs a real `RESQNET-GWKEY-V1`
 * key enrollment bundle, and verifies/imports it via [AuthoritySignedGatewayKeyImporter].
 *
 * Never bypasses signature verification, never hardcodes static keypairs or fake production
 * credentials, and refuses to operate alongside [KeyProvisioningOrigin.PROVISIONED_PRODUCTION]
 * keys or in non-debug builds.
 */
class LocalDemoTrustProvisioner(
    private val signingKeyManager: SigningKeyManager,
    private val messageSigner: MessageSigner,
    private val hpkeKeyManager: HpkeRecipientKeyManager,
    private val recipientKeyStore: FileProvisionedRecipientKeyStore,
    private val trustAnchorProvider: SwitchableAuthorityTrustAnchorProvider,
    private val gatewayKeyImporter: AuthoritySignedGatewayKeyImporter,
    private val isDebugBuild: Boolean = BuildConfig.DEBUG,
    private val currentTimeMillis: () -> Long = { System.currentTimeMillis() },
) {
    private val mutex = Mutex()

    suspend fun provisionDemoTrust(): SecurityOutcome<LocalDemoProvisioningResult> = mutex.withLock {
        if (!isDebugBuild) {
            return@withLock SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                    safeMessage = "Local demo key provisioning is disabled in non-debug builds",
                ),
            )
        }

        when (val existingState = recipientKeyStore.readState()) {
            is SecurityOutcome.Failure -> return@withLock existingState
            is SecurityOutcome.Success -> {
                val hasProductionRecord = existingState.value?.records?.any {
                    it.origin == KeyProvisioningOrigin.PROVISIONED_PRODUCTION
                } == true
                if (hasProductionRecord) {
                    return@withLock SecurityOutcome.Failure(
                        AuthorizationFailure(
                            code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                            safeMessage = "Production gateway encryption key already provisioned; demo mode refused",
                        ),
                    )
                }
            }
        }

        val authorityDescriptor = when (
            val outcome = signingKeyManager.getOrCreateSigningKey(DEMO_AUTHORITY_SIGNING_HANDLE)
        ) {
            is SecurityOutcome.Failure -> return@withLock outcome
            is SecurityOutcome.Success -> outcome.value
        }

        val gatewayAttestDescriptor = when (
            val outcome = signingKeyManager.getOrCreateSigningKey(DEMO_GATEWAY_ATTESTATION_HANDLE)
        ) {
            is SecurityOutcome.Failure -> return@withLock outcome
            is SecurityOutcome.Success -> outcome.value
        }

        val hpkeDescriptor = when (
            val outcome = hpkeKeyManager.getOrCreateRecipientKey(DEMO_GATEWAY_HPKE_HANDLE)
        ) {
            is SecurityOutcome.Failure -> return@withLock outcome
            is SecurityOutcome.Success -> outcome.value
        }
        val recipientPublicKey = hpkeDescriptor.publicKey
            ?: return@withLock SecurityOutcome.Failure(
                CryptographicOperationFailure(
                    code = SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                    safeMessage = "Local demo gateway HPKE public key unavailable",
                ),
            )

        val anchorOutcome = trustAnchorProvider.setDemoAuthorityAnchor(
            ProvisionedAuthorityTrustAnchor(
                authorityKeyId = DEMO_AUTHORITY_KEY_ID.value,
                authorityPublicKeyBytes = authorityDescriptor.publicKey.toByteArray(),
                origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
            ),
        )
        if (anchorOutcome is SecurityOutcome.Failure) {
            return@withLock anchorOutcome
        }

        val existingEpoch = (recipientKeyStore.readState() as? SecurityOutcome.Success)
            ?.value
            ?.records
            ?.firstOrNull { it.keyId == DEMO_GATEWAY_RECIPIENT_KEY_ID.value }
            ?.keyEpoch
            ?: 0
        val nextEpoch = maxOf(1, existingEpoch)

        val now = currentTimeMillis()
        val claims = GatewayRecipientKeyClaims(
            authorityKeyId = DEMO_AUTHORITY_KEY_ID,
            recipientKeyId = DEMO_GATEWAY_RECIPIENT_KEY_ID.value,
            recipientPublicKeyBytes = recipientPublicKey.toByteArray(),
            origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
            keyEpoch = nextEpoch,
            issuedAtMillis = maxOf(0L, now - 1_000L),
            expiresAtMillis = now + DEMO_KEY_VALIDITY_MILLIS,
        )
        val bodyBytes = when (val enc = GatewayRecipientKeyBundleCodec.encodeBody(claims)) {
            is SecurityOutcome.Failure -> return@withLock enc
            is SecurityOutcome.Success -> enc.value
        }
        val signature = when (val signed = messageSigner.sign(DEMO_AUTHORITY_SIGNING_HANDLE, bodyBytes)) {
            is SecurityOutcome.Failure -> return@withLock signed
            is SecurityOutcome.Success -> signed.value
        }
        val signedBundleBytes = when (
            val full = GatewayRecipientKeyBundleCodec.encodeSignedBundle(
                SignedGatewayRecipientKeyBundle(bodyBytes = bodyBytes, signature = signature),
            )
        ) {
            is SecurityOutcome.Failure -> return@withLock full
            is SecurityOutcome.Success -> full.value
        }

        val importOutcome = gatewayKeyImporter.importSignedBundle(
            encodedSignedBundle = signedBundleBytes,
            makeActive = true,
        )
        if (importOutcome is SecurityOutcome.Failure) {
            trustAnchorProvider.setDemoAuthorityAnchor(null)
            return@withLock importOutcome
        }

        gatewayAttestDescriptor // verified generated cleanly above
        SecurityOutcome.Success(
            LocalDemoProvisioningResult(
                trustStatus = currentTrustStatus(),
                recipientKeyId = DEMO_GATEWAY_RECIPIENT_KEY_ID,
                decryptionKeyHandle = DEMO_GATEWAY_HPKE_HANDLE,
                gatewayId = DEMO_GATEWAY_ID,
                gatewayAttestationSigningHandle = DEMO_GATEWAY_ATTESTATION_HANDLE,
            ),
        )
    }

    suspend fun clearDemoTrust(): SecurityOutcome<Unit> = mutex.withLock {
        trustAnchorProvider.setDemoAuthorityAnchor(null)
        val removeKeyOutcome = recipientKeyStore.removeKey(DEMO_GATEWAY_RECIPIENT_KEY_ID)
        val deleteAuthority = signingKeyManager.deleteSigningKey(DEMO_AUTHORITY_SIGNING_HANDLE)
        val deleteAttest = signingKeyManager.deleteSigningKey(DEMO_GATEWAY_ATTESTATION_HANDLE)
        val deleteHpke = hpkeKeyManager.deleteRecipientKey(DEMO_GATEWAY_HPKE_HANDLE)
        when {
            removeKeyOutcome is SecurityOutcome.Failure -> removeKeyOutcome
            deleteAuthority is SecurityOutcome.Failure -> deleteAuthority
            deleteAttest is SecurityOutcome.Failure -> deleteAttest
            deleteHpke is SecurityOutcome.Failure -> deleteHpke
            else -> SecurityOutcome.Success(Unit)
        }
    }

    fun currentTrustStatus(): TrustStatusSnapshot {
        val stateOutcome = recipientKeyStore.readState()
        if (stateOutcome is SecurityOutcome.Failure) {
            return TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = false,
                activeRecipientKeyId = null,
                activeOrigin = null,
                localGatewayDecryptionReady = false,
                statusSummary = "Production fail-closed · Gateway key store unreadable",
            )
        }
        val state = (stateOutcome as SecurityOutcome.Success).value
        if (state == null || state.records.isEmpty()) {
            return TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = false,
                activeRecipientKeyId = null,
                activeOrigin = null,
                localGatewayDecryptionReady = false,
                statusSummary = "Production fail-closed · Gateway encryption key not provisioned",
            )
        }

        val now = currentTimeMillis()
        val activeRecord = state.activeKeyId?.let { activeId ->
            state.records.firstOrNull { it.keyId == activeId }
        } ?: state.records.first()

        val validOrigin = SecurityProvisioningGuard.requireAllowedOrigin(
            origin = activeRecord.origin,
            isDebugBuild = isDebugBuild,
            contextLabel = "Gateway key status",
        ) is SecurityOutcome.Success
        val isUnexpired = now >= 0L && activeRecord.expiresAtMillis > now && activeRecord.issuedAtMillis <= now + 5 * 60_000L

        if (!validOrigin || !isUnexpired) {
            return TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = false,
                activeRecipientKeyId = activeRecord.keyId,
                activeOrigin = activeRecord.origin,
                localGatewayDecryptionReady = false,
                statusSummary = "Production fail-closed · Provisioned gateway key expired or disallowed",
            )
        }

        return when (activeRecord.origin) {
            KeyProvisioningOrigin.PROVISIONED_PRODUCTION -> TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_PROVISIONED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = true,
                activeRecipientKeyId = activeRecord.keyId,
                activeOrigin = activeRecord.origin,
                localGatewayDecryptionReady = false,
                statusSummary = "Production provisioned · Key ${activeRecord.keyId}",
            )

            KeyProvisioningOrigin.DEBUG_TEST_ONLY -> TrustStatusSnapshot(
                mode = TrustConfigurationMode.LOCAL_DEMO_GENERATED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = true,
                activeRecipientKeyId = activeRecord.keyId,
                activeOrigin = activeRecord.origin,
                localGatewayDecryptionReady = true,
                statusSummary = "LOCAL DEMO (Debug Only) · Key ${activeRecord.keyId}",
            )

            KeyProvisioningOrigin.UNPROVISIONED -> TrustStatusSnapshot(
                mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
                isDebugBuild = isDebugBuild,
                isEncryptionProvisioned = false,
                activeRecipientKeyId = null,
                activeOrigin = KeyProvisioningOrigin.UNPROVISIONED,
                localGatewayDecryptionReady = false,
                statusSummary = "Production fail-closed · Gateway encryption key not provisioned",
            )
        }
    }

    companion object {
        val DEMO_AUTHORITY_KEY_ID: KeyId = KeyId("demo-local-authority-v1")
        val DEMO_AUTHORITY_SIGNING_HANDLE: SigningKeyHandle =
            SigningKeyHandle(KeyAlias("resqnet.demo.authority.ed25519"))

        val DEMO_GATEWAY_RECIPIENT_KEY_ID: KeyId = KeyId("demo-local-gw-key-v1")
        val DEMO_GATEWAY_HPKE_HANDLE: DecryptionKeyHandle =
            DecryptionKeyHandle(
                alias = KeyAlias("resqnet.demo.gateway.hpke"),
                keyId = DEMO_GATEWAY_RECIPIENT_KEY_ID,
            )

        const val DEMO_GATEWAY_ID: String = "demo-local-gateway"
        val DEMO_GATEWAY_ATTESTATION_HANDLE: SigningKeyHandle =
            SigningKeyHandle(KeyAlias("resqnet.demo.gateway.attest.ed25519"))

        private const val DEMO_KEY_VALIDITY_MILLIS: Long = 30L * 24L * 3600_000L
    }
}
