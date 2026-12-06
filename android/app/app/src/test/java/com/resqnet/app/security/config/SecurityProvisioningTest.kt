package com.resqnet.app.security.config

import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.trust.UnprovisionedAuthorityTrustAnchorProvider
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test
import org.junit.rules.TemporaryFolder
import java.io.File

class SecurityProvisioningTest {

    @Rule
    @JvmField
    val tempFolder = TemporaryFolder()

    @Test
    fun encryptionKeyProviderRejectsDebugKeysInReleaseBuildAndAcceptsValidKeysInDebugOrProduction() = runBlocking {
        val kp = TinkHpkeSupport.generateRecipientKeyPair()

        val releaseWithDebugKey = ProvisionedEncryptionKeyProvider(isDebugBuild = false) {
            listOf(
                ProvisionedRecipientEncryptionKey(
                    keyId = "gw-debug-key",
                    recipientPublicKeyBytes = kp.rawPublicKeyBytes,
                    origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
                ),
            )
        }
        val deniedRelease = releaseWithDebugKey.listRecipientEncryptionKeys()
        assertTrue(deniedRelease is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.UNSUPPORTED_OPERATION,
            (deniedRelease as SecurityOutcome.Failure).failure.code,
        )

        val debugWithDebugKey = ProvisionedEncryptionKeyProvider(isDebugBuild = true) {
            listOf(
                ProvisionedRecipientEncryptionKey(
                    keyId = "gw-debug-key",
                    recipientPublicKeyBytes = kp.rawPublicKeyBytes,
                    origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
                ),
            )
        }
        val okDebug = debugWithDebugKey.getRecipientEncryptionKey(KeyId("gw-debug-key"))
        assertTrue(okDebug is SecurityOutcome.Success)
        assertArrayEquals(
            kp.rawPublicKeyBytes,
            (okDebug as SecurityOutcome.Success).value.publicKey.toByteArray(),
        )
        assertEquals(KeyRole.ENCRYPTION, okDebug.value.role)

        val productionRelease = ProvisionedEncryptionKeyProvider(isDebugBuild = false) {
            listOf(
                ProvisionedRecipientEncryptionKey(
                    keyId = "gw-prod-key",
                    recipientPublicKeyBytes = kp.rawPublicKeyBytes,
                    origin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
                ),
            )
        }
        assertTrue(productionRelease.listRecipientEncryptionKeys() is SecurityOutcome.Success)
    }

    @Test
    fun encryptionKeyProviderFailsClosedOnUnprovisionedOrZeroKey() = runBlocking {
        val unprovisioned = ProvisionedEncryptionKeyProvider(isDebugBuild = false) { emptyList() }
        val missing = unprovisioned.listRecipientEncryptionKeys()
        assertTrue(missing is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_NOT_FOUND, (missing as SecurityOutcome.Failure).failure.code)

        val allZero = ProvisionedEncryptionKeyProvider(isDebugBuild = false) {
            listOf(
                ProvisionedRecipientEncryptionKey(
                    keyId = "bad-zero",
                    recipientPublicKeyBytes = ByteArray(32),
                    origin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
                ),
            )
        }
        val malformed = allZero.listRecipientEncryptionKeys()
        assertTrue(malformed is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            (malformed as SecurityOutcome.Failure).failure.code,
        )
    }

    @Test
    fun authorityTrustAnchorProviderRejectsDebugAnchorsInReleaseBuilds() = runBlocking {
        val kp = TinkEd25519Support.generateRawKeyPair()
        try {
            val releaseProvider = ProvisionedAuthorityTrustAnchorProvider(isDebugBuild = false) {
                mapOf(
                    "auth-debug" to ProvisionedAuthorityTrustAnchor(
                        authorityKeyId = "auth-debug",
                        authorityPublicKeyBytes = kp.rawPublicKeyBytes,
                        origin = KeyProvisioningOrigin.DEBUG_TEST_ONLY,
                    ),
                )
            }
            assertNull(releaseProvider.resolveAuthorityPublicKey(KeyId("auth-debug")))

            val productionProvider = ProvisionedAuthorityTrustAnchorProvider(isDebugBuild = false) {
                mapOf(
                    "auth-prod" to ProvisionedAuthorityTrustAnchor(
                        authorityKeyId = "auth-prod",
                        authorityPublicKeyBytes = kp.rawPublicKeyBytes,
                        origin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
                    ),
                )
            }
            assertNotNull(productionProvider.resolveAuthorityPublicKey(KeyId("auth-prod")))
            assertNull(productionProvider.resolveAuthorityPublicKey(KeyId("unknown-auth")))
        } finally {
            kp.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun fileProvisionedRecipientKeyStoreAndSignedImporterPersistRotateAndFailClosed() = runBlocking {
        val trustDir = tempFolder.newFolder("resqnet_trust")
        val now = 1_000_000L
        val authorityKp = TinkEd25519Support.generateRawKeyPair()
        val gwV1 = TinkHpkeSupport.generateRecipientKeyPair()
        val gwV2 = TinkHpkeSupport.generateRecipientKeyPair()

        try {
            val emptyStore = FileProvisionedRecipientKeyStore(
                trustDirectory = trustDir,
                isDebugBuild = false,
                currentTimeMillis = { now },
            )
            assertEquals(
                SecurityFailureCode.KEY_NOT_FOUND,
                (emptyStore.listRecipientEncryptionKeys() as SecurityOutcome.Failure).failure.code,
            )

            val claimsV1 = GatewayRecipientKeyClaims(
                authorityKeyId = KeyId("agency-ca-1"),
                recipientKeyId = "gw-key-v1",
                recipientPublicKeyBytes = gwV1.rawPublicKeyBytes,
                origin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
                keyEpoch = 1,
                issuedAtMillis = now - 10_000L,
                expiresAtMillis = now + 1_000_000L,
            )
            val bodyV1 = (GatewayRecipientKeyBundleCodec.encodeBody(claimsV1) as SecurityOutcome.Success).value
            val sigV1 = TinkEd25519Support.signRaw(authorityKp.privateSeedBytes, authorityKp.rawPublicKeyBytes, bodyV1)
            val bundleV1Bytes = (
                GatewayRecipientKeyBundleCodec.encodeSignedBundle(
                    SignedGatewayRecipientKeyBundle(bodyV1, SignatureBytes(sigV1)),
                ) as SecurityOutcome.Success
                ).value

            // 1. Untrusted authority fails closed without writing to store
            val untrustedImporter = AuthoritySignedGatewayKeyImporter(
                trustAnchorProvider = UnprovisionedAuthorityTrustAnchorProvider(),
                signatureVerifier = TinkEd25519SignatureVerifier(),
                recipientKeyStore = emptyStore,
                isDebugBuild = false,
                currentTimeMillis = { now },
            )
            val untrustedRes = untrustedImporter.importSignedBundle(bundleV1Bytes)
            assertTrue(untrustedRes is SecurityOutcome.Failure)
            assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, (untrustedRes as SecurityOutcome.Failure).failure.code)
            assertFalse(File(trustDir, FileProvisionedRecipientKeyStore.STORE_FILENAME).exists())

            // 2. Trusted authority verifies and persists across simulated restart
            val trustedAnchors = ProvisionedAuthorityTrustAnchorProvider(isDebugBuild = false) {
                mapOf(
                    "agency-ca-1" to ProvisionedAuthorityTrustAnchor(
                        authorityKeyId = "agency-ca-1",
                        authorityPublicKeyBytes = authorityKp.rawPublicKeyBytes,
                        origin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
                    ),
                )
            }
            val importer = AuthoritySignedGatewayKeyImporter(
                trustAnchorProvider = trustedAnchors,
                signatureVerifier = TinkEd25519SignatureVerifier(),
                recipientKeyStore = emptyStore,
                isDebugBuild = false,
                currentTimeMillis = { now },
            )

            // Tampered signature must fail closed
            val tamperedBundle = bundleV1Bytes.copyOf().apply {
                this[lastIndex] = (this[lastIndex].toInt() xor 0xFF).toByte()
            }
            val tamperedRes = importer.importSignedBundle(tamperedBundle)
            assertTrue(tamperedRes is SecurityOutcome.Failure)
            assertEquals(SecurityFailureCode.INVALID_SIGNATURE, (tamperedRes as SecurityOutcome.Failure).failure.code)

            // Valid import succeeds and persists
            assertTrue(importer.importSignedBundle(bundleV1Bytes) is SecurityOutcome.Success)

            // Rotate by importing gw-key-v2 (gw-key-v1 stays resolvable for in-flight DTN TTL messages)
            val claimsV2 = GatewayRecipientKeyClaims(
                authorityKeyId = KeyId("agency-ca-1"),
                recipientKeyId = "gw-key-v2",
                recipientPublicKeyBytes = gwV2.rawPublicKeyBytes,
                origin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
                keyEpoch = 2,
                issuedAtMillis = now,
                expiresAtMillis = now + 2_000_000L,
            )
            val bodyV2 = (GatewayRecipientKeyBundleCodec.encodeBody(claimsV2) as SecurityOutcome.Success).value
            val sigV2 = TinkEd25519Support.signRaw(authorityKp.privateSeedBytes, authorityKp.rawPublicKeyBytes, bodyV2)
            val bundleV2Bytes = (
                GatewayRecipientKeyBundleCodec.encodeSignedBundle(
                    SignedGatewayRecipientKeyBundle(bodyV2, SignatureBytes(sigV2)),
                ) as SecurityOutcome.Success
                ).value
            assertTrue(importer.importSignedBundle(bundleV2Bytes, makeActive = true) is SecurityOutcome.Success)

            // Simulate restart via new FileProvisionedRecipientKeyStore instance reading same file
            val reloadedStore = FileProvisionedRecipientKeyStore(
                trustDirectory = trustDir,
                isDebugBuild = false,
                currentTimeMillis = { now },
            )
            val listed = (reloadedStore.listRecipientEncryptionKeys() as SecurityOutcome.Success).value
            assertEquals(listOf(KeyId("gw-key-v2"), KeyId("gw-key-v1")), listed.map { it.keyId })
            assertArrayEquals(
                gwV1.rawPublicKeyBytes,
                (reloadedStore.getRecipientEncryptionKey(KeyId("gw-key-v1")) as SecurityOutcome.Success).value.publicKey.toByteArray(),
            )

            // Expired bundle rejected
            val expiredClaims = GatewayRecipientKeyClaims(
                authorityKeyId = KeyId("agency-ca-1"),
                recipientKeyId = "gw-expired",
                recipientPublicKeyBytes = gwV2.rawPublicKeyBytes,
                origin = KeyProvisioningOrigin.PROVISIONED_PRODUCTION,
                keyEpoch = 1,
                issuedAtMillis = now - 5000L,
                expiresAtMillis = now - 10L,
            )
            val expBody = (GatewayRecipientKeyBundleCodec.encodeBody(expiredClaims) as SecurityOutcome.Success).value
            val expSig = TinkEd25519Support.signRaw(authorityKp.privateSeedBytes, authorityKp.rawPublicKeyBytes, expBody)
            val expBundle = (
                GatewayRecipientKeyBundleCodec.encodeSignedBundle(
                    SignedGatewayRecipientKeyBundle(expBody, SignatureBytes(expSig)),
                ) as SecurityOutcome.Success
                ).value
            val expiredRes = importer.importSignedBundle(expBundle)
            assertEquals(SecurityFailureCode.CREDENTIAL_EXPIRED, (expiredRes as SecurityOutcome.Failure).failure.code)

            // Corrupted store file on disk fails closed (SHA-256 tamper detection)
            val storeFile = File(trustDir, FileProvisionedRecipientKeyStore.STORE_FILENAME)
            val rawStoreBytes = storeFile.readBytes()
            storeFile.writeBytes(rawStoreBytes.copyOf().apply { this[10] = (this[10].toInt() xor 0xFF).toByte() })
            val corruptedRead = reloadedStore.listRecipientEncryptionKeys()
            assertTrue(corruptedRead is SecurityOutcome.Failure)
            assertEquals(
                SecurityFailureCode.KEY_PROTECTION_UNAVAILABLE,
                (corruptedRead as SecurityOutcome.Failure).failure.code,
            )
        } finally {
            authorityKp.privateSeedBytes.fill(0)
        }
    }

    private fun assertFalse(condition: Boolean) {
        org.junit.Assert.assertFalse(condition)
    }
}
