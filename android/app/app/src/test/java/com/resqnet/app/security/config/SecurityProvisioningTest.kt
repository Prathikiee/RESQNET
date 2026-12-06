package com.resqnet.app.security.config

import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.crypto.TinkHpkeSupport
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyRole
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityProvisioningTest {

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
}
