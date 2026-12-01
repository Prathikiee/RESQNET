package com.resqnet.app.security.failure

import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.trust.SenderCategory
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SecurityFailureTest {

    @Test
    fun authenticationAndAuthorizationFailures_haveDistinctCategoriesAndCodes() {
        val authFail = AuthenticationFailure(
            code = SecurityFailureCode.INVALID_SIGNATURE,
            safeMessage = "Ed25519 signature verification failed",
        )
        val authzFail = AuthorizationFailure(
            code = SecurityFailureCode.UNAUTHORIZED_SENDER,
            safeMessage = "Sender lacks responder authorization",
            senderCategory = SenderCategory.ANONYMOUS_CITIZEN,
        )

        assertEquals(SecurityFailureCategory.AUTHENTICATION, authFail.category)
        assertEquals(SecurityFailureCategory.AUTHORIZATION, authzFail.category)
        assertNotEquals(authFail.category, authzFail.category)
        assertEquals(SenderCategory.ANONYMOUS_CITIZEN, authzFail.senderCategory)
    }

    @Test
    fun failureClasses_rejectMismatchedFailureCodesAndBlankMessages() {
        assertThrows(IllegalArgumentException::class.java) {
            AuthenticationFailure(
                code = SecurityFailureCode.UNAUTHORIZED_SENDER,
                safeMessage = "Wrong category",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            AuthorizationFailure(
                code = SecurityFailureCode.INVALID_SIGNATURE,
                safeMessage = "Wrong category",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            KeyManagementFailure(
                code = SecurityFailureCode.REPLAY_DETECTED,
                safeMessage = "Wrong category",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            ReplayFailure(
                code = SecurityFailureCode.DECRYPTION_FAILED,
                safeMessage = "Wrong category",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            CryptographicOperationFailure(
                code = SecurityFailureCode.KEY_NOT_FOUND,
                safeMessage = "Wrong category",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            AuthenticationFailure(
                code = SecurityFailureCode.INVALID_SIGNATURE,
                safeMessage = "   ",
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            AuthorizationFailure(
                code = SecurityFailureCode.INSUFFICIENT_PRIVILEGE,
                safeMessage = "",
            )
        }
    }

    @Test
    fun keyManagementFailure_carriesIdentifierMetadataWithoutSecretMaterial() {
        val failure = KeyManagementFailure(
            code = SecurityFailureCode.KEY_NOT_FOUND,
            safeMessage = "Signing key alias not present",
            keyAlias = KeyAlias("resqnet-signing-default"),
            keyRole = KeyRole.SIGNING,
        )

        val rendered = failure.toString()
        assertTrue(rendered.contains("KEY_NOT_FOUND"))
        assertTrue(rendered.contains("resqnet-signing-default"))
        assertFalse(rendered.contains("privateKey"))
        assertFalse(rendered.contains("secretKey"))
    }

    @Test
    fun securityOutcome_wrapsSuccessAndFailureExplicitly() {
        val success: SecurityOutcome<String> = SecurityOutcome.Success("ok")
        val failure: SecurityOutcome<String> = SecurityOutcome.Failure(
            CryptographicOperationFailure(
                code = SecurityFailureCode.UNSUPPORTED_OPERATION,
                safeMessage = "Requested algorithm unavailable",
            ),
        )

        assertTrue(success is SecurityOutcome.Success)
        assertTrue(failure is SecurityOutcome.Failure)
        assertEquals("ok", (success as SecurityOutcome.Success).value)
        assertEquals(
            SecurityFailureCode.UNSUPPORTED_OPERATION,
            (failure as SecurityOutcome.Failure).failure.code,
        )
    }
}
