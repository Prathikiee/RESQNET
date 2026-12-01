package com.resqnet.app.security.trust

/**
 * Evaluates sender category and authorization policy independently from signature verification.
 * Implementations must never grant responder privileges based on a valid signature alone.
 */
interface SenderTrustEvaluator {
    suspend fun evaluate(request: SenderAuthorizationRequest): SenderAuthorizationDecision
}
