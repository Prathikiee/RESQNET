package com.resqnet.app.security.replay

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.CryptographicOperationFailure
import com.resqnet.app.security.failure.ReplayFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.async
import kotlinx.coroutines.awaitAll
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test

class DefaultReplayDetectorTest {

    @Test
    fun detectsDuplicateMessageIdsWhileAllowingDistinctIds() = runBlocking {
        var now = 1_000_000L
        val store = InMemoryReplayRecordStore()
        val detector = DefaultReplayDetector(
            replayStore = store,
            currentTimeMillis = { now },
        )

        val first = detector.checkAndRecord(
            ReplayCheckRequest(
                messageId = "msg-sos-001",
                messageTimestampMillis = 999_000L,
                expirationTimeMillis = 1_600_000L,
            ),
        )
        assertTrue(first is SecurityOutcome.Success)
        assertEquals(ReplayOutcome.CLEAR, (first as SecurityOutcome.Success).value.outcome)
        assertTrue(first.value.isClear)

        val duplicate = detector.checkAndRecord(
            ReplayCheckRequest(
                messageId = "msg-sos-001",
                messageTimestampMillis = 999_000L,
                expirationTimeMillis = 1_600_000L,
            ),
        )
        assertTrue(duplicate is SecurityOutcome.Success)
        val dupResult = (duplicate as SecurityOutcome.Success).value
        assertEquals(ReplayOutcome.REPLAY_DETECTED, dupResult.outcome)
        assertFalse(dupResult.isClear)
        assertEquals(SecurityFailureCode.REPLAY_DETECTED, dupResult.failure?.code)

        val secondDistinct = detector.checkAndRecord(
            ReplayCheckRequest(
                messageId = "msg-sos-002",
                messageTimestampMillis = 999_500L,
                expirationTimeMillis = 1_600_000L,
            ),
        )
        assertEquals(ReplayOutcome.CLEAR, (secondDistinct as SecurityOutcome.Success).value.outcome)
        assertEquals(2, store.size())
    }

    @Test
    fun rejectsMissingMalformedIdentifiersAndInvalidTimestampsWithoutEchoingRawInput() = runBlocking {
        val detector = DefaultReplayDetector(
            replayStore = InMemoryReplayRecordStore(),
            currentTimeMillis = { 50_000L },
        )

        val badIds = listOf(
            null,
            "",
            "   ",
            " leading-space",
            "trailing-space ",
            "bad\nid",
            "bad\u0000id",
            "x".repeat(DefaultReplayDetector.MAX_MESSAGE_ID_LENGTH + 1),
        )
        for (badId in badIds) {
            val res = detector.checkAndRecord(ReplayCheckRequest(messageId = badId))
            assertTrue("Expected failure for malformed messageId", res is SecurityOutcome.Failure)
            val failure = (res as SecurityOutcome.Failure).failure
            assertTrue(failure is AuthenticationFailure)
            assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, failure.code)
            if (!badId.isNullOrBlank()) {
                assertFalse(failure.safeMessage.contains(badId))
            }
        }

        // Negative timestamps and expiration <= creation timestamp fail cleanly
        val negativeTs = detector.checkAndRecord(ReplayCheckRequest("id-neg", messageTimestampMillis = -1L))
        assertTrue(negativeTs is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (negativeTs as SecurityOutcome.Failure).failure.code)

        val badExpiryOrder = detector.checkAndRecord(
            ReplayCheckRequest(
                messageId = "id-bad-ttl",
                messageTimestampMillis = 10_000L,
                expirationTimeMillis = 10_000L,
            ),
        )
        assertTrue(badExpiryOrder is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (badExpiryOrder as SecurityOutcome.Failure).failure.code)
    }

    @Test
    fun enforcesExplicitTtlAndInjectableFreshnessPolicy() = runBlocking {
        val now = 100_000L
        val store = InMemoryReplayRecordStore()
        val detector = DefaultReplayDetector(
            replayStore = store,
            currentTimeMillis = { now },
            freshnessPolicy = ReplayFreshnessPolicy(
                maxMessageAgeMillis = 30_000L,
                maxFutureClockSkewMillis = 5_000L,
            ),
        )

        // Expired TTL
        val expiredTtl = detector.checkAndRecord(
            ReplayCheckRequest(
                messageId = "id-expired-ttl",
                messageTimestampMillis = 80_000L,
                expirationTimeMillis = 99_999L,
            ),
        )
        assertTrue(expiredTtl is SecurityOutcome.Success)
        assertEquals(ReplayOutcome.NOT_CHECKED, (expiredTtl as SecurityOutcome.Success).value.outcome)
        assertTrue(expiredTtl.value.failure is ReplayFailure)
        assertEquals(SecurityFailureCode.MESSAGE_EXPIRED, expiredTtl.value.failure?.code)
        assertEquals(0, store.size())

        // Too old per injectable policy
        val staleAge = detector.checkAndRecord(
            ReplayCheckRequest(
                messageId = "id-stale-age",
                messageTimestampMillis = 69_000L,
                expirationTimeMillis = 200_000L,
            ),
        )
        assertEquals(SecurityFailureCode.MESSAGE_EXPIRED, (staleAge as SecurityOutcome.Success).value.failure?.code)

        // Future clock skew exceeded
        val futureSkew = detector.checkAndRecord(
            ReplayCheckRequest(
                messageId = "id-future-skew",
                messageTimestampMillis = 106_000L,
                expirationTimeMillis = 200_000L,
            ),
        )
        assertTrue(futureSkew is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, (futureSkew as SecurityOutcome.Failure).failure.code)
    }

    @Test
    fun concurrentReplayChecksAllowExactlyOneClearAndDetectAllOthers() = runBlocking {
        val detector = DefaultReplayDetector(
            replayStore = InMemoryReplayRecordStore(),
            currentTimeMillis = { 500_000L },
        )

        val results = (1..16).map {
            async(Dispatchers.Default) {
                detector.checkAndRecord(ReplayCheckRequest("concurrent-msg-id", 499_000L, 900_000L))
            }
        }.awaitAll()

        val values = results.map { (it as SecurityOutcome.Success).value }
        assertEquals(1, values.count { it.outcome == ReplayOutcome.CLEAR })
        assertEquals(15, values.count { it.outcome == ReplayOutcome.REPLAY_DETECTED })
    }

    @Test
    fun persistenceAdapterFailuresFailClosedWithSanitizedErrors() = runBlocking {
        val throwingStore = object : ReplayRecordStore {
            override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> {
                throw IllegalStateException("SQLite disk I/O error: /data/user/0/secret-path")
            }
        }
        val detector = DefaultReplayDetector(throwingStore, currentTimeMillis = { 10_000L })

        val outcome = detector.checkAndRecord(ReplayCheckRequest("msg-db-error"))
        assertTrue(outcome is SecurityOutcome.Failure)
        val failure = (outcome as SecurityOutcome.Failure).failure
        assertTrue(failure is CryptographicOperationFailure)
        assertEquals(SecurityFailureCode.UNSUPPORTED_OPERATION, failure.code)
        assertFalse(failure.safeMessage.contains("secret-path"))

        // Capacity bound on InMemoryReplayRecordStore also fails closed
        val boundedStore = InMemoryReplayRecordStore(maxCapacity = 1)
        val boundedDetector = DefaultReplayDetector(boundedStore, currentTimeMillis = { 10_000L })
        assertEquals(
            ReplayOutcome.CLEAR,
            (boundedDetector.checkAndRecord(ReplayCheckRequest("first-id")) as SecurityOutcome.Success).value.outcome,
        )
        val overflow = boundedDetector.checkAndRecord(ReplayCheckRequest("second-id"))
        assertTrue(overflow is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.UNSUPPORTED_OPERATION, (overflow as SecurityOutcome.Failure).failure.code)
    }

    @Test
    fun replayDetectorPropagatesCancellationAndFatalErrors() = runBlocking {
        class ControlledReplayFatalError(message: String) : Error(message)

        val cancellingStore = object : ReplayRecordStore {
            override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> {
                throw CancellationException("Replay coroutine cancelled")
            }
        }
        val cancellingDetector = DefaultReplayDetector(cancellingStore, currentTimeMillis = { 10_000L })
        var cancelledPropagated = false
        try {
            cancellingDetector.checkAndRecord(ReplayCheckRequest("msg-cancel"))
        } catch (_: CancellationException) {
            cancelledPropagated = true
        }
        assertTrue(cancelledPropagated)

        val fatalStore = object : ReplayRecordStore {
            override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> {
                throw ControlledReplayFatalError("Simulated fatal JVM error in replay store")
            }
        }
        val fatalDetector = DefaultReplayDetector(fatalStore, currentTimeMillis = { 10_000L })
        var fatalPropagated = false
        try {
            fatalDetector.checkAndRecord(ReplayCheckRequest("msg-fatal"))
        } catch (_: ControlledReplayFatalError) {
            fatalPropagated = true
        }
        assertTrue(fatalPropagated)
    }
}
