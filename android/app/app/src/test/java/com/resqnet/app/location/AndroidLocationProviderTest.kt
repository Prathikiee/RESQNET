package com.resqnet.app.location

import android.location.LocationManager
import android.os.Build
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosLocation
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.async
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class AndroidLocationProviderTest {

    @Test
    fun buildCandidateProviders_api31PlusWithFineAndCoarse_prefersFusedThenGpsThenNetwork() {
        val providers = buildCandidateProviders(
            fineGranted = true,
            coarseGranted = true,
            sdkInt = Build.VERSION_CODES.S,
        )

        assertEquals(
            listOf(
                LocationManager.FUSED_PROVIDER,
                LocationManager.GPS_PROVIDER,
                LocationManager.NETWORK_PROVIDER,
            ),
            providers,
        )
    }

    @Test
    fun buildCandidateProviders_api31PlusCoarseOnly_neverIncludesGps() {
        val providers = buildCandidateProviders(
            fineGranted = false,
            coarseGranted = true,
            sdkInt = Build.VERSION_CODES.S,
        )

        assertEquals(
            listOf(
                LocationManager.FUSED_PROVIDER,
                LocationManager.NETWORK_PROVIDER,
            ),
            providers,
        )
        assertFalse(providers.contains(LocationManager.GPS_PROVIDER))
    }

    @Test
    fun buildCandidateProviders_belowApi31_omitsFusedAndRespectsFineVsCoarse() {
        val fineProviders = buildCandidateProviders(
            fineGranted = true,
            coarseGranted = true,
            sdkInt = Build.VERSION_CODES.R,
        )
        assertEquals(
            listOf(
                LocationManager.GPS_PROVIDER,
                LocationManager.NETWORK_PROVIDER,
            ),
            fineProviders,
        )

        val coarseProviders = buildCandidateProviders(
            fineGranted = false,
            coarseGranted = true,
            sdkInt = Build.VERSION_CODES.R,
        )
        assertEquals(listOf(LocationManager.NETWORK_PROVIDER), coarseProviders)
        assertFalse(coarseProviders.contains(LocationManager.GPS_PROVIDER))
    }

    @Test
    fun buildCandidateProviders_withoutPermissions_returnsEmpty() {
        val providers = buildCandidateProviders(
            fineGranted = false,
            coarseGranted = false,
            sdkInt = Build.VERSION_CODES.S,
        )
        assertTrue(providers.isEmpty())
    }

    @Test
    fun fetchLocationWithFallback_whenPrimaryReturnsNull_fallsBackWithRemainingBudget() = runBlocking {
        var nowMs = 1_000L
        val recordedBudgets = mutableListOf<Pair<String, Long>>()
        val fallbackFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
            fixTimestampMillis = 123456L,
        )

        val result = fetchLocationWithFallback(
            providers = listOf(
                LocationManager.FUSED_PROVIDER,
                LocationManager.GPS_PROVIDER,
                LocationManager.NETWORK_PROVIDER,
            ),
            timeoutMillis = 8_000L,
            elapsedRealtimeMillis = { nowMs },
        ) { provider, remainingMillis ->
            recordedBudgets.add(provider to remainingMillis)
            when (provider) {
                LocationManager.FUSED_PROVIDER -> {
                    nowMs += 1_500L
                    SosLocation.unavailable()
                }
                LocationManager.GPS_PROVIDER -> {
                    nowMs += 2_000L
                    fallbackFix
                }
                else -> error("Should not reach network provider after GPS succeeds")
            }
        }

        assertEquals(fallbackFix, result)
        assertEquals(
            listOf(
                LocationManager.FUSED_PROVIDER to 8_000L,
                LocationManager.GPS_PROVIDER to 6_500L,
            ),
            recordedBudgets,
        )
    }

    @Test
    fun fetchLocationWithFallback_whenFirstProviderConsumesFullBudget_doesNotTryRemainingProviders() = runBlocking {
        var nowMs = 5_000L
        val attemptedProviders = mutableListOf<String>()

        val result = fetchLocationWithFallback(
            providers = listOf(
                LocationManager.FUSED_PROVIDER,
                LocationManager.GPS_PROVIDER,
                LocationManager.NETWORK_PROVIDER,
            ),
            timeoutMillis = 8_000L,
            elapsedRealtimeMillis = { nowMs },
        ) { provider, _ ->
            attemptedProviders.add(provider)
            nowMs += 8_000L
            SosLocation.unavailable()
        }

        assertEquals(LocationStatus.UNAVAILABLE, result.status)
        assertEquals(listOf(LocationManager.FUSED_PROVIDER), attemptedProviders)
    }

    @Test
    fun fetchLocationWithFallback_whenCancelled_propagatesAndSkipsFallback() = runBlocking {
        val started = CompletableDeferred<Unit>()
        val gate = CompletableDeferred<SosLocation>()
        val attemptedProviders = mutableListOf<String>()

        val job = async {
            fetchLocationWithFallback(
                providers = listOf(LocationManager.FUSED_PROVIDER, LocationManager.GPS_PROVIDER),
                timeoutMillis = 8_000L,
                elapsedRealtimeMillis = { 1_000L },
            ) { provider, _ ->
                attemptedProviders.add(provider)
                started.complete(Unit)
                gate.await()
            }
        }

        started.await()
        job.cancel()

        val exception = runCatching { job.await() }.exceptionOrNull()
        assertTrue(exception is CancellationException)
        assertEquals(listOf(LocationManager.FUSED_PROVIDER), attemptedProviders)
    }

    @Test
    fun mapRawLocationToSosLocation_mapsOptionalFieldsAndRejectsInvalidCoordinates() {
        val valid = mapRawLocationToSosLocation(
            latitude = 13.0827,
            longitude = 80.2707,
            hasAltitude = false,
            altitude = 0.0,
            hasAccuracy = false,
            accuracy = 0.0f,
            timeMillis = 0L,
        )
        assertEquals(LocationStatus.AVAILABLE, valid.status)
        assertEquals(13.0827, valid.latitude!!, 0.0)
        assertEquals(80.2707, valid.longitude!!, 0.0)
        assertNull(valid.altitudeMeters)
        assertNull(valid.accuracyMeters)
        assertNull(valid.fixTimestampMillis)

        val invalidCoords = mapRawLocationToSosLocation(
            latitude = Double.NaN,
            longitude = 80.2707,
            hasAltitude = true,
            altitude = 10.0,
            hasAccuracy = true,
            accuracy = 5.0f,
            timeMillis = 1000L,
        )
        assertEquals(LocationStatus.UNAVAILABLE, invalidCoords.status)
        assertNull(invalidCoords.latitude)
        assertNull(invalidCoords.longitude)
    }
}
