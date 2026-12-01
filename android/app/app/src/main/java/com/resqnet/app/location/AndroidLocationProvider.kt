package com.resqnet.app.location

import android.Manifest
import android.annotation.SuppressLint
import android.content.Context
import android.content.pm.PackageManager
import android.location.Location
import android.location.LocationManager
import android.os.Build
import android.os.SystemClock
import android.util.Log
import androidx.core.content.ContextCompat
import androidx.core.location.LocationManagerCompat
import androidx.core.os.CancellationSignal
import androidx.core.util.Consumer
import com.resqnet.app.BuildConfig
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosLocationProvider
import kotlinx.coroutines.currentCoroutineContext
import kotlinx.coroutines.ensureActive
import kotlinx.coroutines.suspendCancellableCoroutine
import kotlinx.coroutines.withTimeoutOrNull
import kotlin.coroutines.resume
import kotlin.time.Duration.Companion.milliseconds

class AndroidLocationProvider(
    context: Context,
) : SosLocationProvider {

    private val appContext: Context = context.applicationContext
    private val locationManager: LocationManager? =
        appContext.getSystemService(LocationManager::class.java)

    override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation {
        if (timeoutMillis <= 0L) return SosLocation.unavailable()

        val manager = locationManager ?: return SosLocation.unavailable()

        val fineGranted = ContextCompat.checkSelfPermission(
            appContext,
            Manifest.permission.ACCESS_FINE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED

        val coarseGranted = ContextCompat.checkSelfPermission(
            appContext,
            Manifest.permission.ACCESS_COARSE_LOCATION,
        ) == PackageManager.PERMISSION_GRANTED

        if (!fineGranted && !coarseGranted) {
            return SosLocation.unavailable()
        }

        val locationEnabled = try {
            LocationManagerCompat.isLocationEnabled(manager)
        } catch (_: SecurityException) {
            false
        }
        if (!locationEnabled) {
            return SosLocation.unavailable()
        }

        val candidates = buildCandidateProviders(
            fineGranted = fineGranted,
            coarseGranted = coarseGranted,
        )
        val enabledProviders = filterEnabledProviders(
            manager = manager,
            candidates = candidates,
        )
        if (enabledProviders.isEmpty()) {
            return SosLocation.unavailable()
        }

        return fetchLocationWithFallback(
            providers = enabledProviders,
            timeoutMillis = timeoutMillis,
            elapsedRealtimeMillis = { SystemClock.elapsedRealtime() },
        ) { provider, remainingTimeoutMillis ->
            val rawLocation = requestSingleFix(
                manager = manager,
                provider = provider,
                timeoutMillis = remainingTimeoutMillis,
            )
            mapToSosLocation(rawLocation)
        }
    }

    private fun filterEnabledProviders(
        manager: LocationManager,
        candidates: List<String>,
    ): List<String> = candidates.filter { provider ->
        try {
            LocationManagerCompat.hasProvider(manager, provider) &&
                manager.isProviderEnabled(provider)
        } catch (_: SecurityException) {
            false
        } catch (_: IllegalArgumentException) {
            false
        }
    }

    @SuppressLint("MissingPermission")
    private suspend fun requestSingleFix(
        manager: LocationManager,
        provider: String,
        timeoutMillis: Long,
    ): Location? = withTimeoutOrNull(timeoutMillis.milliseconds) {
        suspendCancellableCoroutine { continuation ->
            val cancellationSignal = CancellationSignal()
            continuation.invokeOnCancellation {
                cancellationSignal.cancel()
            }

            val nullableConsumer = Consumer<Location?> { fix ->
                logDebug("Provider callback received: provider=$provider, isNull=${fix == null}")
                if (continuation.isActive) {
                    continuation.resume(fix)
                }
            }
            @Suppress("UNCHECKED_CAST")
            val consumer = nullableConsumer as Consumer<Location>

            try {
                LocationManagerCompat.getCurrentLocation(
                    manager,
                    provider,
                    cancellationSignal,
                    ContextCompat.getMainExecutor(appContext),
                    consumer,
                )
            } catch (e: SecurityException) {
                logDebug("getCurrentLocation failed: provider=$provider, error=${e.javaClass.simpleName}")
                cancellationSignal.cancel()
                if (continuation.isActive) {
                    continuation.resume(null)
                }
            } catch (e: IllegalArgumentException) {
                logDebug("getCurrentLocation failed: provider=$provider, error=${e.javaClass.simpleName}")
                cancellationSignal.cancel()
                if (continuation.isActive) {
                    continuation.resume(null)
                }
            }
        }
    }

    private fun mapToSosLocation(location: Location?): SosLocation {
        if (location == null) {
            logDebug("Skipping SosLocation mapping: raw Location is null")
            return SosLocation.unavailable()
        }

        val latValid = location.latitude.isFinite() && location.latitude in -90.0..90.0
        val lonValid = location.longitude.isFinite() && location.longitude in -180.0..180.0
        val altValid = !location.hasAltitude() || location.altitude.isFinite()
        val accValid = !location.hasAccuracy() || (location.accuracy.isFinite() && location.accuracy >= 0f)
        logDebug(
            "Mapping raw Location: provider=${location.provider}, latValid=$latValid, lonValid=$lonValid, altValid=$altValid, accValid=$accValid",
        )

        val mapped = mapRawLocationToSosLocation(
            latitude = location.latitude,
            longitude = location.longitude,
            hasAltitude = location.hasAltitude(),
            altitude = location.altitude,
            hasAccuracy = location.hasAccuracy(),
            accuracy = location.accuracy,
            timeMillis = location.time,
        )
        logDebug(
            "SosLocation construction result: success=${mapped.status == LocationStatus.AVAILABLE}, status=${mapped.status}",
        )
        return mapped
    }

    private fun logDebug(message: String) {
        if (BuildConfig.DEBUG) {
            Log.d(TAG, message)
        }
    }

    private companion object {
        const val TAG = "ResqnetLocation"
    }
}

@SuppressLint("InlinedApi")
internal fun buildCandidateProviders(
    fineGranted: Boolean,
    coarseGranted: Boolean,
    sdkInt: Int = Build.VERSION.SDK_INT,
): List<String> {
    if (!fineGranted && !coarseGranted) return emptyList()

    return buildList {
        if (sdkInt >= Build.VERSION_CODES.S) {
            add(LocationManager.FUSED_PROVIDER)
        }
        if (fineGranted) {
            add(LocationManager.GPS_PROVIDER)
        }
        if (coarseGranted) {
            add(LocationManager.NETWORK_PROVIDER)
        }
    }
}

internal suspend fun fetchLocationWithFallback(
    providers: List<String>,
    timeoutMillis: Long,
    elapsedRealtimeMillis: () -> Long,
    requestFix: suspend (provider: String, remainingTimeoutMillis: Long) -> SosLocation,
): SosLocation {
    if (timeoutMillis <= 0L || providers.isEmpty()) {
        return SosLocation.unavailable()
    }

    val startTimeMs = elapsedRealtimeMillis()
    val deadlineMs = if (Long.MAX_VALUE - startTimeMs < timeoutMillis) {
        Long.MAX_VALUE
    } else {
        startTimeMs + timeoutMillis
    }

    for (provider in providers) {
        currentCoroutineContext().ensureActive()
        val remainingMillis = deadlineMs - elapsedRealtimeMillis()
        if (remainingMillis <= 0L) {
            break
        }

        val candidate = requestFix(provider, remainingMillis)
        if (candidate.status == LocationStatus.AVAILABLE) {
            return candidate
        }
    }

    return SosLocation.unavailable()
}

internal fun mapRawLocationToSosLocation(
    latitude: Double,
    longitude: Double,
    hasAltitude: Boolean,
    altitude: Double,
    hasAccuracy: Boolean,
    accuracy: Float,
    timeMillis: Long,
): SosLocation = runCatching {
    SosLocation(
        status = LocationStatus.AVAILABLE,
        latitude = latitude,
        longitude = longitude,
        altitudeMeters = if (hasAltitude) altitude else null,
        accuracyMeters = if (hasAccuracy) accuracy.toDouble() else null,
        fixTimestampMillis = timeMillis.takeIf { it > 0L },
    )
}.getOrElse { SosLocation.unavailable() }
