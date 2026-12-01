package com.resqnet.app.domain.sos

enum class LocationPermissionStatus {
    UNKNOWN,
    GRANTED_FINE,
    GRANTED_COARSE,
    DENIED,
    ;

    val isGranted: Boolean
        get() = this == GRANTED_FINE || this == GRANTED_COARSE
}

interface SosLocationProvider {
    suspend fun fetchCurrentLocation(timeoutMillis: Long = DEFAULT_TIMEOUT_MS): SosLocation

    companion object {
        const val DEFAULT_TIMEOUT_MS: Long = 8_000L
    }
}

class UnavailableSosLocationProvider : SosLocationProvider {
    override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation =
        SosLocation.unavailable()
}
