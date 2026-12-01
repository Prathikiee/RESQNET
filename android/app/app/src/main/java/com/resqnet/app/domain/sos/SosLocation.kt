package com.resqnet.app.domain.sos

data class SosLocation(
    val status: LocationStatus = LocationStatus.UNAVAILABLE,
    val latitude: Double? = null,
    val longitude: Double? = null,
    val altitudeMeters: Double? = null,
    val accuracyMeters: Double? = null,
    val fixTimestampMillis: Long? = null,
) {
    init {
        when (status) {
            LocationStatus.AVAILABLE -> {
                require(latitude != null) { "latitude must not be null when status is AVAILABLE" }
                require(longitude != null) { "longitude must not be null when status is AVAILABLE" }
                require(latitude.isFinite() && latitude in -90.0..90.0) {
                    "latitude must be finite and within -90.0..90.0"
                }
                require(longitude.isFinite() && longitude in -180.0..180.0) {
                    "longitude must be finite and within -180.0..180.0"
                }
                altitudeMeters?.let {
                    require(it.isFinite()) { "altitudeMeters must be finite when supplied" }
                }
                accuracyMeters?.let {
                    require(it.isFinite() && it >= 0.0) {
                        "accuracyMeters must be finite and >= 0 when supplied"
                    }
                }
                fixTimestampMillis?.let {
                    require(it >= 0L) { "fixTimestampMillis must be >= 0 when supplied" }
                }
            }

            LocationStatus.UNAVAILABLE -> {
                require(
                    latitude == null &&
                        longitude == null &&
                        altitudeMeters == null &&
                        accuracyMeters == null &&
                        fixTimestampMillis == null,
                ) {
                    "All coordinate, accuracy, altitude, and timestamp fields must be null when status is UNAVAILABLE"
                }
            }
        }
    }

    companion object {
        fun unavailable(): SosLocation = SosLocation(status = LocationStatus.UNAVAILABLE)
    }
}
