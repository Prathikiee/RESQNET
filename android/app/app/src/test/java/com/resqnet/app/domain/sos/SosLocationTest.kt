package com.resqnet.app.domain.sos

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Test

class SosLocationTest {

    @Test
    fun defaultLocation_isValidAndUnavailable() {
        val location = SosLocation()

        assertEquals(LocationStatus.UNAVAILABLE, location.status)
        assertNull(location.latitude)
        assertNull(location.longitude)
        assertNull(location.altitudeMeters)
        assertNull(location.accuracyMeters)
        assertNull(location.fixTimestampMillis)
    }

    @Test
    fun factoryUnavailableLocation_isValid() {
        val location = SosLocation.unavailable()

        assertEquals(LocationStatus.UNAVAILABLE, location.status)
        assertNull(location.latitude)
        assertNull(location.longitude)
        assertNull(location.altitudeMeters)
        assertNull(location.accuracyMeters)
        assertNull(location.fixTimestampMillis)
    }

    @Test
    fun availableLocation_withValidCoordinates_isAccepted() {
        val location = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.97,
            longitude = 77.59,
            altitudeMeters = 920.0,
            accuracyMeters = 5.0,
            fixTimestampMillis = 1793085339000L,
        )

        assertEquals(LocationStatus.AVAILABLE, location.status)
        assertEquals(12.97, location.latitude!!, 0.0)
        assertEquals(77.59, location.longitude!!, 0.0)
        assertEquals(920.0, location.altitudeMeters!!, 0.0)
        assertEquals(5.0, location.accuracyMeters!!, 0.0)
        assertEquals(1793085339000L, location.fixTimestampMillis)

        // Boundary values
        val minBounds = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = -90.0,
            longitude = -180.0,
            accuracyMeters = 0.0,
            fixTimestampMillis = 0L,
        )
        assertEquals(-90.0, minBounds.latitude!!, 0.0)
        assertEquals(-180.0, minBounds.longitude!!, 0.0)

        val maxBounds = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 90.0,
            longitude = 180.0,
        )
        assertEquals(90.0, maxBounds.latitude!!, 0.0)
        assertEquals(180.0, maxBounds.longitude!!, 0.0)
    }

    @Test
    fun availableLocation_missingLatitude_isRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = null,
                longitude = 77.59,
            )
        }
    }

    @Test
    fun availableLocation_missingLongitude_isRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.97,
                longitude = null,
            )
        }
    }

    @Test
    fun availableLocation_outOfRangeCoordinates_areRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = -90.001, longitude = 0.0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = 90.001, longitude = 0.0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = 0.0, longitude = -180.001)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = 0.0, longitude = 180.001)
        }
    }

    @Test
    fun availableLocation_nanAndInfiniteCoordinates_areRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = Double.NaN, longitude = 0.0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = Double.POSITIVE_INFINITY, longitude = 0.0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = Double.NEGATIVE_INFINITY, longitude = 0.0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = 0.0, longitude = Double.NaN)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = 0.0, longitude = Double.POSITIVE_INFINITY)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.AVAILABLE, latitude = 0.0, longitude = Double.NEGATIVE_INFINITY)
        }
    }

    @Test
    fun availableLocation_invalidOptionalFields_areRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.97,
                longitude = 77.59,
                accuracyMeters = -1.0,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.97,
                longitude = 77.59,
                accuracyMeters = Double.NaN,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.97,
                longitude = 77.59,
                accuracyMeters = Double.POSITIVE_INFINITY,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.97,
                longitude = 77.59,
                altitudeMeters = Double.NaN,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.97,
                longitude = 77.59,
                altitudeMeters = Double.NEGATIVE_INFINITY,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.97,
                longitude = 77.59,
                fixTimestampMillis = -1L,
            )
        }
    }

    @Test
    fun unavailableLocation_withPopulatedFields_isRejected() {
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.UNAVAILABLE, latitude = 12.97)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.UNAVAILABLE, longitude = 77.59)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.UNAVAILABLE, altitudeMeters = 100.0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.UNAVAILABLE, accuracyMeters = 5.0)
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosLocation(status = LocationStatus.UNAVAILABLE, fixTimestampMillis = 1000L)
        }
    }
}
