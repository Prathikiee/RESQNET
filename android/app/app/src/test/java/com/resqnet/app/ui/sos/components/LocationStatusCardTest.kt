package com.resqnet.app.ui.sos.components

import com.resqnet.app.domain.sos.LocationPermissionStatus
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosLocation
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test

class LocationStatusCardTest {

    @Test
    fun formatLocationStatusSubtitle_coarseAvailable_clarifiesApproximateNotPreciseGps() {
        val approxLocation = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.97,
            longitude = 77.59,
            accuracyMeters = 200.0,
        )

        val subtitle = formatLocationStatusSubtitle(
            location = approxLocation,
            permissionStatus = LocationPermissionStatus.GRANTED_COARSE,
            isFetching = false,
            isPermanentlyDenied = false,
            settingsLaunchFailed = false,
        )

        assertTrue(subtitle.contains("Approximate location available"))
        assertTrue(subtitle.contains("not precise GPS"))
    }

    @Test
    fun formatLocationStatusSubtitle_deniedAndSettingsGuidance_distinguishesStates() {
        val initialUnknown = formatLocationStatusSubtitle(
            location = SosLocation.unavailable(),
            permissionStatus = LocationPermissionStatus.UNKNOWN,
            isFetching = false,
            isPermanentlyDenied = false,
            settingsLaunchFailed = false,
        )
        assertEquals("Location optional • Tap to attach", initialUnknown)

        val softDenied = formatLocationStatusSubtitle(
            location = SosLocation.unavailable(),
            permissionStatus = LocationPermissionStatus.DENIED,
            isFetching = false,
            isPermanentlyDenied = false,
            settingsLaunchFailed = false,
        )
        assertEquals("Location unavailable (permission denied) • Tap to enable", softDenied)

        val permanentDenied = formatLocationStatusSubtitle(
            location = SosLocation.unavailable(),
            permissionStatus = LocationPermissionStatus.DENIED,
            isFetching = false,
            isPermanentlyDenied = true,
            settingsLaunchFailed = false,
        )
        assertTrue(permanentDenied.contains("App Settings"))

        val settingsFallback = formatLocationStatusSubtitle(
            location = SosLocation.unavailable(),
            permissionStatus = LocationPermissionStatus.DENIED,
            isFetching = false,
            isPermanentlyDenied = true,
            settingsLaunchFailed = true,
        )
        assertTrue(settingsFallback.contains("Unable to open App Settings"))
    }

    @Test
    fun shouldShowAppSettingsAction_trueOnlyWhenDeniedAndPermanentlyDenied() {
        assertFalse(shouldShowAppSettingsAction(LocationPermissionStatus.UNKNOWN, isPermanentlyDenied = true))
        assertFalse(shouldShowAppSettingsAction(LocationPermissionStatus.DENIED, isPermanentlyDenied = false))
        assertFalse(shouldShowAppSettingsAction(LocationPermissionStatus.GRANTED_FINE, isPermanentlyDenied = true))
        assertTrue(shouldShowAppSettingsAction(LocationPermissionStatus.DENIED, isPermanentlyDenied = true))
    }

    @Test
    fun formatLocationCoordinates_formatsFineAndCoarseAndReturnsNullWhenUnavailable() {
        assertNull(
            formatLocationCoordinates(
                location = SosLocation.unavailable(),
                permissionStatus = LocationPermissionStatus.GRANTED_FINE,
            ),
        )

        val fineFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
        )
        assertEquals(
            "Lat: 12.97160, Lon: 77.59460",
            formatLocationCoordinates(fineFix, LocationPermissionStatus.GRANTED_FINE),
        )

        val coarseFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.97,
            longitude = 77.59,
            accuracyMeters = 200.0,
        )
        assertEquals(
            "Approx. Lat: 12.97000, Lon: 77.59000",
            formatLocationCoordinates(coarseFix, LocationPermissionStatus.GRANTED_COARSE),
        )
    }
}
