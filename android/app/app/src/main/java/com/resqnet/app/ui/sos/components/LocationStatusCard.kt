package com.resqnet.app.ui.sos.components

import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.LocationOn
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.draw.clip
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.resqnet.app.domain.sos.LocationPermissionStatus
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.ui.theme.ResqDark
import com.resqnet.app.ui.theme.ResqRed
import java.util.Locale

@Composable
fun LocationStatusCard(
    modifier: Modifier = Modifier,
    location: SosLocation = SosLocation.unavailable(),
    permissionStatus: LocationPermissionStatus = LocationPermissionStatus.UNKNOWN,
    isFetching: Boolean = false,
    isPermanentlyDenied: Boolean = false,
    settingsLaunchFailed: Boolean = false,
    onClick: (() -> Unit)? = null,
    onOpenAppSettings: (() -> Unit)? = null,
) {
    val statusSubtitle = formatLocationStatusSubtitle(
        location = location,
        permissionStatus = permissionStatus,
        isFetching = isFetching,
        isPermanentlyDenied = isPermanentlyDenied,
        settingsLaunchFailed = settingsLaunchFailed,
    )
    val coordinatesText = formatLocationCoordinates(
        location = location,
        permissionStatus = permissionStatus,
    )

    val cardModifier = modifier
        .fillMaxWidth()
        .clip(RoundedCornerShape(14.dp))
        .let { base ->
            if (onClick != null) base.clickable { onClick() } else base
        }

    Card(
        modifier = cardModifier,
        colors = CardDefaults.cardColors(
            containerColor = Color.White
        ),
        shape = RoundedCornerShape(14.dp)
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Row(
                verticalAlignment = Alignment.CenterVertically
            ) {
                Icon(
                    imageVector = Icons.Filled.LocationOn,
                    contentDescription = "Location Status",
                    tint = ResqRed,
                    modifier = Modifier.size(24.dp)
                )

                Spacer(modifier = Modifier.width(12.dp))

                Column {
                    Text(
                        text = "LOCATION STATUS",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.Bold,
                        color = ResqDark
                    )
                    Text(
                        text = statusSubtitle,
                        fontSize = 12.sp,
                        color = Color.Gray
                    )
                    if (coordinatesText != null) {
                        Spacer(modifier = Modifier.height(2.dp))
                        Text(
                            text = coordinatesText,
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            color = ResqDark,
                        )
                    }
                }
            }

            if (shouldShowAppSettingsAction(permissionStatus, isPermanentlyDenied) &&
                onOpenAppSettings != null
            ) {
                Spacer(modifier = Modifier.height(10.dp))
                OutlinedButton(
                    onClick = onOpenAppSettings,
                    modifier = Modifier.fillMaxWidth(),
                    shape = RoundedCornerShape(10.dp),
                ) {
                    Text(
                        text = "Open App Settings",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = ResqRed,
                    )
                }
            }
        }
    }
}

internal fun shouldShowAppSettingsAction(
    permissionStatus: LocationPermissionStatus,
    isPermanentlyDenied: Boolean,
): Boolean = permissionStatus == LocationPermissionStatus.DENIED && isPermanentlyDenied

internal fun formatLocationStatusSubtitle(
    location: SosLocation,
    permissionStatus: LocationPermissionStatus,
    isFetching: Boolean,
    isPermanentlyDenied: Boolean,
    settingsLaunchFailed: Boolean,
): String = when {
    isFetching -> {
        if (permissionStatus == LocationPermissionStatus.GRANTED_COARSE) {
            "Acquiring approximate location..."
        } else {
            "Acquiring location..."
        }
    }
    location.status == LocationStatus.AVAILABLE -> {
        if (permissionStatus == LocationPermissionStatus.GRANTED_COARSE) {
            "Approximate location available (not precise GPS) • Tap to refresh"
        } else {
            "Location available • Tap to refresh"
        }
    }
    permissionStatus == LocationPermissionStatus.DENIED && isPermanentlyDenied -> {
        if (settingsLaunchFailed) {
            "Location unavailable. Unable to open App Settings automatically — enable location in device Settings."
        } else {
            "Location unavailable. Enable location permission in App Settings to attach coordinates."
        }
    }
    permissionStatus == LocationPermissionStatus.DENIED ->
        "Location unavailable (permission denied) • Tap to enable"
    permissionStatus == LocationPermissionStatus.GRANTED_COARSE ->
        "Approximate location unavailable • Tap to retry"
    permissionStatus == LocationPermissionStatus.GRANTED_FINE ->
        "Location unavailable • Tap to retry"
    else -> "Location optional • Tap to attach"
}

internal fun formatLocationCoordinates(
    location: SosLocation,
    permissionStatus: LocationPermissionStatus,
): String? {
    if (location.status != LocationStatus.AVAILABLE) return null
    val lat = location.latitude ?: return null
    val lon = location.longitude ?: return null
    val formattedLat = String.format(Locale.US, "%.5f", lat)
    val formattedLon = String.format(Locale.US, "%.5f", lon)
    return if (permissionStatus == LocationPermissionStatus.GRANTED_COARSE) {
        "Approx. Lat: $formattedLat, Lon: $formattedLon"
    } else {
        "Lat: $formattedLat, Lon: $formattedLon"
    }
}
