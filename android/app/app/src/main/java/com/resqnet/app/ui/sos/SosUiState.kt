package com.resqnet.app.ui.sos

import com.resqnet.app.domain.sos.LocationPermissionStatus
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosSubmissionResult

data class SosUiState(
    val selectedEmergency: String = "",
    val emergencyMessage: String = "",
    val showConfirmation: Boolean = false,
    val sosConfirmed: Boolean = false,
    val preparedDraft: SosDraft? = null,
    val deliveryState: SosDeliveryState = SosDeliveryState.READY,
    val submissionResult: SosSubmissionResult? = null,
    val location: SosLocation = SosLocation.unavailable(),
    val locationPermissionStatus: LocationPermissionStatus = LocationPermissionStatus.UNKNOWN,
    val hasRequestedLocationPermission: Boolean = false,
    val isLocationPermissionPermanentlyDenied: Boolean = false,
    val isFetchingLocation: Boolean = false,
    val availableEmergencies: List<String> = listOf("Medical", "Flood", "Fire", "Other"),
) {
    val isPrepareEnabled: Boolean
        get() = selectedEmergency.isNotBlank()
}
