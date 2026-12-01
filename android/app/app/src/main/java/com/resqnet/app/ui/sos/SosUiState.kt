package com.resqnet.app.ui.sos

data class SosUiState(
    val selectedEmergency: String = "",
    val emergencyMessage: String = "",
    val showConfirmation: Boolean = false,
    val sosConfirmed: Boolean = false,
    val availableEmergencies: List<String> = listOf("Medical", "Flood", "Fire", "Other"),
) {
    val isPrepareEnabled: Boolean
        get() = selectedEmergency.isNotBlank()
}
