package com.resqnet.app.ui.sos

import com.resqnet.app.domain.sos.SosDraft

data class SosUiState(
    val selectedEmergency: String = "",
    val emergencyMessage: String = "",
    val showConfirmation: Boolean = false,
    val sosConfirmed: Boolean = false,
    val preparedDraft: SosDraft? = null,
    val availableEmergencies: List<String> = listOf("Medical", "Flood", "Fire", "Other"),
) {
    val isPrepareEnabled: Boolean
        get() = selectedEmergency.isNotBlank()
}
