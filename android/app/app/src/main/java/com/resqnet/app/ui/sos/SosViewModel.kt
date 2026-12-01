package com.resqnet.app.ui.sos

import androidx.lifecycle.ViewModel
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.SosDraftFactory
import com.resqnet.app.domain.sos.SosLocation
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

class SosViewModel(
    private val draftFactory: SosDraftFactory,
) : ViewModel() {

    constructor() : this(SosDraftFactory())

    private val _uiState = MutableStateFlow(SosUiState())
    val uiState: StateFlow<SosUiState> = _uiState.asStateFlow()

    fun onEmergencySelected(category: String) {
        _uiState.update { currentState ->
            if (currentState.selectedEmergency != category) {
                currentState.copy(
                    selectedEmergency = category,
                    emergencyMessage = "",
                    showConfirmation = false,
                    sosConfirmed = false,
                    preparedDraft = null,
                )
            } else {
                currentState
            }
        }
    }

    fun onEmergencyMessageChanged(message: String) {
        _uiState.update { currentState ->
            currentState.copy(
                emergencyMessage = message,
                showConfirmation = false,
                sosConfirmed = false,
                preparedDraft = null,
            )
        }
    }

    fun onPrepareSos() {
        _uiState.update { currentState ->
            if (currentState.isPrepareEnabled) {
                currentState.copy(
                    showConfirmation = true,
                    sosConfirmed = false,
                    preparedDraft = null,
                )
            } else {
                currentState
            }
        }
    }

    fun onConfirmSos() {
        _uiState.update { currentState ->
            if (!currentState.showConfirmation || currentState.sosConfirmed) {
                return@update currentState
            }

            val category = EmergencyCategory.fromLabel(currentState.selectedEmergency)
                ?: return@update currentState

            val draft = draftFactory.create(
                category = category,
                description = currentState.emergencyMessage,
                location = SosLocation.unavailable(),
                batteryLevelPercent = null,
            )

            currentState.copy(
                sosConfirmed = true,
                preparedDraft = draft,
            )
        }
    }

    fun onCancelSos() {
        _uiState.update { currentState ->
            currentState.copy(
                showConfirmation = false,
                sosConfirmed = false,
                preparedDraft = null,
            )
        }
    }
}
