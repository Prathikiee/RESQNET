package com.resqnet.app.ui.sos

import androidx.lifecycle.ViewModel
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update

class SosViewModel : ViewModel() {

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
            )
        }
    }

    fun onPrepareSos() {
        _uiState.update { currentState ->
            if (currentState.isPrepareEnabled) {
                currentState.copy(
                    showConfirmation = true,
                    sosConfirmed = false,
                )
            } else {
                currentState
            }
        }
    }

    fun onConfirmSos() {
        _uiState.update { currentState ->
            currentState.copy(sosConfirmed = true)
        }
    }

    fun onCancelSos() {
        _uiState.update { currentState ->
            currentState.copy(
                showConfirmation = false,
                sosConfirmed = false,
            )
        }
    }
}
