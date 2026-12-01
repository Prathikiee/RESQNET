package com.resqnet.app.ui.sos

import org.junit.Assert.*
import org.junit.Test

class SosViewModelTest {

    @Test
    fun initialState_hasNoSelectedEmergency() {
        val viewModel = SosViewModel()
        val state = viewModel.uiState.value

        assertEquals("", state.selectedEmergency)
        assertEquals("", state.emergencyMessage)
        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
        assertFalse(state.isPrepareEnabled)
        assertEquals(listOf("Medical", "Flood", "Fire", "Other"), state.availableEmergencies)
    }

    @Test
    fun onEmergencySelected_updatesSelectedCategory() {
        val viewModel = SosViewModel()

        viewModel.onEmergencySelected("Medical")
        val state = viewModel.uiState.value

        assertEquals("Medical", state.selectedEmergency)
        assertTrue(state.isPrepareEnabled)
    }

    @Test
    fun onEmergencySelected_differentCategory_clearsDescriptionAndResetsConfirmation() {
        val viewModel = SosViewModel()

        viewModel.onEmergencySelected("Medical")
        viewModel.onEmergencyMessageChanged("Injured person needs urgent aid")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()

        viewModel.onEmergencySelected("Fire")
        val state = viewModel.uiState.value

        assertEquals("Fire", state.selectedEmergency)
        assertEquals("", state.emergencyMessage)
        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
    }

    @Test
    fun onEmergencySelected_sameCategory_preservesDescription() {
        val viewModel = SosViewModel()

        viewModel.onEmergencySelected("Flood")
        viewModel.onEmergencyMessageChanged("Water rising on ground floor")
        viewModel.onEmergencySelected("Flood")
        val state = viewModel.uiState.value

        assertEquals("Flood", state.selectedEmergency)
        assertEquals("Water rising on ground floor", state.emergencyMessage)
    }

    @Test
    fun onEmergencyMessageChanged_resetsConfirmation() {
        val viewModel = SosViewModel()

        viewModel.onEmergencySelected("Medical")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()

        viewModel.onEmergencyMessageChanged("Two people injured")
        val state = viewModel.uiState.value

        assertEquals("Two people injured", state.emergencyMessage)
        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
    }

    @Test
    fun onPrepareSos_withoutSelectedCategory_doesNothing() {
        val viewModel = SosViewModel()

        viewModel.onPrepareSos()
        val state = viewModel.uiState.value

        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
    }

    @Test
    fun onPrepareSos_withSelectedCategory_opensConfirmation() {
        val viewModel = SosViewModel()

        viewModel.onEmergencySelected("Fire")
        viewModel.onPrepareSos()
        val state = viewModel.uiState.value

        assertTrue(state.showConfirmation)
        assertFalse(state.sosConfirmed)
    }

    @Test
    fun onConfirmSos_setsSosConfirmedTrue() {
        val viewModel = SosViewModel()

        viewModel.onEmergencySelected("Medical")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()
        val state = viewModel.uiState.value

        assertTrue(state.sosConfirmed)
        assertTrue(state.showConfirmation)
    }

    @Test
    fun onCancelSos_closesConfirmationAndResetsSosConfirmed_preservingDescription() {
        val viewModel = SosViewModel()

        viewModel.onEmergencySelected("Other")
        viewModel.onEmergencyMessageChanged("Need shelter")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()

        viewModel.onCancelSos()
        val state = viewModel.uiState.value

        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
        assertEquals("Other", state.selectedEmergency)
        assertEquals("Need shelter", state.emergencyMessage)
    }
}
