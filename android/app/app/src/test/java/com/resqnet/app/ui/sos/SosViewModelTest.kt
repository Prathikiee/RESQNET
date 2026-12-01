package com.resqnet.app.ui.sos

import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDraftFactory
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
        assertNull(state.preparedDraft)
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
        assertNull(state.preparedDraft)
    }

    @Test
    fun onEmergencySelected_differentCategory_clearsDescriptionAndResetsConfirmation() {
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085339000L },
                messageIdProvider = { "draft-1" },
            ),
        )

        viewModel.onEmergencySelected("Medical")
        viewModel.onEmergencyMessageChanged("Injured person needs urgent aid")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()
        assertNotNull(viewModel.uiState.value.preparedDraft)

        viewModel.onEmergencySelected("Fire")
        val state = viewModel.uiState.value

        assertEquals("Fire", state.selectedEmergency)
        assertEquals("", state.emergencyMessage)
        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
        assertNull(state.preparedDraft)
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
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085339000L },
                messageIdProvider = { "draft-2" },
            ),
        )

        viewModel.onEmergencySelected("Medical")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()
        assertNotNull(viewModel.uiState.value.preparedDraft)

        viewModel.onEmergencyMessageChanged("Two people injured")
        val state = viewModel.uiState.value

        assertEquals("Two people injured", state.emergencyMessage)
        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
        assertNull(state.preparedDraft)
    }

    @Test
    fun onPrepareSos_withoutSelectedCategory_doesNothing() {
        val viewModel = SosViewModel()

        viewModel.onPrepareSos()
        val state = viewModel.uiState.value

        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
        assertNull(state.preparedDraft)
    }

    @Test
    fun onPrepareSos_withSelectedCategory_opensConfirmation() {
        val viewModel = SosViewModel()

        viewModel.onEmergencySelected("Fire")
        viewModel.onPrepareSos()
        val state = viewModel.uiState.value

        assertTrue(state.showConfirmation)
        assertFalse(state.sosConfirmed)
        assertNull(state.preparedDraft)
    }

    @Test
    fun onConfirmSos_setsSosConfirmedTrue_andCreatesPreparedDraft() {
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085339000L },
                messageIdProvider = { "sos-uuid-001" },
            ),
        )

        viewModel.onEmergencySelected("Medical")
        viewModel.onEmergencyMessageChanged("  Urgent medical help  ")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()
        val state = viewModel.uiState.value

        assertTrue(state.sosConfirmed)
        assertTrue(state.showConfirmation)
        val draft = state.preparedDraft
        assertNotNull(draft)
        assertEquals("sos-uuid-001", draft!!.messageId)
        assertEquals(EmergencyCategory.MEDICAL, draft.category)
        assertEquals("Urgent medical help", draft.description)
        assertEquals(1793085339000L, draft.creationTimeMillis)
        assertEquals(LocationStatus.UNAVAILABLE, draft.location.status)
        assertNull(draft.batteryLevelPercent)
    }

    @Test
    fun onConfirmSos_withUnmappedOrEmptyCategory_doesNotConfirmOrCreateDraft() {
        val viewModel = SosViewModel()

        viewModel.onConfirmSos()
        val state = viewModel.uiState.value

        assertFalse(state.sosConfirmed)
        assertNull(state.preparedDraft)
    }

    @Test
    fun onConfirmSos_withoutPrepare_doesNothing() {
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085339000L },
                messageIdProvider = { "unused-id" },
            ),
        )

        viewModel.onEmergencySelected("Medical")
        viewModel.onEmergencyMessageChanged("Needs urgent help")
        viewModel.onConfirmSos()
        val state = viewModel.uiState.value

        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
        assertNull(state.preparedDraft)
    }

    @Test
    fun onConfirmSos_repeatedCalls_preservesOriginalPreparedDraft() {
        var nextId = 1
        var nextTime = 1000L
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { nextTime++ },
                messageIdProvider = { "draft-${nextId++}" },
            ),
        )

        viewModel.onEmergencySelected("Fire")
        viewModel.onEmergencyMessageChanged("Kitchen fire")
        viewModel.onPrepareSos()

        viewModel.onConfirmSos()
        val firstState = viewModel.uiState.value
        val firstDraft = firstState.preparedDraft
        assertNotNull(firstDraft)
        assertEquals("draft-1", firstDraft!!.messageId)
        assertEquals(1000L, firstDraft.creationTimeMillis)

        viewModel.onConfirmSos()
        val secondState = viewModel.uiState.value

        assertEquals(firstState, secondState)
        assertEquals(firstDraft, secondState.preparedDraft)
        assertEquals(2, nextId)
        assertEquals(1001L, nextTime)
    }

    @Test
    fun onConfirmSos_withInvalidCategory_doesNotCreateDraft() {
        val viewModel = SosViewModel()

        viewModel.onEmergencySelected("InvalidCategory")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()
        val state = viewModel.uiState.value

        assertTrue(state.showConfirmation)
        assertFalse(state.sosConfirmed)
        assertNull(state.preparedDraft)
    }

    @Test
    fun onCancelSos_closesConfirmationAndResetsSosConfirmed_preservingDescription() {
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085339000L },
                messageIdProvider = { "draft-3" },
            ),
        )

        viewModel.onEmergencySelected("Other")
        viewModel.onEmergencyMessageChanged("Need shelter")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()
        assertNotNull(viewModel.uiState.value.preparedDraft)

        viewModel.onCancelSos()
        val state = viewModel.uiState.value

        assertFalse(state.showConfirmation)
        assertFalse(state.sosConfirmed)
        assertNull(state.preparedDraft)
        assertEquals("Other", state.selectedEmergency)
        assertEquals("Need shelter", state.emergencyMessage)
    }
}
