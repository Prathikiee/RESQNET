package com.resqnet.app.ui.sos

import androidx.lifecycle.ViewModel
import androidx.lifecycle.viewModelScope
import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocalOnlySosSubmissionGateway
import com.resqnet.app.domain.sos.LocationPermissionStatus
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosDraftFactory
import com.resqnet.app.domain.sos.SosGatewayAcknowledgement
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosLocationProvider
import com.resqnet.app.domain.sos.SosSubmissionGateway
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.domain.sos.UnavailableSosLocationProvider
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Job
import kotlinx.coroutines.flow.Flow
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.StateFlow
import kotlinx.coroutines.flow.asStateFlow
import kotlinx.coroutines.flow.update
import kotlinx.coroutines.launch

data class SosDeliveryUpdate(
    val deliveryState: SosDeliveryState,
    val acknowledgement: SosGatewayAcknowledgement? = null,
)

class SosViewModel(
    private val draftFactory: SosDraftFactory,
    private val locationProvider: SosLocationProvider = UnavailableSosLocationProvider(),
    coroutineScope: CoroutineScope? = null,
    private val locationDebugLogger: (String) -> Unit = {},
    private val submissionGateway: SosSubmissionGateway = LocalOnlySosSubmissionGateway(),
    private val batteryLevelProvider: () -> Int? = { null },
    private val deliveryStatusObserver: ((String) -> Flow<SosDeliveryUpdate?>)? = null,
) : ViewModel() {

    constructor() : this(
        draftFactory = SosDraftFactory(),
        locationProvider = UnavailableSosLocationProvider(),
        coroutineScope = null,
        locationDebugLogger = {},
        submissionGateway = LocalOnlySosSubmissionGateway(),
        batteryLevelProvider = { null },
        deliveryStatusObserver = null,
    )

    private val scope: CoroutineScope = coroutineScope ?: viewModelScope
    private val confirmationLock = Any()
    private var locationFetchJob: Job? = null
    private var locationRequestId: Long = 0L
    private var submissionJob: Job? = null
    private var deliveryObserverJob: Job? = null
    private var submissionRequestId: Long = 0L
    private var submittedDraftMessageId: String? = null

    private val _uiState = MutableStateFlow(SosUiState())
    val uiState: StateFlow<SosUiState> = _uiState.asStateFlow()

    fun onLocationPermissionRequested() {
        _uiState.update { currentState ->
            currentState.copy(hasRequestedLocationPermission = true)
        }
    }

    fun onLocationPermissionResult(
        fineGranted: Boolean,
        coarseGranted: Boolean,
        shouldShowRationale: Boolean = true,
    ) {
        val permissionStatus = when {
            fineGranted -> LocationPermissionStatus.GRANTED_FINE
            coarseGranted -> LocationPermissionStatus.GRANTED_COARSE
            else -> LocationPermissionStatus.DENIED
        }

        if (!permissionStatus.isGranted) {
            locationRequestId++
            locationFetchJob?.cancel()
            locationFetchJob = null
            _uiState.update { currentState ->
                val permanentlyDenied =
                    currentState.hasRequestedLocationPermission && !shouldShowRationale
                currentState.copy(
                    locationPermissionStatus = permissionStatus,
                    isLocationPermissionPermanentlyDenied = permanentlyDenied,
                    location = SosLocation.unavailable(),
                    isFetchingLocation = false,
                )
            }
            return
        }

        _uiState.update { currentState ->
            val resetPreviousFineFix =
                currentState.locationPermissionStatus == LocationPermissionStatus.GRANTED_FINE &&
                    permissionStatus == LocationPermissionStatus.GRANTED_COARSE
            currentState.copy(
                locationPermissionStatus = permissionStatus,
                isLocationPermissionPermanentlyDenied = false,
                location = if (resetPreviousFineFix) {
                    SosLocation.unavailable()
                } else {
                    currentState.location
                },
            )
        }
        refreshLocation()
    }

    fun syncLocationPermissionOnResume(
        fineGranted: Boolean,
        coarseGranted: Boolean,
        shouldShowRationale: Boolean = false,
    ) {
        val observedGrantedStatus = when {
            fineGranted -> LocationPermissionStatus.GRANTED_FINE
            coarseGranted -> LocationPermissionStatus.GRANTED_COARSE
            else -> null
        }

        if (observedGrantedStatus != null) {
            var shouldRefresh = false
            _uiState.update { currentState ->
                val previousStatus = currentState.locationPermissionStatus
                if (previousStatus == observedGrantedStatus) {
                    shouldRefresh = false
                    if (currentState.isLocationPermissionPermanentlyDenied) {
                        currentState.copy(isLocationPermissionPermanentlyDenied = false)
                    } else {
                        currentState
                    }
                } else {
                    shouldRefresh = true
                    val resetPreviousFineFix =
                        previousStatus == LocationPermissionStatus.GRANTED_FINE
                    currentState.copy(
                        locationPermissionStatus = observedGrantedStatus,
                        isLocationPermissionPermanentlyDenied = false,
                        location = if (resetPreviousFineFix) {
                            SosLocation.unavailable()
                        } else {
                            currentState.location
                        },
                    )
                }
            }
            if (shouldRefresh) {
                refreshLocation()
            }
            return
        }

        if (_uiState.value.locationPermissionStatus.isGranted) {
            locationRequestId++
            locationFetchJob?.cancel()
            locationFetchJob = null
        }

        _uiState.update { currentState ->
            val previousStatus = currentState.locationPermissionStatus
            when {
                previousStatus == LocationPermissionStatus.UNKNOWN &&
                    !currentState.hasRequestedLocationPermission -> currentState

                previousStatus.isGranted -> {
                    val permanentlyDenied =
                        currentState.hasRequestedLocationPermission && !shouldShowRationale
                    currentState.copy(
                        locationPermissionStatus = LocationPermissionStatus.DENIED,
                        isLocationPermissionPermanentlyDenied = permanentlyDenied,
                        location = SosLocation.unavailable(),
                        isFetchingLocation = false,
                    )
                }

                else -> {
                    val permanentlyDenied = when {
                        shouldShowRationale -> false
                        currentState.hasRequestedLocationPermission -> true
                        else -> currentState.isLocationPermissionPermanentlyDenied
                    }
                    currentState.copy(
                        locationPermissionStatus = LocationPermissionStatus.DENIED,
                        isLocationPermissionPermanentlyDenied = permanentlyDenied,
                        location = SosLocation.unavailable(),
                        isFetchingLocation = false,
                    )
                }
            }
        }
    }

    fun refreshLocation() {
        if (!_uiState.value.locationPermissionStatus.isGranted) {
            locationDebugLogger("SosViewModel.refreshLocation skipped: permission=${_uiState.value.locationPermissionStatus}")
            return
        }

        val requestId = ++locationRequestId
        locationFetchJob?.cancel()
        _uiState.update { it.copy(isFetchingLocation = true) }
        locationDebugLogger("SosViewModel.refreshLocation started: requestId=$requestId, permission=${_uiState.value.locationPermissionStatus}")

        locationFetchJob = scope.launch {
            try {
                val fetchedLocation = locationProvider.fetchCurrentLocation()
                _uiState.update { currentState ->
                    if (requestId != locationRequestId ||
                        !currentState.locationPermissionStatus.isGranted
                    ) {
                        locationDebugLogger(
                            "SosViewModel.refreshLocation ignored stale/revoked result: requestId=$requestId, activeRequestId=$locationRequestId, permission=${currentState.locationPermissionStatus}",
                        )
                        return@update currentState
                    }
                    val updatedLocation = if (fetchedLocation.status == LocationStatus.AVAILABLE) {
                        fetchedLocation
                    } else {
                        currentState.location
                    }
                    val nextState = currentState.copy(
                        location = updatedLocation,
                        isFetchingLocation = false,
                    )
                    locationDebugLogger(
                        "SosViewModel.refreshLocation state updated: requestId=$requestId, fetchedStatus=${fetchedLocation.status}, appliedNewFix=${fetchedLocation.status == LocationStatus.AVAILABLE}, uiStatus=${nextState.location.status}, hasCoordinates=${nextState.location.latitude != null && nextState.location.longitude != null}",
                    )
                    nextState
                }
            } catch (e: CancellationException) {
                locationDebugLogger("SosViewModel.refreshLocation cancelled: requestId=$requestId")
                _uiState.update { currentState ->
                    if (requestId == locationRequestId) {
                        currentState.copy(isFetchingLocation = false)
                    } else {
                        currentState
                    }
                }
                throw e
            } catch (e: Exception) {
                locationDebugLogger("SosViewModel.refreshLocation failed: requestId=$requestId, error=${e.javaClass.simpleName}")
                _uiState.update { currentState ->
                    if (requestId != locationRequestId ||
                        !currentState.locationPermissionStatus.isGranted
                    ) {
                        return@update currentState
                    }
                    currentState.copy(isFetchingLocation = false)
                }
            }
        }
    }

    fun onEmergencySelected(category: String) {
        if (_uiState.value.selectedEmergency != category) {
            cancelPendingSubmission()
        }
        _uiState.update { currentState ->
            if (currentState.selectedEmergency != category) {
                currentState.copy(
                    selectedEmergency = category,
                    emergencyMessage = "",
                    showConfirmation = false,
                    sosConfirmed = false,
                    preparedDraft = null,
                    deliveryState = SosDeliveryState.READY,
                    submissionResult = null,
                )
            } else {
                currentState
            }
        }
    }

    fun onEmergencyMessageChanged(message: String) {
        cancelPendingSubmission()
        _uiState.update { currentState ->
            currentState.copy(
                emergencyMessage = message,
                showConfirmation = false,
                sosConfirmed = false,
                preparedDraft = null,
                deliveryState = SosDeliveryState.READY,
                submissionResult = null,
            )
        }
    }

    fun onPrepareSos() {
        if (_uiState.value.isPrepareEnabled) {
            cancelPendingSubmission()
        }
        _uiState.update { currentState ->
            if (currentState.isPrepareEnabled) {
                currentState.copy(
                    showConfirmation = true,
                    sosConfirmed = false,
                    preparedDraft = null,
                    deliveryState = SosDeliveryState.READY,
                    submissionResult = null,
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
                location = currentState.location,
                batteryLevelPercent = batteryLevelProvider()?.coerceIn(0, 100),
            )

            currentState.copy(
                sosConfirmed = true,
                preparedDraft = draft,
                deliveryState = SosDeliveryState.PREPARING_SOS,
                submissionResult = null,
            )
        }
    }

    /**
     * Atomically confirms the prepared emergency and submits it once to [submissionGateway].
     * Returns `true` only if this call performed the single confirmation and launched submission;
     * repeated taps, concurrent calls, or UI recompositions return `false` without submitting again.
     */
    fun confirmAndSubmitSos(): Boolean {
        val draftToSubmit = synchronized(confirmationLock) {
            val current = _uiState.value
            if (!current.showConfirmation || current.sosConfirmed) {
                return false
            }
            onConfirmSos()
            val confirmed = _uiState.value
            val draft = confirmed.preparedDraft
            if (!confirmed.sosConfirmed || draft == null || submittedDraftMessageId == draft.messageId) {
                return false
            }
            submittedDraftMessageId = draft.messageId
            draft
        }
        launchSubmission(draftToSubmit)
        return true
    }

    fun submitConfirmedSos() {
        val draft = synchronized(confirmationLock) {
            val currentState = _uiState.value
            val prepared = currentState.preparedDraft
            if (!currentState.sosConfirmed || prepared == null) {
                return
            }
            submittedDraftMessageId = prepared.messageId
            prepared
        }
        launchSubmission(draft)
    }

    private fun launchSubmission(draft: SosDraft) {
        val requestId = ++submissionRequestId
        submissionJob?.cancel()
        deliveryObserverJob?.cancel()
        deliveryObserverJob = null
        submissionJob = scope.launch {
            try {
                val result = submissionGateway.submit(draft)
                _uiState.update { state ->
                    if (requestId != submissionRequestId ||
                        !state.sosConfirmed ||
                        state.preparedDraft?.messageId != draft.messageId
                    ) {
                        return@update state
                    }
                    state.copy(
                        deliveryState = result.deliveryState,
                        submissionResult = result,
                    )
                }
                val isTrackable = result is SosSubmissionResult.QueuedOffline ||
                    result is SosSubmissionResult.GatewayAcknowledged
                if (isTrackable && deliveryStatusObserver != null) {
                    observeLiveDeliveryProgression(requestId, draft.messageId)
                }
            } catch (e: CancellationException) {
                throw e
            } catch (_: Exception) {
                _uiState.update { state ->
                    if (requestId != submissionRequestId ||
                        !state.sosConfirmed ||
                        state.preparedDraft?.messageId != draft.messageId
                    ) {
                        return@update state
                    }
                    val failure = SosSubmissionResult.Failed(
                        messageId = draft.messageId,
                        deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                        isRetryable = true,
                    )
                    state.copy(
                        deliveryState = failure.deliveryState,
                        submissionResult = failure,
                    )
                }
            }
        }
    }

    private fun observeLiveDeliveryProgression(requestId: Long, messageId: String) {
        val observer = deliveryStatusObserver ?: return
        deliveryObserverJob?.cancel()
        deliveryObserverJob = scope.launch {
            observer(messageId).collect { update ->
                if (update == null || requestId != submissionRequestId) return@collect
                var isTerminal = false
                _uiState.update { state ->
                    if (requestId != submissionRequestId ||
                        !state.sosConfirmed ||
                        state.preparedDraft?.messageId != messageId
                    ) {
                        return@update state
                    }
                    val nextResult: SosSubmissionResult? = when (update.deliveryState) {
                        SosDeliveryState.DELIVERED_TO_DASHBOARD -> {
                            isTerminal = true
                            val ack = update.acknowledgement
                            if (ack != null) {
                                SosSubmissionResult.GatewayAcknowledged(
                                    messageId = messageId,
                                    deliveryState = SosDeliveryState.DELIVERED_TO_DASHBOARD,
                                    acknowledgement = ack,
                                )
                            } else {
                                state.submissionResult
                            }
                        }

                        SosDeliveryState.RECEIVED_BY_GATEWAY -> SosSubmissionResult.GatewayAcknowledged(
                            messageId = messageId,
                            deliveryState = SosDeliveryState.RECEIVED_BY_GATEWAY,
                            acknowledgement = update.acknowledgement,
                        )

                        SosDeliveryState.EXPIRED -> {
                            isTerminal = true
                            SosSubmissionResult.Failed(
                                messageId = messageId,
                                deliveryState = SosDeliveryState.EXPIRED,
                                isRetryable = false,
                            )
                        }

                        SosDeliveryState.REJECTED_OR_FAILED -> {
                            isTerminal = true
                            SosSubmissionResult.Failed(
                                messageId = messageId,
                                deliveryState = SosDeliveryState.REJECTED_OR_FAILED,
                                isRetryable = false,
                            )
                        }

                        else -> state.submissionResult
                    }
                    state.copy(
                        deliveryState = update.deliveryState,
                        submissionResult = nextResult,
                    )
                }
                if (isTerminal) {
                    deliveryObserverJob?.cancel()
                }
            }
        }
    }

    fun onCancelSos() {
        cancelPendingSubmission()
        _uiState.update { currentState ->
            currentState.copy(
                showConfirmation = false,
                sosConfirmed = false,
                preparedDraft = null,
                deliveryState = SosDeliveryState.READY,
                submissionResult = null,
            )
        }
    }

    private fun cancelPendingSubmission() {
        synchronized(confirmationLock) {
            submittedDraftMessageId = null
        }
        submissionRequestId++
        submissionJob?.cancel()
        submissionJob = null
        deliveryObserverJob?.cancel()
        deliveryObserverJob = null
    }
}
