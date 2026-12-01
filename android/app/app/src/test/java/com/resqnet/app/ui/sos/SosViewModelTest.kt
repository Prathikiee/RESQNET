package com.resqnet.app.ui.sos

import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationPermissionStatus
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDraftFactory
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosLocationProvider
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.CompletableDeferred
import kotlinx.coroutines.CoroutineDispatcher
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.NonCancellable
import kotlinx.coroutines.Runnable
import kotlinx.coroutines.SupervisorJob
import kotlinx.coroutines.withContext
import org.junit.Assert.*
import org.junit.Test
import kotlin.coroutines.CoroutineContext

class SosViewModelTest {

    private class QueuedTestDispatcher : CoroutineDispatcher() {
        private val queue = ArrayDeque<Runnable>()

        override fun dispatch(context: CoroutineContext, block: Runnable) {
            queue.addLast(block)
        }

        fun runAll() {
            while (queue.isNotEmpty()) {
                queue.removeFirst().run()
            }
        }
    }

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

    @Test
    fun onLocationPermissionResult_fineGranted_fetchesAvailableLocationAndAttachesToDraft() {
        val expectedLocation = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
            altitudeMeters = 920.0,
            accuracyMeters = 4.5,
            fixTimestampMillis = 1793085339000L,
        )
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation =
                expectedLocation
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085340000L },
                messageIdProvider = { "loc-draft-1" },
            ),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)

        val stateAfterLocation = viewModel.uiState.value
        assertEquals(LocationPermissionStatus.GRANTED_FINE, stateAfterLocation.locationPermissionStatus)
        assertFalse(stateAfterLocation.isFetchingLocation)
        assertEquals(expectedLocation, stateAfterLocation.location)

        viewModel.onEmergencySelected("Medical")
        viewModel.onEmergencyMessageChanged("Need ambulance")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()

        val confirmedState = viewModel.uiState.value
        assertTrue(confirmedState.sosConfirmed)
        assertEquals(expectedLocation, confirmedState.preparedDraft!!.location)
    }

    @Test
    fun onLocationPermissionResult_coarseOnly_setsApproximateStatusAndFetchesLocation() {
        val approxLocation = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.97,
            longitude = 77.59,
            accuracyMeters = 150.0,
        )
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation =
                approxLocation
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = false, coarseGranted = true)

        val state = viewModel.uiState.value
        assertEquals(LocationPermissionStatus.GRANTED_COARSE, state.locationPermissionStatus)
        assertEquals(approxLocation, state.location)
        assertFalse(state.isFetchingLocation)
    }

    @Test
    fun onLocationPermissionResult_denied_doesNotFetchAndAllowsSosConfirmationWithUnavailableLocation() {
        var fetchCalls = 0
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation {
                fetchCalls++
                return SosLocation(
                    status = LocationStatus.AVAILABLE,
                    latitude = 12.97,
                    longitude = 77.59,
                )
            }
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085340000L },
                messageIdProvider = { "denied-draft-1" },
            ),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = false, coarseGranted = false)

        val stateAfterDeny = viewModel.uiState.value
        assertEquals(0, fetchCalls)
        assertEquals(LocationPermissionStatus.DENIED, stateAfterDeny.locationPermissionStatus)
        assertEquals(LocationStatus.UNAVAILABLE, stateAfterDeny.location.status)
        assertFalse(stateAfterDeny.isFetchingLocation)

        viewModel.onEmergencySelected("Fire")
        assertTrue(viewModel.uiState.value.isPrepareEnabled)
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()

        val confirmedState = viewModel.uiState.value
        assertTrue(confirmedState.sosConfirmed)
        assertNotNull(confirmedState.preparedDraft)
        assertEquals(LocationStatus.UNAVAILABLE, confirmedState.preparedDraft!!.location.status)
    }

    @Test
    fun refreshLocation_whenNoPreviousFixAndProviderReturnsUnavailable_retainsUnavailableAndAllowsSos() {
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation =
                SosLocation.unavailable()
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085340000L },
                messageIdProvider = { "unavail-draft-1" },
            ),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        assertEquals(LocationStatus.UNAVAILABLE, viewModel.uiState.value.location.status)

        viewModel.onEmergencySelected("Flood")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()

        val confirmedState = viewModel.uiState.value
        assertTrue(confirmedState.sosConfirmed)
        assertEquals(LocationStatus.UNAVAILABLE, confirmedState.preparedDraft!!.location.status)
    }

    @Test
    fun refreshLocation_whenNoPreviousFixAndProviderThrowsException_retainsUnavailable() {
        val failingProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation {
                throw IllegalStateException("Location service error")
            }
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = failingProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)

        val state = viewModel.uiState.value
        assertFalse(state.isFetchingLocation)
        assertEquals(LocationStatus.UNAVAILABLE, state.location.status)
    }

    @Test
    fun refreshLocation_repeatedCalls_cancelsPreviousRequestAndUsesLatestFix() {
        val firstRequest = CompletableDeferred<SosLocation>()
        val secondRequest = CompletableDeferred<SosLocation>()
        var callCount = 0
        var cancelledCount = 0

        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation {
                val index = ++callCount
                return try {
                    if (index == 1) firstRequest.await() else secondRequest.await()
                } catch (e: CancellationException) {
                    cancelledCount++
                    throw e
                }
            }
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        assertTrue(viewModel.uiState.value.isFetchingLocation)
        assertEquals(1, callCount)

        viewModel.refreshLocation()
        assertEquals(2, callCount)
        assertEquals(1, cancelledCount)
        assertTrue(viewModel.uiState.value.isFetchingLocation)

        val latestLocation = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 13.0827,
            longitude = 80.2707,
        )
        secondRequest.complete(latestLocation)

        val finalState = viewModel.uiState.value
        assertFalse(finalState.isFetchingLocation)
        assertEquals(latestLocation, finalState.location)
    }

    @Test
    fun refreshLocation_overlappingRequestsOnQueuedDispatcher_keepsIsFetchingTrueAndNewerWins() {
        val dispatcher = QueuedTestDispatcher()
        val firstRequest = CompletableDeferred<SosLocation>()
        val secondRequest = CompletableDeferred<SosLocation>()
        var callCount = 0

        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation {
                return if (++callCount == 1) firstRequest.await() else secondRequest.await()
            }
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + dispatcher),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        dispatcher.runAll()
        assertTrue(viewModel.uiState.value.isFetchingLocation)
        assertEquals(1, callCount)

        viewModel.refreshLocation()
        // Run queued cancellation of job 1 and launch of job 2
        dispatcher.runAll()
        assertEquals(2, callCount)
        assertTrue(viewModel.uiState.value.isFetchingLocation)

        val newerFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 28.6139,
            longitude = 77.2090,
            fixTimestampMillis = 2000L,
        )
        secondRequest.complete(newerFix)
        dispatcher.runAll()

        val state = viewModel.uiState.value
        assertFalse(state.isFetchingLocation)
        assertEquals(newerFix, state.location)
    }

    @Test
    fun refreshLocation_nonCooperativeProviderReturningAfterCancellation_doesNotOverwriteNewerResult() {
        val dispatcher = QueuedTestDispatcher()
        val firstGate = CompletableDeferred<SosLocation>()
        val secondGate = CompletableDeferred<SosLocation>()
        var callCount = 0
        val staleFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 1.0,
            longitude = 1.0,
            fixTimestampMillis = 1000L,
        )

        val nonCooperativeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation {
                return if (++callCount == 1) {
                    try {
                        withContext(NonCancellable) {
                            firstGate.await()
                        }
                    } catch (_: CancellationException) {
                        staleFix
                    }
                } else {
                    secondGate.await()
                }
            }
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = nonCooperativeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + dispatcher),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        dispatcher.runAll()

        viewModel.refreshLocation()
        dispatcher.runAll()
        assertTrue(viewModel.uiState.value.isFetchingLocation)

        val newerFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 19.0760,
            longitude = 72.8777,
            fixTimestampMillis = 3000L,
        )
        secondGate.complete(newerFix)
        dispatcher.runAll()
        assertEquals(newerFix, viewModel.uiState.value.location)
        assertFalse(viewModel.uiState.value.isFetchingLocation)

        firstGate.complete(staleFix)
        dispatcher.runAll()

        assertEquals(newerFix, viewModel.uiState.value.location)
        assertFalse(viewModel.uiState.value.isFetchingLocation)
    }

    @Test
    fun onLocationPermissionResult_deniedDuringNonCooperativeFetch_preventsLateRestoreOfCoordinates() {
        val dispatcher = QueuedTestDispatcher()
        val pendingGate = CompletableDeferred<SosLocation>()
        val lateFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
            fixTimestampMillis = 4000L,
        )

        val nonCooperativeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation =
                try {
                    withContext(NonCancellable) {
                        pendingGate.await()
                    }
                } catch (_: CancellationException) {
                    lateFix
                }
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = nonCooperativeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + dispatcher),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        dispatcher.runAll()
        assertTrue(viewModel.uiState.value.isFetchingLocation)

        viewModel.onLocationPermissionResult(fineGranted = false, coarseGranted = false)
        assertEquals(LocationPermissionStatus.DENIED, viewModel.uiState.value.locationPermissionStatus)
        assertEquals(LocationStatus.UNAVAILABLE, viewModel.uiState.value.location.status)
        assertFalse(viewModel.uiState.value.isFetchingLocation)

        pendingGate.complete(lateFix)
        dispatcher.runAll()

        assertEquals(LocationPermissionStatus.DENIED, viewModel.uiState.value.locationPermissionStatus)
        assertEquals(LocationStatus.UNAVAILABLE, viewModel.uiState.value.location.status)
        assertFalse(viewModel.uiState.value.isFetchingLocation)
    }

    @Test
    fun refreshLocation_whenRefreshFailsAfterValidFix_retainsPreviousValidFixAndOriginalTimestamp() {
        val initialFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
            altitudeMeters = 920.0,
            accuracyMeters = 5.0,
            fixTimestampMillis = 1700000000000L,
        )
        var nextResult: Result<SosLocation> = Result.success(initialFix)

        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation =
                nextResult.getOrThrow()
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1700000099000L },
                messageIdProvider = { "retained-draft-1" },
            ),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        assertEquals(initialFix, viewModel.uiState.value.location)

        nextResult = Result.success(SosLocation.unavailable())
        viewModel.refreshLocation()
        assertEquals(initialFix, viewModel.uiState.value.location)
        assertEquals(1700000000000L, viewModel.uiState.value.location.fixTimestampMillis)
        assertFalse(viewModel.uiState.value.isFetchingLocation)

        nextResult = Result.failure(IllegalStateException("Provider failure"))
        viewModel.refreshLocation()
        assertEquals(initialFix, viewModel.uiState.value.location)
        assertEquals(1700000000000L, viewModel.uiState.value.location.fixTimestampMillis)
        assertFalse(viewModel.uiState.value.isFetchingLocation)

        viewModel.onEmergencySelected("Medical")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()

        val draft = viewModel.uiState.value.preparedDraft!!
        assertEquals(initialFix, draft.location)
        assertEquals(1700000000000L, draft.location.fixTimestampMillis)
    }

    @Test
    fun onLocationPermissionResult_deniedAfterValidFix_clearsStoredLocationImmediately() {
        val initialFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
            fixTimestampMillis = 1700000000000L,
        )
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation = initialFix
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1700000010000L },
                messageIdProvider = { "revoked-draft-1" },
            ),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        assertEquals(initialFix, viewModel.uiState.value.location)

        viewModel.onLocationPermissionResult(fineGranted = false, coarseGranted = false)
        assertEquals(LocationPermissionStatus.DENIED, viewModel.uiState.value.locationPermissionStatus)
        assertEquals(LocationStatus.UNAVAILABLE, viewModel.uiState.value.location.status)

        viewModel.onEmergencySelected("Fire")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()
        assertEquals(LocationStatus.UNAVAILABLE, viewModel.uiState.value.preparedDraft!!.location.status)
    }

    @Test
    fun onLocationPermissionResult_deniedDuringActiveFetch_cancelsFetchAndClearsLocation() {
        val pendingRequest = CompletableDeferred<SosLocation>()
        var cancelled = false
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation {
                return try {
                    pendingRequest.await()
                } catch (e: CancellationException) {
                    cancelled = true
                    throw e
                }
            }
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        assertTrue(viewModel.uiState.value.isFetchingLocation)

        viewModel.onLocationPermissionResult(fineGranted = false, coarseGranted = false)

        assertTrue(cancelled)
        assertFalse(viewModel.uiState.value.isFetchingLocation)
        assertEquals(LocationPermissionStatus.DENIED, viewModel.uiState.value.locationPermissionStatus)
        assertEquals(LocationStatus.UNAVAILABLE, viewModel.uiState.value.location.status)
    }

    @Test
    fun onConfirmSos_whileLocationFetchInProgress_confirmsWithCurrentLocationState() {
        val pendingRequest = CompletableDeferred<SosLocation>()
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation =
                pendingRequest.await()
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085340000L },
                messageIdProvider = { "inflight-draft-1" },
            ),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        assertTrue(viewModel.uiState.value.isFetchingLocation)

        viewModel.onEmergencySelected("Other")
        viewModel.onPrepareSos()
        viewModel.onConfirmSos()

        val state = viewModel.uiState.value
        assertTrue(state.sosConfirmed)
        assertNotNull(state.preparedDraft)
        assertEquals(LocationStatus.UNAVAILABLE, state.preparedDraft!!.location.status)
    }

    @Test
    fun syncLocationPermissionOnResume_firstLaunchWithoutGrant_keepsUnknownAndDoesNotFetch() {
        var fetchCalls = 0
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation {
                fetchCalls++
                return SosLocation.unavailable()
            }
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.syncLocationPermissionOnResume(
            fineGranted = false,
            coarseGranted = false,
            shouldShowRationale = false,
        )

        val state = viewModel.uiState.value
        assertEquals(0, fetchCalls)
        assertEquals(LocationPermissionStatus.UNKNOWN, state.locationPermissionStatus)
        assertFalse(state.hasRequestedLocationPermission)
        assertFalse(state.isLocationPermissionPermanentlyDenied)
        assertEquals(LocationStatus.UNAVAILABLE, state.location.status)
    }

    @Test
    fun onLocationPermissionResult_rationaleFalseWithoutPriorRequest_doesNotClaimPermanentDenial() {
        val viewModel = SosViewModel()

        viewModel.onLocationPermissionResult(
            fineGranted = false,
            coarseGranted = false,
            shouldShowRationale = false,
        )

        val state = viewModel.uiState.value
        assertEquals(LocationPermissionStatus.DENIED, state.locationPermissionStatus)
        assertFalse(state.hasRequestedLocationPermission)
        assertFalse(state.isLocationPermissionPermanentlyDenied)
    }

    @Test
    fun onLocationPermissionResult_deniedWithRationaleThenWithoutRationale_marksPermanentlyDenied() {
        val viewModel = SosViewModel()

        viewModel.onLocationPermissionRequested()
        viewModel.onLocationPermissionResult(
            fineGranted = false,
            coarseGranted = false,
            shouldShowRationale = true,
        )
        assertEquals(LocationPermissionStatus.DENIED, viewModel.uiState.value.locationPermissionStatus)
        assertTrue(viewModel.uiState.value.hasRequestedLocationPermission)
        assertFalse(viewModel.uiState.value.isLocationPermissionPermanentlyDenied)

        viewModel.onLocationPermissionRequested()
        viewModel.onLocationPermissionResult(
            fineGranted = false,
            coarseGranted = false,
            shouldShowRationale = false,
        )
        assertEquals(LocationPermissionStatus.DENIED, viewModel.uiState.value.locationPermissionStatus)
        assertTrue(viewModel.uiState.value.isLocationPermissionPermanentlyDenied)
    }

    @Test
    fun syncLocationPermissionOnResume_grantedAfterSettings_fetchesOnceAndSkipsDuplicateResume() {
        var fetchCalls = 0
        val fix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
            fixTimestampMillis = 5000L,
        )
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation {
                fetchCalls++
                return fix
            }
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionRequested()
        viewModel.onLocationPermissionResult(
            fineGranted = false,
            coarseGranted = false,
            shouldShowRationale = false,
        )
        assertTrue(viewModel.uiState.value.isLocationPermissionPermanentlyDenied)
        assertEquals(0, fetchCalls)

        viewModel.syncLocationPermissionOnResume(
            fineGranted = true,
            coarseGranted = true,
            shouldShowRationale = false,
        )
        assertEquals(LocationPermissionStatus.GRANTED_FINE, viewModel.uiState.value.locationPermissionStatus)
        assertFalse(viewModel.uiState.value.isLocationPermissionPermanentlyDenied)
        assertEquals(fix, viewModel.uiState.value.location)
        assertEquals(1, fetchCalls)

        // Subsequent ON_RESUME with unchanged granted permission must not re-launch fetch
        viewModel.syncLocationPermissionOnResume(
            fineGranted = true,
            coarseGranted = true,
            shouldShowRationale = false,
        )
        assertEquals(1, fetchCalls)
    }

    @Test
    fun syncLocationPermissionOnResume_stillDeniedAfterSettings_preservesDeniedAndSettingsGuidance() {
        val viewModel = SosViewModel()

        viewModel.onLocationPermissionRequested()
        viewModel.onLocationPermissionResult(
            fineGranted = false,
            coarseGranted = false,
            shouldShowRationale = false,
        )
        assertTrue(viewModel.uiState.value.isLocationPermissionPermanentlyDenied)

        viewModel.syncLocationPermissionOnResume(
            fineGranted = false,
            coarseGranted = false,
            shouldShowRationale = false,
        )

        val state = viewModel.uiState.value
        assertEquals(LocationPermissionStatus.DENIED, state.locationPermissionStatus)
        assertTrue(state.isLocationPermissionPermanentlyDenied)
        assertEquals(LocationStatus.UNAVAILABLE, state.location.status)
    }

    @Test
    fun syncLocationPermissionOnResume_revokedInSettings_clearsStoredCoordinatesImmediately() {
        val fix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
            fixTimestampMillis = 5000L,
        )
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation = fix
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        assertEquals(fix, viewModel.uiState.value.location)

        viewModel.syncLocationPermissionOnResume(
            fineGranted = false,
            coarseGranted = false,
            shouldShowRationale = false,
        )

        val state = viewModel.uiState.value
        assertEquals(LocationPermissionStatus.DENIED, state.locationPermissionStatus)
        assertEquals(LocationStatus.UNAVAILABLE, state.location.status)
        assertFalse(state.isFetchingLocation)
    }

    @Test
    fun syncLocationPermissionOnResume_downgradedFromFineToCoarse_clearsFineFixAndRefreshesCoarse() {
        val fineFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
            accuracyMeters = 3.0,
            fixTimestampMillis = 5000L,
        )
        var nextFix = fineFix
        val fakeProvider = object : SosLocationProvider {
            override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation = nextFix
        }
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = fakeProvider,
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        viewModel.onLocationPermissionResult(fineGranted = true, coarseGranted = true)
        assertEquals(fineFix, viewModel.uiState.value.location)

        nextFix = SosLocation.unavailable()
        viewModel.syncLocationPermissionOnResume(
            fineGranted = false,
            coarseGranted = true,
            shouldShowRationale = false,
        )

        val state = viewModel.uiState.value
        assertEquals(LocationPermissionStatus.GRANTED_COARSE, state.locationPermissionStatus)
        assertEquals(LocationStatus.UNAVAILABLE, state.location.status)
    }
}
