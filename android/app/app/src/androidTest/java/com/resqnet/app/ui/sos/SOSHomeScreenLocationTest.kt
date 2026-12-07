package com.resqnet.app.ui.sos

import androidx.compose.ui.test.assertIsDisplayed
import androidx.compose.ui.test.junit4.createComposeRule
import androidx.compose.ui.test.onNodeWithText
import androidx.compose.ui.test.performClick
import androidx.compose.ui.test.performScrollTo
import androidx.compose.ui.test.performTextInput
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDraftFactory
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.domain.sos.SosLocationProvider
import com.resqnet.app.ui.theme.ResqnetTheme
import kotlinx.coroutines.CoroutineScope
import kotlinx.coroutines.Dispatchers
import kotlinx.coroutines.SupervisorJob
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Rule
import org.junit.Test

class SOSHomeScreenLocationTest {

    @get:Rule
    val composeRule = createComposeRule()

    @Test
    fun firstLaunch_doesNotAutomaticallyRequestPermission() {
        var permissionRequests = 0
        val viewModel = SosViewModel()

        composeRule.setContent {
            ResqnetTheme {
                SOSHomeScreen(
                    viewModel = viewModel,
                    onRequestLocationPermissions = { permissionRequests++ },
                )
            }
        }

        composeRule.onNodeWithText("Location optional • Tap to attach").assertIsDisplayed()
        composeRule.onNodeWithText("Open App Settings").assertDoesNotExist()
        assertEquals(0, permissionRequests)
    }

    @Test
    fun locationCardClick_startsPermissionFlow() {
        var permissionRequests = 0
        val viewModel = SosViewModel()

        composeRule.setContent {
            ResqnetTheme {
                SOSHomeScreen(
                    viewModel = viewModel,
                    onRequestLocationPermissions = { permissionRequests++ },
                )
            }
        }

        composeRule.onNodeWithText("Location optional • Tap to attach").performClick()

        assertEquals(1, permissionRequests)
        assertTrue(viewModel.uiState.value.hasRequestedLocationPermission)
    }

    @Test
    fun coarsePermissionOnly_representsApproximateLocationClearly() {
        val approxFix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.97,
            longitude = 77.59,
            accuracyMeters = 200.0,
            fixTimestampMillis = 1700000000000L,
        )
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = object : SosLocationProvider {
                override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation = approxFix
            },
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        composeRule.setContent {
            ResqnetTheme {
                SOSHomeScreen(viewModel = viewModel)
            }
        }

        composeRule.runOnIdle {
            viewModel.onLocationPermissionResult(fineGranted = false, coarseGranted = true)
        }

        composeRule.onNodeWithText("Approximate location available (not precise GPS) • Tap to refresh")
            .assertIsDisplayed()
        composeRule.onNodeWithText("Approx. Lat: 12.97000, Lon: 77.59000")
            .assertIsDisplayed()
        composeRule.onNodeWithText("Location available • Tap to refresh")
            .assertDoesNotExist()
    }

    @Test
    fun permissionDenied_doesNotBlockSosConfirmation() {
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085339000L },
                messageIdProvider = { "ui-denied-1" },
            ),
        )

        composeRule.setContent {
            ResqnetTheme {
                SOSHomeScreen(viewModel = viewModel)
            }
        }

        composeRule.runOnIdle {
            viewModel.onLocationPermissionRequested()
            viewModel.onLocationPermissionResult(
                fineGranted = false,
                coarseGranted = false,
                shouldShowRationale = true,
            )
        }

        composeRule.onNodeWithText("Location unavailable (permission denied) • Tap to enable")
            .assertIsDisplayed()
        composeRule.onNodeWithText("Medical").performScrollTo().performClick()
        composeRule.onNodeWithText("PREPARE SOS ALERT").performScrollTo().performClick()
        composeRule.onNodeWithText("CONFIRM SOS").performScrollTo().performClick()
        composeRule.onNodeWithText("LOCAL PREVIEW ONLY — NO DTN GATEWAY WIRED")
            .performScrollTo()
            .assertIsDisplayed()
    }

    @Test
    fun permanentlyDeniedAfterRequest_displaysSettingsGuidanceAndHandlesResumeStates() {
        var settingsClicks = 0
        val fix = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.9716,
            longitude = 77.5946,
            fixTimestampMillis = 1700000000000L,
        )
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(),
            locationProvider = object : SosLocationProvider {
                override suspend fun fetchCurrentLocation(timeoutMillis: Long): SosLocation = fix
            },
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
        )

        composeRule.setContent {
            ResqnetTheme {
                SOSHomeScreen(
                    viewModel = viewModel,
                    onOpenAppSettings = { settingsClicks++ },
                )
            }
        }

        // First denial with rationale available must not show Settings guidance yet
        composeRule.runOnIdle {
            viewModel.onLocationPermissionRequested()
            viewModel.onLocationPermissionResult(
                fineGranted = false,
                coarseGranted = false,
                shouldShowRationale = true,
            )
        }
        composeRule.onNodeWithText("Open App Settings").assertDoesNotExist()

        // Subsequent denial without rationale shows Settings guidance and button
        composeRule.runOnIdle {
            viewModel.onLocationPermissionRequested()
            viewModel.onLocationPermissionResult(
                fineGranted = false,
                coarseGranted = false,
                shouldShowRationale = false,
            )
        }
        composeRule.onNodeWithText(
            "Location unavailable. Enable location permission in App Settings to attach coordinates.",
        ).assertIsDisplayed()
        composeRule.onNodeWithText("Open App Settings").assertIsDisplayed().performClick()
        assertEquals(1, settingsClicks)

        // Returning from Settings with permission still denied preserves guidance
        composeRule.runOnIdle {
            viewModel.syncLocationPermissionOnResume(
                fineGranted = false,
                coarseGranted = false,
                shouldShowRationale = false,
            )
        }
        composeRule.onNodeWithText("Open App Settings").assertIsDisplayed()

        // Returning from Settings with permission granted updates UI and hides Settings guidance
        composeRule.runOnIdle {
            viewModel.syncLocationPermissionOnResume(
                fineGranted = true,
                coarseGranted = true,
                shouldShowRationale = false,
            )
        }
        composeRule.onNodeWithText("Open App Settings").assertDoesNotExist()
        composeRule.onNodeWithText("Location available • Tap to refresh").assertIsDisplayed()
        composeRule.onNodeWithText("Lat: 12.97160, Lon: 77.59460").assertIsDisplayed()
    }

    @Test
    fun descriptionTextField_displaysPlaceholderAndEnteredTextInDarkTheme() {
        val viewModel = SosViewModel()

        composeRule.setContent {
            ResqnetTheme(darkTheme = true) {
                SOSHomeScreen(viewModel = viewModel)
            }
        }

        composeRule.onNodeWithText("Describe what happened and what help is needed...")
            .performScrollTo()
            .assertIsDisplayed()
            .performTextInput("Trapped on 2nd floor")

        composeRule.onNodeWithText("Trapped on 2nd floor")
            .assertIsDisplayed()
    }

    @Test
    fun confirmSos_submitsOnceToGateway_andDisplaysQueuedOfflineStatus() {
        var submitCalls = 0
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085339000L },
                messageIdProvider = { "ui-queued-1" },
            ),
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
            submissionGateway = object : com.resqnet.app.domain.sos.SosSubmissionGateway {
                override suspend fun submit(
                    draft: com.resqnet.app.domain.sos.SosDraft,
                ): com.resqnet.app.domain.sos.SosSubmissionResult {
                    submitCalls++
                    return com.resqnet.app.domain.sos.SosSubmissionResult.QueuedOffline(draft.messageId)
                }
            },
        )

        composeRule.setContent {
            ResqnetTheme {
                SOSHomeScreen(viewModel = viewModel)
            }
        }

        composeRule.onNodeWithText("Medical").performScrollTo().performClick()
        composeRule.onNodeWithText("PREPARE SOS ALERT").performScrollTo().performClick()
        composeRule.onNodeWithText("CONFIRM SOS").performScrollTo().performClick()

        composeRule.onNodeWithText("QUEUED IN LOCAL DTN (ENCRYPTED)")
            .performScrollTo()
            .assertIsDisplayed()
        composeRule.onNodeWithText("CONFIRM SOS").assertDoesNotExist()
        assertEquals(1, submitCalls)
    }

    @Test
    fun confirmSos_whenGatewayReturnsNonRetryableFailure_displaysRejectedBanner() {
        val viewModel = SosViewModel(
            draftFactory = SosDraftFactory(
                timeProvider = { 1793085339000L },
                messageIdProvider = { "ui-nonretry-1" },
            ),
            coroutineScope = CoroutineScope(SupervisorJob() + Dispatchers.Unconfined),
            submissionGateway = object : com.resqnet.app.domain.sos.SosSubmissionGateway {
                override suspend fun submit(
                    draft: com.resqnet.app.domain.sos.SosDraft,
                ): com.resqnet.app.domain.sos.SosSubmissionResult =
                    com.resqnet.app.domain.sos.SosSubmissionResult.Failed(
                        messageId = draft.messageId,
                        deliveryState = com.resqnet.app.domain.sos.SosDeliveryState.REJECTED_OR_FAILED,
                        isRetryable = false,
                    )
            },
        )

        composeRule.setContent {
            ResqnetTheme {
                SOSHomeScreen(viewModel = viewModel)
            }
        }

        composeRule.onNodeWithText("Fire").performScrollTo().performClick()
        composeRule.onNodeWithText("PREPARE SOS ALERT").performScrollTo().performClick()
        composeRule.onNodeWithText("CONFIRM SOS").performScrollTo().performClick()

        composeRule.onNodeWithText("SOS REJECTED (NON-RETRYABLE)")
            .performScrollTo()
            .assertIsDisplayed()
        composeRule.onNodeWithText("DISMISS / RESET SOS")
            .performScrollTo()
            .assertIsDisplayed()
    }
}
