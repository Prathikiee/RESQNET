package com.resqnet.app

import android.content.ActivityNotFoundException
import android.content.Intent
import android.net.Uri
import android.os.Bundle
import android.provider.Settings
import android.util.Log
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.activity.result.contract.ActivityResultContracts
import androidx.activity.viewModels
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.core.app.ActivityCompat
import androidx.lifecycle.ViewModel
import androidx.lifecycle.ViewModelProvider
import androidx.lifecycle.lifecycleScope
import com.resqnet.app.domain.sos.SosDraftFactory
import com.resqnet.app.location.AndroidLocationProvider
import com.resqnet.app.security.config.TrustConfigurationMode
import com.resqnet.app.security.config.TrustStatusSnapshot
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.FailClosedSosSubmissionGateway
import com.resqnet.app.ui.gateway.GatewayUiState
import com.resqnet.app.ui.mesh.MeshPermissionController
import com.resqnet.app.ui.sos.SOSHomeScreen
import com.resqnet.app.ui.sos.SosViewModel
import com.resqnet.app.ui.theme.ResqnetTheme
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.launch
import java.net.InetAddress

class MainActivity : ComponentActivity() {
    private val sosViewModel: SosViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                if (modelClass.isAssignableFrom(SosViewModel::class.java)) {
                    val gateway = (applicationContext as? DtnResqnetApplication)?.sosSubmissionGateway
                        ?: FailClosedSosSubmissionGateway()
                    return SosViewModel(
                        draftFactory = SosDraftFactory(),
                        locationProvider = AndroidLocationProvider(applicationContext),
                        locationDebugLogger = if (BuildConfig.DEBUG) {
                            { message -> Log.d("ResqnetLocation", message) }
                        } else {
                            {}
                        },
                        submissionGateway = gateway,
                    ) as T
                }
                throw IllegalArgumentException("Unknown ViewModel class: ${modelClass.name}")
            }
        }
    }

    private val meshPermissionController: MeshPermissionController by lazy {
        MeshPermissionController(
            context = applicationContext,
            coordinatorProvider = {
                (applicationContext as? DtnResqnetApplication)?.meshTransportCoordinator
            },
        )
    }

    private val meshPermissionLauncher =
        registerForActivityResult(ActivityResultContracts.RequestMultiplePermissions()) { grantResults ->
            meshPermissionController.onPermissionsResult(
                grantResults = grantResults,
                shouldShowRationale = ::shouldShowMeshRationale,
            )
        }

    private val gatewayStatusNote = MutableStateFlow<String?>(null)
    private val localGatewayRunningFlow = MutableStateFlow(false)
    private val localGatewayPortFlow = MutableStateFlow<Int?>(null)
    private val remoteGatewayUrlFlow = MutableStateFlow("")

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val app = applicationContext as? DtnResqnetApplication
        localGatewayRunningFlow.value = app?.localGatewayHttpServer?.isRunning() == true
        localGatewayPortFlow.value = app?.localGatewayHttpServer?.boundPort()
        remoteGatewayUrlFlow.value = app?.getConfiguredRemoteGatewayUrl().orEmpty()

        setContent {
            ResqnetTheme {
                val meshUiState by meshPermissionController.uiState.collectAsState()
                val trustStatus by (app?.trustStatus ?: MutableStateFlow(
                    TrustStatusSnapshot(
                        mode = TrustConfigurationMode.PRODUCTION_FAIL_CLOSED,
                        isDebugBuild = BuildConfig.DEBUG,
                        isEncryptionProvisioned = false,
                        activeRecipientKeyId = null,
                        activeOrigin = null,
                        localGatewayDecryptionReady = false,
                        statusSummary = "Production fail-closed · Application uninitialized",
                    ),
                )).collectAsState()
                val gwRunning by localGatewayRunningFlow.collectAsState()
                val gwPort by localGatewayPortFlow.collectAsState()
                val remoteUrl by remoteGatewayUrlFlow.collectAsState()
                val gwNote by gatewayStatusNote.collectAsState()

                SOSHomeScreen(
                    viewModel = sosViewModel,
                    meshUiState = meshUiState,
                    onToggleBleTransport = { enabled ->
                        meshPermissionController.setBleEnabled(enabled, ::shouldShowMeshRationale)
                    },
                    onToggleWifiDirectTransport = { enabled ->
                        meshPermissionController.setWifiDirectEnabled(enabled, ::shouldShowMeshRationale)
                    },
                    onRequestMeshPermissions = ::requestMeshPermissionsFromUser,
                    onOpenMeshSettings = ::openMeshAppSettings,
                    gatewayUiState = GatewayUiState(
                        trustStatus = trustStatus,
                        localGatewayRunning = gwRunning,
                        localGatewayPort = gwPort,
                        configuredRemoteGatewayUrl = remoteUrl,
                        lastStatusNote = gwNote,
                    ),
                    onEnableLocalDemoTrust = {
                        lifecycleScope.launch {
                            when (val outcome = app?.enableLocalDemoTrustMode()) {
                                is SecurityOutcome.Success ->
                                    gatewayStatusNote.value = "Local Demo keys provisioned (Keystore-wrapped, debug-only)."
                                is SecurityOutcome.Failure ->
                                    gatewayStatusNote.value = outcome.failure.safeMessage
                                null -> gatewayStatusNote.value = "Application uninitialized"
                            }
                        }
                    },
                    onClearLocalDemoTrust = {
                        lifecycleScope.launch {
                            app?.clearLocalDemoTrustMode()
                            gatewayStatusNote.value = "Cleared Local Demo keys; production fail-closed restored."
                        }
                    },
                    onToggleLocalGatewayServer = { enabled ->
                        if (enabled) {
                            val boundPort = app?.startLocalGatewayServer(
                                bindAddress = InetAddress.getByName("0.0.0.0"),
                            )
                            localGatewayRunningFlow.value = boundPort != null
                            localGatewayPortFlow.value = boundPort
                            gatewayStatusNote.value = if (boundPort != null) {
                                "Embedded Gateway HTTP server listening on port $boundPort."
                            } else {
                                "Failed to start Embedded Gateway HTTP server."
                            }
                        } else {
                            app?.stopLocalGatewayServer()
                            localGatewayRunningFlow.value = false
                            localGatewayPortFlow.value = null
                            gatewayStatusNote.value = "Embedded Gateway HTTP server stopped."
                        }
                    },
                    onSaveRemoteGatewayUrl = { url ->
                        app?.setConfiguredRemoteGatewayUrl(url)
                        val saved = app?.getConfiguredRemoteGatewayUrl().orEmpty()
                        remoteGatewayUrlFlow.value = saved
                        gatewayStatusNote.value = if (saved.isNotEmpty()) {
                            "Remote Gateway URL set to $saved."
                        } else {
                            "Cleared remote Gateway URL."
                        }
                    },
                    onFlushGatewayNow = {
                        lifecycleScope.launch {
                            val report = app?.flushPendingToGateway()
                            gatewayStatusNote.value = when {
                                report == null -> "Enable Local Gateway or set Remote Gateway URL first."
                                report.attemptedCount == 0 -> "No queued SOS envelopes pending upload."
                                else -> "Delivered ${report.deliveredCount}/${report.attemptedCount} queued SOS envelope(s)." +
                                    (report.lastErrorSafeReason?.let { " ($it)" } ?: "")
                            }
                        }
                    },
                )
            }
        }
    }

    override fun onStart() {
        super.onStart()
        // Starts mesh transports ONLY when required permissions for enabled transports are granted.
        // Never initiates permission dialogs automatically on startup.
        meshPermissionController.onLifecycleStart(
            shouldShowRationale = ::shouldShowMeshRationale,
        )
    }

    override fun onResume() {
        super.onResume()
        // Reconciles out-of-band Settings grants and runtime revocations immediately.
        meshPermissionController.syncPermissionsOnResume(
            shouldShowRationale = ::shouldShowMeshRationale,
        )
    }

    override fun onStop() {
        meshPermissionController.onLifecycleStop()
        super.onStop()
    }

    private fun requestMeshPermissionsFromUser() {
        val toRequest = meshPermissionController.prepareUserInitiatedPermissionRequest(
            shouldShowRationale = ::shouldShowMeshRationale,
        )
        if (toRequest.isNotEmpty()) {
            meshPermissionLauncher.launch(toRequest.toTypedArray())
        } else if (meshPermissionController.uiState.value.shouldShowOpenSettings) {
            openMeshAppSettings()
        }
    }

    private fun shouldShowMeshRationale(permission: String): Boolean =
        ActivityCompat.shouldShowRequestPermissionRationale(this, permission)

    private fun openMeshAppSettings(): Boolean {
        val intent = Intent(
            Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
            Uri.fromParts("package", packageName, null),
        )
        return try {
            startActivity(intent)
            true
        } catch (_: ActivityNotFoundException) {
            false
        } catch (_: SecurityException) {
            false
        }
    }
}
