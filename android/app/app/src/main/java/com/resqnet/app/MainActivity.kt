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
import com.resqnet.app.domain.sos.SosDraftFactory
import com.resqnet.app.location.AndroidLocationProvider
import com.resqnet.app.security.integration.FailClosedSosSubmissionGateway
import com.resqnet.app.ui.mesh.MeshPermissionController
import com.resqnet.app.ui.sos.SOSHomeScreen
import com.resqnet.app.ui.sos.SosViewModel
import com.resqnet.app.ui.theme.ResqnetTheme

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

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            ResqnetTheme {
                val meshUiState by meshPermissionController.uiState.collectAsState()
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
