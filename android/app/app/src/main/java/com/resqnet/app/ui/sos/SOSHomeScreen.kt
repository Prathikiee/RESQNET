package com.resqnet.app.ui.sos

import android.Manifest
import android.app.Activity
import android.content.ActivityNotFoundException
import android.content.Context
import android.content.ContextWrapper
import android.content.Intent
import android.content.pm.PackageManager
import android.net.Uri
import android.provider.Settings
import androidx.activity.compose.rememberLauncherForActivityResult
import androidx.activity.result.contract.ActivityResultContracts
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.OutlinedTextFieldDefaults
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.DisposableEffect
import androidx.compose.runtime.collectAsState
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.remember
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalContext
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import androidx.core.app.ActivityCompat
import androidx.core.content.ContextCompat
import androidx.lifecycle.Lifecycle
import androidx.lifecycle.LifecycleEventObserver
import androidx.lifecycle.compose.LocalLifecycleOwner
import com.resqnet.app.domain.sos.LocationPermissionStatus
import com.resqnet.app.ui.gateway.GatewayAndTrustCard
import com.resqnet.app.ui.gateway.GatewayUiState
import com.resqnet.app.ui.mesh.MeshPermissionUiState
import com.resqnet.app.ui.mesh.MeshStatusAndPermissionsCard
import com.resqnet.app.ui.sos.components.EmergencyCard
import com.resqnet.app.ui.sos.components.LocationStatusCard
import com.resqnet.app.ui.sos.components.SosConfirmationCard
import com.resqnet.app.ui.sos.components.SosHeader
import com.resqnet.app.ui.theme.ResqBackground
import com.resqnet.app.ui.theme.ResqCardBorder
import com.resqnet.app.ui.theme.ResqDark
import com.resqnet.app.ui.theme.ResqRed

@Composable
fun SOSHomeScreen(
    viewModel: SosViewModel,
    modifier: Modifier = Modifier,
    onRequestLocationPermissions: (() -> Unit)? = null,
    onOpenAppSettings: (() -> Unit)? = null,
    meshUiState: MeshPermissionUiState? = null,
    onToggleBleTransport: ((Boolean) -> Unit)? = null,
    onToggleWifiDirectTransport: ((Boolean) -> Unit)? = null,
    onRequestMeshPermissions: (() -> Unit)? = null,
    onOpenMeshSettings: (() -> Unit)? = null,
    gatewayUiState: GatewayUiState? = null,
    onEnableLocalDemoTrust: (() -> Unit)? = null,
    onClearLocalDemoTrust: (() -> Unit)? = null,
    onToggleLocalGatewayServer: ((Boolean) -> Unit)? = null,
    onSaveRemoteGatewayUrl: ((String) -> Unit)? = null,
    onFlushGatewayNow: (() -> Unit)? = null,
) {
    val uiState by viewModel.uiState.collectAsState()
    val context = LocalContext.current
    val lifecycleOwner = LocalLifecycleOwner.current
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current

    var isAwaitingPermissionResult by rememberSaveable { mutableStateOf(false) }
    var settingsOpenFailed by remember { mutableStateOf(false) }

    val locationPermissionLauncher = rememberLauncherForActivityResult(
        contract = ActivityResultContracts.RequestMultiplePermissions(),
    ) { permissions ->
        isAwaitingPermissionResult = false
        val fineGranted = permissions[Manifest.permission.ACCESS_FINE_LOCATION] == true
        val coarseGranted = permissions[Manifest.permission.ACCESS_COARSE_LOCATION] == true
        viewModel.onLocationPermissionResult(
            fineGranted = fineGranted,
            coarseGranted = coarseGranted,
            shouldShowRationale = shouldShowLocationRationale(context),
        )
    }

    DisposableEffect(lifecycleOwner, viewModel) {
        val observer = LifecycleEventObserver { _, event ->
            if (event == Lifecycle.Event.ON_RESUME) {
                settingsOpenFailed = false
                if (!isAwaitingPermissionResult) {
                    val fineGranted = ContextCompat.checkSelfPermission(
                        context,
                        Manifest.permission.ACCESS_FINE_LOCATION,
                    ) == PackageManager.PERMISSION_GRANTED
                    val coarseGranted = ContextCompat.checkSelfPermission(
                        context,
                        Manifest.permission.ACCESS_COARSE_LOCATION,
                    ) == PackageManager.PERMISSION_GRANTED
                    viewModel.syncLocationPermissionOnResume(
                        fineGranted = fineGranted,
                        coarseGranted = coarseGranted,
                        shouldShowRationale = shouldShowLocationRationale(context),
                    )
                }
            }
        }
        lifecycleOwner.lifecycle.addObserver(observer)
        onDispose {
            lifecycleOwner.lifecycle.removeObserver(observer)
        }
    }

    Surface(
        modifier = modifier.fillMaxSize(),
        color = ResqBackground
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(20.dp)
        ) {
            // Header
            SosHeader(modifier = Modifier.fillMaxWidth())

            Spacer(modifier = Modifier.height(32.dp))

            // Introduction
            Text(
                text = "EMERGENCY ASSISTANCE",
                color = ResqRed,
                fontSize = 11.sp,
                fontWeight = FontWeight.Bold,
                letterSpacing = 1.5.sp
            )

            Spacer(modifier = Modifier.height(8.dp))

            Text(
                text = "Need help?\nWe're here for you.",
                fontSize = 30.sp,
                lineHeight = 37.sp,
                fontWeight = FontWeight.Bold,
                color = ResqDark
            )

            Spacer(modifier = Modifier.height(10.dp))

            Text(
                text = "Choose your emergency type and provide details to prepare an SOS alert.",
                fontSize = 14.sp,
                lineHeight = 21.sp,
                color = Color.DarkGray
            )

            Spacer(modifier = Modifier.height(26.dp))

            // Emergency selection
            Text(
                text = "1. SELECT EMERGENCY TYPE",
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                color = ResqDark
            )

            Spacer(modifier = Modifier.height(12.dp))

            uiState.availableEmergencies.chunked(2).forEach { rowItems ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    rowItems.forEach { name ->
                        EmergencyCard(
                            name = name,
                            selected = uiState.selectedEmergency == name,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                viewModel.onEmergencySelected(name)
                            }
                        )
                    }
                }
                Spacer(modifier = Modifier.height(12.dp))
            }

            Spacer(modifier = Modifier.height(14.dp))

            // Emergency message
            Text(
                text = "2. DESCRIBE THE EMERGENCY",
                fontSize = 13.sp,
                fontWeight = FontWeight.Bold,
                color = ResqDark
            )

            Spacer(modifier = Modifier.height(12.dp))

            OutlinedTextField(
                value = uiState.emergencyMessage,
                onValueChange = {
                    viewModel.onEmergencyMessageChanged(it)
                },
                modifier = Modifier.fillMaxWidth(),
                placeholder = {
                    Text(
                        text = "Describe what happened and what help is needed...",
                        color = Color(0xFF757575),
                    )
                },
                colors = OutlinedTextFieldDefaults.colors(
                    focusedTextColor = Color(0xFF202124),
                    unfocusedTextColor = Color(0xFF202124),
                    cursorColor = Color(0xFF202124),
                    focusedPlaceholderColor = Color(0xFF757575),
                    unfocusedPlaceholderColor = Color(0xFF757575),
                    focusedContainerColor = Color.White,
                    unfocusedContainerColor = Color.White,
                    focusedBorderColor = ResqDark,
                    unfocusedBorderColor = ResqCardBorder,
                ),
                minLines = 3,
                shape = RoundedCornerShape(14.dp)
            )

            Spacer(modifier = Modifier.height(22.dp))

            // Location status
            val isPermanentlyDenied =
                uiState.locationPermissionStatus == LocationPermissionStatus.DENIED &&
                    uiState.isLocationPermissionPermanentlyDenied

            LocationStatusCard(
                location = uiState.location,
                permissionStatus = uiState.locationPermissionStatus,
                isFetching = uiState.isFetchingLocation,
                isPermanentlyDenied = isPermanentlyDenied,
                settingsLaunchFailed = settingsOpenFailed,
                onClick = if (isPermanentlyDenied) {
                    null
                } else {
                    {
                        val fineGranted = ContextCompat.checkSelfPermission(
                            context,
                            Manifest.permission.ACCESS_FINE_LOCATION,
                        ) == PackageManager.PERMISSION_GRANTED
                        val coarseGranted = ContextCompat.checkSelfPermission(
                            context,
                            Manifest.permission.ACCESS_COARSE_LOCATION,
                        ) == PackageManager.PERMISSION_GRANTED
                        if (fineGranted || coarseGranted) {
                            viewModel.onLocationPermissionResult(
                                fineGranted = fineGranted,
                                coarseGranted = coarseGranted,
                            )
                        } else {
                            viewModel.onLocationPermissionRequested()
                            if (onRequestLocationPermissions != null) {
                                onRequestLocationPermissions()
                            } else {
                                isAwaitingPermissionResult = true
                                locationPermissionLauncher.launch(
                                    arrayOf(
                                        Manifest.permission.ACCESS_FINE_LOCATION,
                                        Manifest.permission.ACCESS_COARSE_LOCATION,
                                    ),
                                )
                            }
                        }
                    }
                },
                onOpenAppSettings = {
                    if (onOpenAppSettings != null) {
                        onOpenAppSettings()
                    } else {
                        settingsOpenFailed = !openAppSettings(context)
                    }
                },
            )

            Spacer(modifier = Modifier.height(24.dp))

            // Prepare SOS button
            Button(
                onClick = {
                    viewModel.onPrepareSos()
                },
                enabled = uiState.isPrepareEnabled,
                modifier = Modifier
                    .fillMaxWidth()
                    .height(58.dp),
                shape = RoundedCornerShape(14.dp),
                colors = ButtonDefaults.buttonColors(
                    containerColor = ResqRed
                )
            ) {
                Text(
                    text = "PREPARE SOS ALERT",
                    fontSize = 16.sp,
                    fontWeight = FontWeight.Bold,
                    letterSpacing = 0.5.sp
                )
            }

            if (uiState.showConfirmation) {
                Spacer(modifier = Modifier.height(16.dp))

                SosConfirmationCard(
                    selectedEmergency = uiState.selectedEmergency,
                    emergencyMessage = uiState.emergencyMessage,
                    sosConfirmed = uiState.sosConfirmed,
                    deliveryState = uiState.deliveryState,
                    submissionResult = uiState.submissionResult,
                    messageId = uiState.preparedDraft?.messageId,
                    isGatewayEncryptionProvisioned = gatewayUiState?.trustStatus?.isEncryptionProvisioned,
                    onConfirm = {
                        focusManager.clearFocus()
                        keyboardController?.hide()
                        viewModel.confirmAndSubmitSos()
                    },
                    onCancel = {
                        viewModel.onCancelSos()
                    }
                )
            }

            if (meshUiState != null) {
                Spacer(modifier = Modifier.height(16.dp))

                MeshStatusAndPermissionsCard(
                    state = meshUiState,
                    onToggleBle = { enabled -> onToggleBleTransport?.invoke(enabled) },
                    onToggleWifiDirect = { enabled -> onToggleWifiDirectTransport?.invoke(enabled) },
                    onRequestPermissions = { onRequestMeshPermissions?.invoke() },
                    onOpenAppSettings = { onOpenMeshSettings?.invoke() },
                )
            }

            if (gatewayUiState != null) {
                Spacer(modifier = Modifier.height(16.dp))

                GatewayAndTrustCard(
                    state = gatewayUiState,
                    onEnableLocalDemoTrust = { onEnableLocalDemoTrust?.invoke() },
                    onClearLocalDemoTrust = { onClearLocalDemoTrust?.invoke() },
                    onToggleLocalGatewayServer = { enabled -> onToggleLocalGatewayServer?.invoke(enabled) },
                    onSaveRemoteGatewayUrl = { url -> onSaveRemoteGatewayUrl?.invoke(url) },
                    onFlushGatewayNow = { onFlushGatewayNow?.invoke() },
                )
            }

            Spacer(modifier = Modifier.height(22.dp))

            Text(
                text = "RESQNET • SECURE OFFLINE EMERGENCY COMMUNICATION",
                fontSize = 9.sp,
                color = Color.Gray,
                letterSpacing = 0.5.sp,
                modifier = Modifier.align(Alignment.CenterHorizontally)
            )

            Spacer(modifier = Modifier.height(12.dp))
        }
    }
}

private tailrec fun Context.findActivity(): Activity? = when (this) {
    is Activity -> this
    is ContextWrapper -> baseContext.findActivity()
    else -> null
}

private fun shouldShowLocationRationale(context: Context): Boolean {
    val activity = context.findActivity() ?: return false
    return ActivityCompat.shouldShowRequestPermissionRationale(
        activity,
        Manifest.permission.ACCESS_FINE_LOCATION,
    ) || ActivityCompat.shouldShowRequestPermissionRationale(
        activity,
        Manifest.permission.ACCESS_COARSE_LOCATION,
    )
}

private fun openAppSettings(context: Context): Boolean {
    val intent = Intent(
        Settings.ACTION_APPLICATION_DETAILS_SETTINGS,
        Uri.fromParts("package", context.packageName, null),
    ).apply {
        if (context.findActivity() == null) {
            addFlags(Intent.FLAG_ACTIVITY_NEW_TASK)
        }
    }
    return try {
        context.startActivity(intent)
        true
    } catch (_: ActivityNotFoundException) {
        false
    } catch (_: SecurityException) {
        false
    }
}
