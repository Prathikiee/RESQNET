package com.resqnet.app

import android.content.ActivityNotFoundException
import android.content.ClipData
import android.content.ClipboardManager
import android.content.Intent
import android.net.Uri
import android.os.BatteryManager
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
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosDraftFactory
import com.resqnet.app.domain.sos.SosGatewayAcknowledgement
import com.resqnet.app.dtn.model.DtnDeliveryState
import com.resqnet.app.gateway.GatewayDeliveryState
import com.resqnet.app.gateway.GatewayDtnQueueTelemetry
import com.resqnet.app.location.AndroidLocationProvider
import com.resqnet.app.security.config.TrustConfigurationMode
import com.resqnet.app.security.config.TrustStatusSnapshot
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.integration.FailClosedSosSubmissionGateway
import com.resqnet.app.ui.gateway.GatewayOutboxItemUi
import com.resqnet.app.ui.gateway.GatewayUiState
import com.resqnet.app.ui.mesh.MeshPermissionController
import com.resqnet.app.ui.sos.SOSHomeScreen
import com.resqnet.app.ui.sos.SosDeliveryUpdate
import com.resqnet.app.ui.sos.SosViewModel
import com.resqnet.app.ui.theme.ResqnetTheme
import kotlinx.coroutines.flow.MutableStateFlow
import kotlinx.coroutines.flow.combine
import kotlinx.coroutines.flow.emptyFlow
import kotlinx.coroutines.launch

class MainActivity : ComponentActivity() {
    private val sosViewModel: SosViewModel by viewModels {
        object : ViewModelProvider.Factory {
            @Suppress("UNCHECKED_CAST")
            override fun <T : ViewModel> create(modelClass: Class<T>): T {
                if (modelClass.isAssignableFrom(SosViewModel::class.java)) {
                    val app = applicationContext as? DtnResqnetApplication
                    val gateway = app?.sosSubmissionGateway ?: FailClosedSosSubmissionGateway()
                    return SosViewModel(
                        draftFactory = SosDraftFactory(),
                        locationProvider = AndroidLocationProvider(applicationContext),
                        locationDebugLogger = if (BuildConfig.DEBUG) {
                            { message -> Log.d("ResqnetLocation", message) }
                        } else {
                            {}
                        },
                        submissionGateway = gateway,
                        batteryLevelProvider = { readBatteryPercent() },
                        deliveryStatusObserver = { messageId ->
                            val liveApp = applicationContext as? DtnResqnetApplication
                            if (liveApp == null) {
                                emptyFlow()
                            } else {
                                combine(liveApp.dtnOutboxEnvelopes, liveApp.gatewayAcks) { envelopes, acks ->
                                    val entity = envelopes.firstOrNull { it.messageId == messageId }
                                        ?: return@combine null
                                    val ack = acks[messageId]
                                    mapDtnToSosDeliveryUpdate(
                                        dtnState = DtnDeliveryState.fromString(entity.deliveryState),
                                        ackId = ack?.acknowledgementId,
                                        ackDuplicate = ack?.duplicate == true,
                                        ackDelivered = ack?.deliveryState == GatewayDeliveryState.DELIVERED_TO_DASHBOARD,
                                    )
                                }
                            }
                        },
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
    private val exportedDemoBundleFlow = MutableStateFlow<String?>(null)

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        val app = applicationContext as? DtnResqnetApplication
        exportedDemoBundleFlow.value = if (BuildConfig.DEBUG) app?.latestExportedDemoBundle else null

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
                val localGatewayState by (app?.localGatewayState ?: MutableStateFlow(
                    LocalGatewayRuntimeState(lanExposed = BuildConfig.DEBUG),
                )).collectAsState()
                val gwNote by gatewayStatusNote.collectAsState()
                val exportedDemoBundle by exportedDemoBundleFlow.collectAsState()
                val dtnTelemetry by (app?.dtnTelemetry ?: MutableStateFlow(GatewayDtnQueueTelemetry())).collectAsState()
                val outboxEnvelopes by (app?.dtnOutboxEnvelopes ?: MutableStateFlow(emptyList())).collectAsState()
                val gatewayAcks by (app?.gatewayAcks ?: MutableStateFlow(emptyMap())).collectAsState()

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
                        localGatewayRunning = localGatewayState.running,
                        localGatewayPort = localGatewayState.port,
                        localGatewayLanExposed = localGatewayState.lanExposed,
                        localGatewayUrls = localGatewayState.reachableUrls,
                        configuredRemoteGatewayUrl = localGatewayState.configuredRemoteGatewayUrl,
                        lastStatusNote = gwNote,
                        exportedDemoKeyBundle = if (BuildConfig.DEBUG) exportedDemoBundle else null,
                        onToggleLocalGatewayLanExposure = { lanExposed ->
                            val port = app?.setLocalGatewayLanExposure(lanExposed)
                            gatewayStatusNote.value = if (lanExposed) {
                                "Gateway LAN exposure enabled (0.0.0.0${port?.let { ":$it" } ?: ""})."
                            } else {
                                "Gateway restricted to loopback (127.0.0.1${port?.let { ":$it" } ?: ""})."
                            }
                        },
                        onCopyDashboardGatewayUrl = { url ->
                            copyTextToClipboard(
                                label = "RESQNET Gateway Dashboard URL",
                                value = url,
                                note = "Copied Gateway URL ($url) for dashboard connection.",
                            )
                        },
                        dtnTelemetry = dtnTelemetry,
                        recentOutboxItems = outboxEnvelopes.take(5).map { env ->
                            val ack = gatewayAcks[env.messageId]
                            val effectiveLabel = if (env.deliveryState == DtnDeliveryState.DELIVERED_TO_GATEWAY.name &&
                                ack?.deliveryState == GatewayDeliveryState.DELIVERED_TO_DASHBOARD
                            ) {
                                SosDeliveryState.DELIVERED_TO_DASHBOARD.name
                            } else {
                                env.deliveryState
                            }
                            GatewayOutboxItemUi(
                                messageId = env.messageId,
                                deliveryStateLabel = effectiveLabel,
                                acknowledgementId = ack?.acknowledgementId,
                                retryCount = env.retryCount,
                            )
                        },
                        localGatewayIncidentCount = app?.gatewayIncidentRepository?.incidentsSnapshot()?.size,
                        onExportDemoKeyBundle = if (BuildConfig.DEBUG) {
                            {
                                lifecycleScope.launch {
                                    when (val outcome = app?.exportSharedDemoGatewayKeyBundle()) {
                                        is SecurityOutcome.Success -> {
                                            exportedDemoBundleFlow.value = outcome.value.encodedSharedPackage
                                            gatewayStatusNote.value =
                                                "Exported signed Gateway key bundle (${outcome.value.recipientKeyId.value})."
                                        }
                                        is SecurityOutcome.Failure ->
                                            gatewayStatusNote.value = outcome.failure.safeMessage
                                        null -> gatewayStatusNote.value = "Application uninitialized"
                                    }
                                }
                            }
                        } else {
                            null
                        },
                        onCopyDemoKeyBundle = if (BuildConfig.DEBUG) {
                            { bundle ->
                                copyBundleToClipboard(bundle)
                            }
                        } else {
                            null
                        },
                        onShareDemoKeyBundle = if (BuildConfig.DEBUG) {
                            { bundle ->
                                shareBundleViaChooser(bundle)
                            }
                        } else {
                            null
                        },
                        onImportDemoKeyBundle = if (BuildConfig.DEBUG) {
                            { rawBundle ->
                                lifecycleScope.launch {
                                    when (val outcome = app?.importSharedDemoGatewayKeyBundle(rawBundle)) {
                                        is SecurityOutcome.Success -> {
                                            exportedDemoBundleFlow.value = null
                                            val rec = outcome.value.importedRecord
                                            gatewayStatusNote.value =
                                                "Verified & imported Gateway key ${rec.keyId} (epoch ${rec.keyEpoch})."
                                        }
                                        is SecurityOutcome.Failure ->
                                            gatewayStatusNote.value = "Import rejected: ${outcome.failure.safeMessage}"
                                        null -> gatewayStatusNote.value = "Application uninitialized"
                                    }
                                }
                            }
                        } else {
                            null
                        },
                        onFetchDemoKeyBundleFromUrl = if (BuildConfig.DEBUG) {
                            { url ->
                                lifecycleScope.launch {
                                    when (val outcome = app?.fetchAndImportSharedDemoGatewayKeyBundle(url)) {
                                        is SecurityOutcome.Success -> {
                                            exportedDemoBundleFlow.value = null
                                            val rec = outcome.value.importedRecord
                                            gatewayStatusNote.value =
                                                "Fetched, verified & imported Gateway key ${rec.keyId} (epoch ${rec.keyEpoch})."
                                        }
                                        is SecurityOutcome.Failure ->
                                            gatewayStatusNote.value = "Fetch/import failed: ${outcome.failure.safeMessage}"
                                        null -> gatewayStatusNote.value = "Application uninitialized"
                                    }
                                }
                            }
                        } else {
                            null
                        },
                    ),
                    onEnableLocalDemoTrust = {
                        lifecycleScope.launch {
                            when (val outcome = app?.enableLocalDemoTrustMode()) {
                                is SecurityOutcome.Success -> {
                                    exportedDemoBundleFlow.value = outcome.value.encodedSharedPackage
                                    gatewayStatusNote.value = "Local Demo keys provisioned (Keystore-wrapped, debug-only)."
                                }
                                is SecurityOutcome.Failure ->
                                    gatewayStatusNote.value = outcome.failure.safeMessage
                                null -> gatewayStatusNote.value = "Application uninitialized"
                            }
                        }
                    },
                    onClearLocalDemoTrust = {
                        lifecycleScope.launch {
                            app?.clearLocalDemoTrustMode()
                            exportedDemoBundleFlow.value = null
                            gatewayStatusNote.value = "Cleared Local Demo keys; production fail-closed restored."
                        }
                    },
                    onToggleLocalGatewayServer = { enabled ->
                        if (enabled) {
                            val boundPort = app?.startLocalGatewayServer()
                            gatewayStatusNote.value = if (boundPort != null) {
                                val firstUrl = app.localGatewayState.value.reachableUrls.firstOrNull()
                                    ?: "http://127.0.0.1:$boundPort"
                                "Embedded Gateway HTTP listening ($firstUrl)."
                            } else {
                                "Failed to start Embedded Gateway HTTP server (port busy or uninitialized)."
                            }
                        } else {
                            app?.stopLocalGatewayServer()
                            gatewayStatusNote.value = "Embedded Gateway HTTP server stopped."
                        }
                    },
                    onSaveRemoteGatewayUrl = { url ->
                        val ok = app?.configureRemoteGatewayUrlChecked(url) ?: false
                        val saved = app?.getConfiguredRemoteGatewayUrl().orEmpty()
                        gatewayStatusNote.value = when {
                            !ok -> "Invalid remote Gateway URL (use http://host:port in debug, or https:// in release; no embedded credentials)."
                            saved.isNotEmpty() -> "Remote Gateway URL saved: $saved"
                            else -> "Cleared remote Gateway URL."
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

    private fun copyBundleToClipboard(bundle: String) {
        if (!BuildConfig.DEBUG) return
        copyTextToClipboard(
            label = "RESQNET Signed Gateway Key Bundle",
            value = bundle,
            note = "Copied signed Gateway key bundle to clipboard.",
        )
    }

    private fun copyTextToClipboard(label: String, value: String, note: String) {
        val clipboard = getSystemService(CLIPBOARD_SERVICE) as? ClipboardManager
        if (clipboard == null) {
            gatewayStatusNote.value = "Clipboard service unavailable on this device."
            return
        }
        clipboard.setPrimaryClip(ClipData.newPlainText(label, value))
        gatewayStatusNote.value = note
    }

    private fun shareBundleViaChooser(bundle: String) {
        if (!BuildConfig.DEBUG) return
        val sendIntent = Intent(Intent.ACTION_SEND).apply {
            type = "text/plain"
            putExtra(Intent.EXTRA_SUBJECT, "RESQNET Signed Demo Gateway Key Bundle")
            putExtra(Intent.EXTRA_TEXT, bundle)
        }
        try {
            startActivity(Intent.createChooser(sendIntent, "Share RESQNET Gateway Key Bundle"))
        } catch (_: ActivityNotFoundException) {
            gatewayStatusNote.value = "No share target app available; use Copy Bundle or Fetch from URL."
        }
    }

    private fun readBatteryPercent(): Int? {
        val manager = getSystemService(BATTERY_SERVICE) as? BatteryManager ?: return null
        val pct = manager.getIntProperty(BatteryManager.BATTERY_PROPERTY_CAPACITY)
        return pct.takeIf { it in 0..100 }
    }

    private fun mapDtnToSosDeliveryUpdate(
        dtnState: DtnDeliveryState,
        ackId: String?,
        ackDuplicate: Boolean,
        ackDelivered: Boolean,
    ): SosDeliveryUpdate = when (dtnState) {
        DtnDeliveryState.QUEUED_OFFLINE -> SosDeliveryUpdate(SosDeliveryState.QUEUED_OFFLINE)
        DtnDeliveryState.TRANSMITTING -> SosDeliveryUpdate(SosDeliveryState.TRANSMITTING)
        DtnDeliveryState.FORWARDED_TO_PEER -> SosDeliveryUpdate(SosDeliveryState.FORWARDED_TO_PEER)
        DtnDeliveryState.DELIVERED_TO_GATEWAY -> if (ackDelivered && !ackId.isNullOrBlank()) {
            SosDeliveryUpdate(
                deliveryState = SosDeliveryState.DELIVERED_TO_DASHBOARD,
                acknowledgement = SosGatewayAcknowledgement(
                    acknowledgementId = ackId,
                    isDuplicate = ackDuplicate,
                ),
            )
        } else {
            SosDeliveryUpdate(SosDeliveryState.RECEIVED_BY_GATEWAY)
        }
        DtnDeliveryState.EXPIRED -> SosDeliveryUpdate(SosDeliveryState.EXPIRED)
        DtnDeliveryState.FAILED -> SosDeliveryUpdate(SosDeliveryState.REJECTED_OR_FAILED)
    }
}
