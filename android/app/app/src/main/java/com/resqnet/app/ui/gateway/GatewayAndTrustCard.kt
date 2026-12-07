package com.resqnet.app.ui.gateway

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.OutlinedTextField
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.resqnet.app.BuildConfig
import com.resqnet.app.gateway.GatewayDtnQueueTelemetry
import com.resqnet.app.security.config.TrustConfigurationMode
import com.resqnet.app.security.config.TrustStatusSnapshot
import com.resqnet.app.ui.theme.ResqDark
import com.resqnet.app.ui.theme.ResqRed

data class GatewayOutboxItemUi(
    val messageId: String,
    val deliveryStateLabel: String,
    val acknowledgementId: String? = null,
    val retryCount: Int = 0,
)

data class GatewayUiState(
    val trustStatus: TrustStatusSnapshot,
    val localGatewayRunning: Boolean = false,
    val localGatewayPort: Int? = null,
    val localGatewayLanExposed: Boolean = false,
    val localGatewayUrls: List<String> = emptyList(),
    val configuredRemoteGatewayUrl: String = "",
    val lastStatusNote: String? = null,
    val exportedDemoKeyBundle: String? = null,
    val onExportDemoKeyBundle: (() -> Unit)? = null,
    val onCopyDemoKeyBundle: ((String) -> Unit)? = null,
    val onShareDemoKeyBundle: ((String) -> Unit)? = null,
    val onImportDemoKeyBundle: ((String) -> Unit)? = null,
    val onFetchDemoKeyBundleFromUrl: ((String) -> Unit)? = null,
    val onToggleLocalGatewayLanExposure: ((Boolean) -> Unit)? = null,
    val onCopyDashboardGatewayUrl: ((String) -> Unit)? = null,
    val dtnTelemetry: GatewayDtnQueueTelemetry? = null,
    val recentOutboxItems: List<GatewayOutboxItemUi> = emptyList(),
    val localGatewayIncidentCount: Int? = null,
)

@Composable
fun GatewayAndTrustCard(
    state: GatewayUiState,
    onEnableLocalDemoTrust: () -> Unit,
    onClearLocalDemoTrust: () -> Unit,
    onToggleLocalGatewayServer: (Boolean) -> Unit,
    onSaveRemoteGatewayUrl: (String) -> Unit,
    onFlushGatewayNow: () -> Unit,
    modifier: Modifier = Modifier,
) {
    var remoteUrlInput by rememberSaveable(state.configuredRemoteGatewayUrl) {
        mutableStateOf(state.configuredRemoteGatewayUrl)
    }
    var importBundleInput by rememberSaveable { mutableStateOf("") }

    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = Color.White),
        shape = RoundedCornerShape(14.dp),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = "Security Trust & Gateway Bridge",
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                color = ResqDark,
            )

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = state.trustStatus.statusSummary,
                fontSize = 12.sp,
                color = when (state.trustStatus.mode) {
                    TrustConfigurationMode.PRODUCTION_PROVISIONED -> Color(0xFF1F6E38)
                    TrustConfigurationMode.LOCAL_DEMO_GENERATED -> Color(0xFF195E83)
                    TrustConfigurationMode.PRODUCTION_FAIL_CLOSED -> ResqRed
                },
                fontWeight = FontWeight.SemiBold,
            )

            if (
                BuildConfig.DEBUG &&
                state.trustStatus.isDebugBuild &&
                state.trustStatus.mode != TrustConfigurationMode.PRODUCTION_PROVISIONED
            ) {
                Spacer(modifier = Modifier.height(8.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(8.dp),
                ) {
                    if (state.trustStatus.mode == TrustConfigurationMode.PRODUCTION_FAIL_CLOSED) {
                        Button(
                            onClick = onEnableLocalDemoTrust,
                            modifier = Modifier.weight(1f),
                            colors = ButtonDefaults.buttonColors(containerColor = ResqDark),
                        ) {
                            Text("Enable Local Demo Keys (Debug Only)", fontSize = 12.sp)
                        }
                    } else if (state.trustStatus.mode == TrustConfigurationMode.LOCAL_DEMO_GENERATED) {
                        OutlinedButton(
                            onClick = onClearLocalDemoTrust,
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Clear Demo Keys", fontSize = 12.sp)
                        }
                    }
                    state.onExportDemoKeyBundle?.let { onExport ->
                        OutlinedButton(
                            onClick = onExport,
                            modifier = Modifier.weight(1f),
                        ) {
                            Text("Export / Share Gateway Key", fontSize = 12.sp)
                        }
                    }
                }

                if (state.trustStatus.mode == TrustConfigurationMode.LOCAL_DEMO_GENERATED) {
                    Spacer(modifier = Modifier.height(4.dp))
                    Text(
                        text = if (state.trustStatus.localGatewayDecryptionReady) {
                            "Device Role: Gateway · Holds private X25519 key (decrypt & export ready)"
                        } else {
                            "Device Role: Sender / Relay · Holds verified Gateway public key (encrypt-only)"
                        },
                        fontSize = 11.sp,
                        color = Color(0xFF195E83),
                    )
                }

                state.exportedDemoKeyBundle?.takeIf { it.isNotBlank() }?.let { exportedBundle ->
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = exportedBundle,
                        onValueChange = {},
                        readOnly = true,
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Exported Signed Bundle (Public Only)", fontSize = 11.sp) },
                    )
                    if (state.localGatewayRunning && state.localGatewayPort != null) {
                        Spacer(modifier = Modifier.height(4.dp))
                        Text(
                            text = "Debug LAN bundle URL: http://<gateway-ip>:${state.localGatewayPort}/api/v1/demo/gateway-key-bundle",
                            fontSize = 10.sp,
                            color = Color.DarkGray,
                        )
                    }
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        state.onCopyDemoKeyBundle?.let { onCopy ->
                            OutlinedButton(
                                onClick = { onCopy(exportedBundle) },
                                modifier = Modifier.weight(1f),
                            ) {
                                Text("Copy Bundle", fontSize = 12.sp)
                            }
                        }
                        state.onShareDemoKeyBundle?.let { onShare ->
                            OutlinedButton(
                                onClick = { onShare(exportedBundle) },
                                modifier = Modifier.weight(1f),
                            ) {
                                Text("Share Bundle", fontSize = 12.sp)
                            }
                        }
                    }
                }

                if (state.onImportDemoKeyBundle != null || state.onFetchDemoKeyBundleFromUrl != null) {
                    Spacer(modifier = Modifier.height(8.dp))
                    OutlinedTextField(
                        value = importBundleInput,
                        onValueChange = { importBundleInput = it },
                        maxLines = 4,
                        modifier = Modifier.fillMaxWidth(),
                        label = { Text("Paste Signed Key Bundle (RESQNET-DEMO-PROVISION-V1)", fontSize = 11.sp) },
                        placeholder = { Text("{\"format\":\"RESQNET-DEMO-PROVISION-V1\", ...}", fontSize = 11.sp) },
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Row(
                        modifier = Modifier.fillMaxWidth(),
                        horizontalArrangement = Arrangement.spacedBy(8.dp),
                    ) {
                        state.onImportDemoKeyBundle?.let { onImport ->
                            Button(
                                onClick = { onImport(importBundleInput) },
                                enabled = importBundleInput.isNotBlank(),
                                modifier = Modifier.weight(1f),
                                colors = ButtonDefaults.buttonColors(containerColor = ResqDark),
                            ) {
                                Text("Import & Verify Bundle", fontSize = 12.sp)
                            }
                        }
                        state.onFetchDemoKeyBundleFromUrl?.let { onFetch ->
                            OutlinedButton(
                                onClick = { onFetch(remoteUrlInput) },
                                enabled = remoteUrlInput.isNotBlank(),
                                modifier = Modifier.weight(1f),
                            ) {
                                Text("Fetch from URL", fontSize = 12.sp)
                            }
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                verticalAlignment = Alignment.CenterVertically,
                horizontalArrangement = Arrangement.SpaceBetween,
            ) {
                Column(modifier = Modifier.weight(1f)) {
                    Text(
                        text = "Embedded Local Gateway HTTP",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = ResqDark,
                    )
                    Text(
                        text = if (state.localGatewayRunning && state.localGatewayPort != null) {
                            val modeLabel = if (state.localGatewayLanExposed) "LAN 0.0.0.0" else "Loopback 127.0.0.1"
                            "Listening on port ${state.localGatewayPort} ($modeLabel · /api/v1/dashboard)"
                        } else {
                            "Stopped · Enable to act as local RESQNET Gateway"
                        },
                        fontSize = 11.sp,
                        color = Color.Gray,
                    )
                }
                Switch(
                    checked = state.localGatewayRunning,
                    onCheckedChange = onToggleLocalGatewayServer,
                )
            }

            state.onToggleLocalGatewayLanExposure?.let { onToggleLan ->
                Spacer(modifier = Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Column(modifier = Modifier.weight(1f)) {
                        Text(
                            text = "Expose Gateway on Wi-Fi LAN",
                            fontSize = 12.sp,
                            fontWeight = FontWeight.Medium,
                            color = ResqDark,
                        )
                        Text(
                            text = if (state.localGatewayLanExposed) {
                                "0.0.0.0 · Reachable from laptop dashboard on same Wi-Fi/hotspot"
                            } else {
                                "127.0.0.1 · Local device access only"
                            },
                            fontSize = 10.sp,
                            color = Color.Gray,
                        )
                    }
                    Switch(
                        checked = state.localGatewayLanExposed,
                        onCheckedChange = onToggleLan,
                    )
                }
            }

            if (state.localGatewayRunning && state.localGatewayUrls.isNotEmpty()) {
                val primaryUrl = state.localGatewayUrls.first()
                Spacer(modifier = Modifier.height(6.dp))
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    verticalAlignment = Alignment.CenterVertically,
                    horizontalArrangement = Arrangement.SpaceBetween,
                ) {
                    Text(
                        text = "Dashboard URL: $primaryUrl",
                        fontSize = 11.sp,
                        fontWeight = FontWeight.SemiBold,
                        color = Color(0xFF195E83),
                        modifier = Modifier.weight(1f),
                    )
                    state.onCopyDashboardGatewayUrl?.let { onCopyUrl ->
                        OutlinedButton(onClick = { onCopyUrl(primaryUrl) }) {
                            Text("Copy URL", fontSize = 11.sp)
                        }
                    }
                }
            }

            Spacer(modifier = Modifier.height(10.dp))

            OutlinedTextField(
                value = remoteUrlInput,
                onValueChange = { remoteUrlInput = it },
                modifier = Modifier.fillMaxWidth(),
                singleLine = true,
                label = { Text("Remote Gateway URL (optional)", fontSize = 12.sp) },
                placeholder = { Text("http://192.168.1.10:8080", fontSize = 12.sp) },
            )

            Spacer(modifier = Modifier.height(8.dp))

            Row(
                modifier = Modifier.fillMaxWidth(),
                horizontalArrangement = Arrangement.spacedBy(8.dp),
            ) {
                OutlinedButton(
                    onClick = { onSaveRemoteGatewayUrl(remoteUrlInput) },
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Save Gateway URL", fontSize = 12.sp)
                }
                OutlinedButton(
                    onClick = onFlushGatewayNow,
                    modifier = Modifier.weight(1f),
                ) {
                    Text("Upload Queued SOS", fontSize = 12.sp)
                }
            }

            if (!state.lastStatusNote.isNullOrBlank()) {
                Spacer(modifier = Modifier.height(6.dp))
                Text(
                    text = state.lastStatusNote,
                    fontSize = 11.sp,
                    color = Color.DarkGray,
                )
            }

            if (state.dtnTelemetry != null || state.recentOutboxItems.isNotEmpty() || state.localGatewayIncidentCount != null) {
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = "DTN Queue & Delivery Telemetry",
                    fontSize = 12.sp,
                    fontWeight = FontWeight.SemiBold,
                    color = ResqDark,
                )
                state.dtnTelemetry?.let { t ->
                    Text(
                        text = "Total ${t.totalEnvelopes} · Queued ${t.queuedOfflineCount} · Tx ${t.transmittingCount} · Forwarded ${t.forwardedToPeerCount} · Gateway ${t.deliveredToGatewayCount} · Failed/Exp ${t.failedCount + t.expiredCount}",
                        fontSize = 11.sp,
                        color = Color.DarkGray,
                    )
                }
                state.localGatewayIncidentCount?.let { count ->
                    if (state.localGatewayRunning || count > 0) {
                        Text(
                            text = "Local Gateway verified incidents: $count",
                            fontSize = 11.sp,
                            color = Color(0xFF1F6E38),
                        )
                    }
                }
                state.recentOutboxItems.take(3).forEach { item ->
                    val ackSuffix = item.acknowledgementId?.let { " · Ack $it" } ?: ""
                    val retrySuffix = if (item.retryCount > 0) " · retries=${item.retryCount}" else ""
                    Text(
                        text = "• ${item.messageId}: ${item.deliveryStateLabel}$ackSuffix$retrySuffix",
                        fontSize = 11.sp,
                        color = Color(0xFF334036),
                    )
                }
            }
        }
    }
}
