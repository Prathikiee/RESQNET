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
import com.resqnet.app.security.config.TrustConfigurationMode
import com.resqnet.app.security.config.TrustStatusSnapshot
import com.resqnet.app.ui.theme.ResqDark
import com.resqnet.app.ui.theme.ResqRed

data class GatewayUiState(
    val trustStatus: TrustStatusSnapshot,
    val localGatewayRunning: Boolean = false,
    val localGatewayPort: Int? = null,
    val configuredRemoteGatewayUrl: String = "",
    val lastStatusNote: String? = null,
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

            if (state.trustStatus.isDebugBuild) {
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
                            "Listening on port ${state.localGatewayPort} (/api/v1/dashboard)"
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
        }
    }
}
