package com.resqnet.app.ui.mesh

import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Row
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.width
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Switch
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.resqnet.app.mesh.permissions.TransportPermissionState
import com.resqnet.app.ui.theme.ResqDark
import com.resqnet.app.ui.theme.ResqRed

@Composable
fun MeshStatusAndPermissionsCard(
    state: MeshPermissionUiState,
    onToggleBle: (Boolean) -> Unit,
    onToggleWifiDirect: (Boolean) -> Unit,
    onRequestPermissions: () -> Unit,
    onOpenAppSettings: () -> Unit,
    modifier: Modifier = Modifier,
) {
    Card(
        modifier = modifier.fillMaxWidth(),
        colors = CardDefaults.cardColors(containerColor = Color.White),
        shape = RoundedCornerShape(14.dp),
    ) {
        Column(modifier = Modifier.padding(16.dp)) {
            Text(
                text = "Mesh Relay Sharing",
                fontSize = 15.sp,
                fontWeight = FontWeight.Bold,
                color = ResqDark,
            )

            Spacer(modifier = Modifier.height(4.dp))

            Text(
                text = formatMeshSummary(state),
                fontSize = 12.sp,
                color = if (state.lastSuspendedTransport != null || state.shouldShowOpenSettings) {
                    ResqRed
                } else {
                    Color.Gray
                },
            )

            Spacer(modifier = Modifier.height(10.dp))

            TransportToggleRow(
                title = "BLE Mesh Relay",
                subtitle = formatTransportSubtitle(
                    enabled = state.enabledTransports.bleEnabled,
                    running = state.bleRunning,
                    permissionState = state.blePermissionState,
                    missingPermissions = state.bleMissingPermissions,
                ),
                checked = state.enabledTransports.bleEnabled,
                onCheckedChange = onToggleBle,
            )

            Spacer(modifier = Modifier.height(6.dp))

            TransportToggleRow(
                title = "Wi-Fi Direct Relay",
                subtitle = formatTransportSubtitle(
                    enabled = state.enabledTransports.wifiDirectEnabled,
                    running = state.wifiDirectRunning,
                    permissionState = state.wifiDirectPermissionState,
                    missingPermissions = state.wifiDirectMissingPermissions,
                ),
                checked = state.enabledTransports.wifiDirectEnabled,
                onCheckedChange = onToggleWifiDirect,
            )

            if (state.canRequestViaDialog) {
                Spacer(modifier = Modifier.height(10.dp))
                Text(
                    text = formatPermissionRationale(state),
                    fontSize = 11.sp,
                    color = Color.DarkGray,
                )
                Spacer(modifier = Modifier.height(8.dp))
                OutlinedButton(
                    onClick = onRequestPermissions,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "Allow Mesh Permissions",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }

            if (state.shouldShowOpenSettings) {
                Spacer(modifier = Modifier.height(8.dp))
                Text(
                    text = "Mesh permissions were permanently denied. Open Settings to allow nearby relay sharing.",
                    fontSize = 11.sp,
                    color = ResqRed,
                )
                Spacer(modifier = Modifier.height(6.dp))
                OutlinedButton(
                    onClick = onOpenAppSettings,
                    modifier = Modifier.fillMaxWidth(),
                ) {
                    Text(
                        text = "Open Mesh Settings",
                        fontSize = 13.sp,
                        fontWeight = FontWeight.SemiBold,
                    )
                }
            }
        }
    }
}

@Composable
private fun TransportToggleRow(
    title: String,
    subtitle: String,
    checked: Boolean,
    onCheckedChange: (Boolean) -> Unit,
) {
    Row(
        modifier = Modifier.fillMaxWidth(),
        horizontalArrangement = Arrangement.SpaceBetween,
        verticalAlignment = Alignment.CenterVertically,
    ) {
        Column(modifier = Modifier.weight(1f)) {
            Text(
                text = title,
                fontSize = 13.sp,
                fontWeight = FontWeight.SemiBold,
                color = ResqDark,
            )
            Text(
                text = subtitle,
                fontSize = 11.sp,
                color = Color.Gray,
            )
        }
        Spacer(modifier = Modifier.width(12.dp))
        Switch(
            checked = checked,
            onCheckedChange = onCheckedChange,
        )
    }
}

private fun formatMeshSummary(state: MeshPermissionUiState): String {
    if (!state.enabledTransports.anyEnabled) {
        return "Both mesh transports are turned off"
    }
    if (state.lastSuspendedTransport != null) {
        val label = if (state.lastSuspendedTransport == "BLE") "BLE Mesh" else "Wi-Fi Direct"
        return "$label paused because required permission was revoked"
    }
    if (state.bleRunning && state.wifiDirectRunning) {
        return "BLE and Wi-Fi Direct mesh relays active"
    }
    if (state.bleRunning || state.wifiDirectRunning) {
        val activeName = if (state.bleRunning) "BLE Mesh" else "Wi-Fi Direct"
        return if (state.missingPermissionsToRequest.isNotEmpty()) {
            "$activeName active • Additional transport permission needed"
        } else {
            "$activeName active"
        }
    }
    return when {
        state.shouldShowOpenSettings -> "Permission denied permanently • Enable in Settings"
        state.missingPermissionsToRequest.isNotEmpty() -> "Grant permission to start offline mesh relay"
        else -> "Waiting for radio or lifecycle readiness"
    }
}

private fun formatTransportSubtitle(
    enabled: Boolean,
    running: Boolean,
    permissionState: TransportPermissionState,
    missingPermissions: List<String>,
): String {
    if (!enabled) return "Disabled"
    if (running) return "Active"
    return when (permissionState) {
        TransportPermissionState.GRANTED -> "Permission granted • Standby"
        TransportPermissionState.PARTIALLY_GRANTED ->
            "Partially granted (${missingPermissions.size} permission(s) missing)"
        TransportPermissionState.DENIED -> "Permission denied • Tap Allow Mesh Permissions"
        TransportPermissionState.PERMANENTLY_DENIED -> "Permanently denied • Enable in Settings"
        TransportPermissionState.NOT_REQUESTED -> "Requires nearby device access"
        TransportPermissionState.DISABLED -> "Disabled"
    }
}

private fun formatPermissionRationale(state: MeshPermissionUiState): String {
    val neededLabels = state.requestablePermissions.map { permission ->
        permission.substringAfterLast('.')
    }
    return "RESQNET requests only the permissions required by enabled transports: ${neededLabels.joinToString(", ")}"
}
