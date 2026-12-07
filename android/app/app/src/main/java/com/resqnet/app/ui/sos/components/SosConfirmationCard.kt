package com.resqnet.app.ui.sos.components

import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxWidth
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.material3.Button
import androidx.compose.material3.ButtonDefaults
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.OutlinedButton
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.resqnet.app.domain.sos.SosDeliveryState
import com.resqnet.app.domain.sos.SosSubmissionResult
import com.resqnet.app.ui.theme.ResqConfirmContainer
import com.resqnet.app.ui.theme.ResqConfirmText
import com.resqnet.app.ui.theme.ResqDark
import com.resqnet.app.ui.theme.ResqRed

@Composable
fun SosConfirmationCard(
    selectedEmergency: String,
    emergencyMessage: String,
    sosConfirmed: Boolean,
    onConfirm: () -> Unit,
    onCancel: () -> Unit,
    modifier: Modifier = Modifier,
    deliveryState: SosDeliveryState = if (sosConfirmed) SosDeliveryState.PREPARING_SOS else SosDeliveryState.READY,
    submissionResult: SosSubmissionResult? = null,
    messageId: String? = null,
    isGatewayEncryptionProvisioned: Boolean? = null,
) {
    Column(modifier = modifier.fillMaxWidth()) {
        Card(
            modifier = Modifier.fillMaxWidth(),
            colors = CardDefaults.cardColors(
                containerColor = ResqConfirmContainer
            )
        ) {
            Column(modifier = Modifier.padding(16.dp)) {
                Text(
                    text = "SOS DETAILS READY",
                    color = ResqConfirmText,
                    fontWeight = FontWeight.Bold
                )

                Spacer(modifier = Modifier.height(8.dp))

                Text(
                    text = "Emergency: $selectedEmergency",
                    color = ResqDark,
                )

                Text(
                    text = "Message: ${
                        emergencyMessage.ifBlank {
                            "No additional details"
                        }
                    }",
                    color = ResqDark,
                )

                if (!sosConfirmed) {
                    Spacer(modifier = Modifier.height(12.dp))

                    Text(
                        text = "Review the details before confirming.",
                        fontSize = 12.sp,
                        color = Color.DarkGray
                    )

                    Spacer(modifier = Modifier.height(12.dp))

                    Button(
                        onClick = onConfirm,
                        modifier = Modifier.fillMaxWidth(),
                        colors = ButtonDefaults.buttonColors(
                            containerColor = ResqRed
                        )
                    ) {
                        Text(text = "CONFIRM SOS")
                    }

                    Spacer(modifier = Modifier.height(8.dp))

                    OutlinedButton(
                        onClick = onCancel,
                        modifier = Modifier.fillMaxWidth()
                    ) {
                        Text(text = "CANCEL")
                    }
                }
            }
        }

        if (sosConfirmed) {
            Spacer(modifier = Modifier.height(16.dp))

            val banner = resolveConfirmationBanner(
                deliveryState = deliveryState,
                submissionResult = submissionResult,
                messageId = messageId,
                isGatewayEncryptionProvisioned = isGatewayEncryptionProvisioned,
            )

            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = banner.containerColor,
                ),
            ) {
                Column(modifier = Modifier.padding(16.dp)) {
                    Text(
                        text = banner.headline,
                        color = banner.textColor,
                        fontWeight = FontWeight.Bold,
                    )
                    Spacer(modifier = Modifier.height(6.dp))
                    Text(
                        text = banner.detail,
                        fontSize = 12.sp,
                        color = Color.DarkGray,
                    )
                    if (submissionResult is SosSubmissionResult.Failed) {
                        Spacer(modifier = Modifier.height(10.dp))
                        OutlinedButton(
                            onClick = onCancel,
                            modifier = Modifier.fillMaxWidth(),
                        ) {
                            Text(text = "DISMISS / RESET SOS")
                        }
                    }
                }
            }
        }
    }
}

private data class ConfirmationBanner(
    val headline: String,
    val detail: String,
    val containerColor: Color,
    val textColor: Color,
)

private fun resolveConfirmationBanner(
    deliveryState: SosDeliveryState,
    submissionResult: SosSubmissionResult?,
    messageId: String?,
    isGatewayEncryptionProvisioned: Boolean?,
): ConfirmationBanner {
    val msgSuffix = if (!messageId.isNullOrBlank()) "ID: $messageId • " else ""
    if (submissionResult is SosSubmissionResult.LocalOnly) {
        return ConfirmationBanner(
            headline = "LOCAL PREVIEW ONLY — NO DTN GATEWAY WIRED",
            detail = "${msgSuffix}State: ${deliveryState.name} (not signed, encrypted, or queued to DTN).",
            containerColor = ResqConfirmContainer,
            textColor = ResqConfirmText,
        )
    }
    if (submissionResult is SosSubmissionResult.Failed) {
        val isExpired = deliveryState == SosDeliveryState.EXPIRED
        val headline = when {
            isExpired -> "SOS EXPIRED — NOT DELIVERED"
            !submissionResult.isRetryable -> "SOS REJECTED (NON-RETRYABLE)"
            else -> "SOS SUBMISSION FAILED (FAIL-CLOSED)"
        }
        val detail = when {
            isExpired -> "${msgSuffix}Message TTL expired before submission. Not queued in DTN."
            !submissionResult.isRetryable ->
                "${msgSuffix}Rejected as non-retryable (duplicate ID or invalid/policy failure). Not queued in DTN."
            isGatewayEncryptionProvisioned == false ->
                "${msgSuffix}Gateway encryption key is not provisioned. Provision a Gateway key (or enable Local Demo Keys in Debug builds), then dismiss and re-prepare SOS."
            else ->
                "${msgSuffix}Failed before queueing (retryable). Check Gateway key/storage status, then dismiss and re-prepare SOS."
        }
        return ConfirmationBanner(
            headline = headline,
            detail = detail,
            containerColor = Color(0xFFFDECEA),
            textColor = ResqRed,
        )
    }

    return when (deliveryState) {
        SosDeliveryState.PREPARING_SOS,
        SosDeliveryState.READY,
        -> ConfirmationBanner(
            headline = "SEALING & QUEUEING SOS...",
            detail = "${msgSuffix}Signing (Ed25519), HPKE-sealing, and persisting into local Room DTN queue.",
            containerColor = ResqConfirmContainer,
            textColor = ResqConfirmText,
        )

        SosDeliveryState.QUEUED_OFFLINE -> ConfirmationBanner(
            headline = "QUEUED IN LOCAL DTN (ENCRYPTED)",
            detail = "${msgSuffix}Signed, HPKE-sealed, and persisted in local DTN queue; awaiting nearby peer or Gateway.",
            containerColor = Color(0xFFE8F4FD),
            textColor = ResqDark,
        )

        SosDeliveryState.TRANSMITTING -> ConfirmationBanner(
            headline = "TRANSMITTING VIA MESH",
            detail = "${msgSuffix}Active mesh transfer in progress.",
            containerColor = Color(0xFFE8F4FD),
            textColor = ResqDark,
        )

        SosDeliveryState.FORWARDED_TO_PEER -> ConfirmationBanner(
            headline = "FORWARDED TO PEER",
            detail = "${msgSuffix}Forwarded to a nearby relay peer (awaiting Gateway delivery acknowledgement).",
            containerColor = Color(0xFFE8F4FD),
            textColor = ResqDark,
        )

        SosDeliveryState.RECEIVED_BY_GATEWAY -> ConfirmationBanner(
            headline = "RECEIVED BY GATEWAY",
            detail = "${msgSuffix}Verified & decrypted by Gateway; awaiting Dashboard registration.",
            containerColor = Color(0xFFE6F4EA),
            textColor = Color(0xFF1F6E38),
        )

        SosDeliveryState.DELIVERED_TO_DASHBOARD -> {
            val ack = (submissionResult as? SosSubmissionResult.GatewayAcknowledged)?.acknowledgement
            ConfirmationBanner(
                headline = "DELIVERED TO DASHBOARD",
                detail = "${msgSuffix}Ack: ${ack?.acknowledgementId ?: "confirmed"}${if (ack?.isDuplicate == true) " (duplicate)" else ""}.",
                containerColor = Color(0xFFE6F4EA),
                textColor = Color(0xFF1F6E38),
            )
        }

        SosDeliveryState.EXPIRED,
        SosDeliveryState.REJECTED_OR_FAILED,
        -> ConfirmationBanner(
            headline = "SOS SUBMISSION FAILED (${deliveryState.name})",
            detail = "${msgSuffix}Not delivered.",
            containerColor = Color(0xFFFDECEA),
            textColor = ResqRed,
        )
    }
}
