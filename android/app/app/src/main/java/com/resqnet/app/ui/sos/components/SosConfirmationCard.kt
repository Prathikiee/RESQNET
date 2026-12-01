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
    modifier: Modifier = Modifier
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

            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = ResqConfirmContainer
                )
            ) {
                Text(
                    text = "SOS CONFIRMED LOCALLY — NOT TRANSMITTED",
                    modifier = Modifier.padding(16.dp),
                    color = ResqConfirmText,
                    fontWeight = FontWeight.Bold
                )
            }
        }
    }
}
