package com.resqnet.app.ui.sos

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
import androidx.compose.material3.Surface
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.runtime.getValue
import androidx.compose.runtime.mutableStateOf
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.runtime.setValue
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.resqnet.app.ui.sos.components.EmergencyCard
import com.resqnet.app.ui.sos.components.LocationStatusCard
import com.resqnet.app.ui.sos.components.SosConfirmationCard
import com.resqnet.app.ui.sos.components.SosHeader
import com.resqnet.app.ui.theme.ResqBackground
import com.resqnet.app.ui.theme.ResqDark
import com.resqnet.app.ui.theme.ResqRed

@Composable
fun SOSHomeScreen(
    modifier: Modifier = Modifier
) {
    var showConfirmation by rememberSaveable { mutableStateOf(false) }
    var sosConfirmed by rememberSaveable { mutableStateOf(false) }
    var selectedEmergency by rememberSaveable { mutableStateOf("") }
    var emergencyMessage by rememberSaveable { mutableStateOf("") }
    val focusManager = LocalFocusManager.current
    val keyboardController = LocalSoftwareKeyboardController.current

    val emergencies = listOf(
        "Medical",
        "Flood",
        "Fire",
        "Other"
    )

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

            emergencies.chunked(2).forEach { rowItems ->
                Row(
                    modifier = Modifier.fillMaxWidth(),
                    horizontalArrangement = Arrangement.spacedBy(12.dp)
                ) {
                    rowItems.forEach { name ->
                        EmergencyCard(
                            name = name,
                            selected = selectedEmergency == name,
                            modifier = Modifier.weight(1f),
                            onClick = {
                                if (selectedEmergency != name) {
                                    selectedEmergency = name
                                    emergencyMessage = ""
                                    showConfirmation = false
                                    sosConfirmed = false
                                }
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
                value = emergencyMessage,
                onValueChange = {
                    emergencyMessage = it
                    showConfirmation = false
                    sosConfirmed = false
                },
                modifier = Modifier.fillMaxWidth(),
                placeholder = {
                    Text("Describe what happened and what help is needed...")
                },
                minLines = 3,
                shape = RoundedCornerShape(14.dp)
            )

            Spacer(modifier = Modifier.height(22.dp))

            // Location status
            LocationStatusCard()

            Spacer(modifier = Modifier.height(24.dp))

            // Prepare SOS button
            Button(
                onClick = {
                    showConfirmation = true
                    sosConfirmed = false
                },
                enabled = selectedEmergency.isNotBlank(),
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

            if (showConfirmation) {
                Spacer(modifier = Modifier.height(16.dp))

                SosConfirmationCard(
                    selectedEmergency = selectedEmergency,
                    emergencyMessage = emergencyMessage,
                    sosConfirmed = sosConfirmed,
                    onConfirm = {
                        focusManager.clearFocus()
                        keyboardController?.hide()
                        sosConfirmed = true
                    },
                    onCancel = {
                        showConfirmation = false
                        sosConfirmed = false
                    }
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
