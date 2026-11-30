
package com.resqnet.app
import androidx.compose.ui.platform.LocalFocusManager
import androidx.compose.ui.platform.LocalSoftwareKeyboardController
import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.material3.Icon
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.MedicalServices
import androidx.compose.material.icons.filled.WaterDrop
import androidx.compose.material.icons.filled.LocalFireDepartment
import androidx.compose.material.icons.filled.ReportProblem
import android.os.Bundle
import androidx.activity.ComponentActivity
import androidx.activity.compose.setContent
import androidx.compose.foundation.background
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.*
import androidx.compose.foundation.rememberScrollState
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.foundation.verticalScroll
import androidx.compose.material3.*
import androidx.compose.runtime.*
import androidx.compose.runtime.saveable.rememberSaveable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.resqnet.app.ui.theme.ResqnetTheme

private val ResqRed = Color(0xFFB32632)
private val ResqDark = Color(0xFF1E2B23)
private val ResqBackground = Color(0xFFF5F7F4)

class MainActivity : ComponentActivity() {
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        setContent {
            ResqnetTheme {
                SOSHomeScreen()
            }
        }
    }
}

@Composable
fun SOSHomeScreen() {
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
        modifier = Modifier.fillMaxSize(),
        color = ResqBackground
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .verticalScroll(rememberScrollState())
                .padding(20.dp)
        ) {
            // Header
            Row(
                verticalAlignment = Alignment.CenterVertically
            ) {
                Box(
                    modifier = Modifier
                        .size(46.dp)
                        .background(ResqRed, RoundedCornerShape(12.dp)),
                    contentAlignment = Alignment.Center
                ) {
                    Text(
                        text = "R",
                        color = Color.White,
                        fontSize = 25.sp,
                        fontWeight = FontWeight.Bold
                    )
                }

                Spacer(modifier = Modifier.width(12.dp))

                Column {
                    Text(
                        text = "RESQNET",
                        fontSize = 21.sp,
                        fontWeight = FontWeight.Bold,
                        color = ResqDark
                    )
                    Text(
                        text = "EMERGENCY NETWORK",
                        fontSize = 10.sp,
                        letterSpacing = 1.5.sp,
                        color = Color.Gray
                    )
                }

                Spacer(modifier = Modifier.weight(1f))

                Text(
                    text = "OFFLINE READY",
                    fontSize = 9.sp,
                    color = ResqDark,
                    fontWeight = FontWeight.Bold,
                    modifier = Modifier
                        .background(
                            Color(0xFFE4EFE5),
                            RoundedCornerShape(20.dp)
                        )
                        .padding(horizontal = 10.dp, vertical = 7.dp)
                )
            }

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
                                selectedEmergency = name
                                showConfirmation = false
                                sosConfirmed = false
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
            Card(
                modifier = Modifier.fillMaxWidth(),
                colors = CardDefaults.cardColors(
                    containerColor = Color.White
                ),
                shape = RoundedCornerShape(14.dp)
            ) {
                Row(
                    modifier = Modifier.padding(16.dp),
                    verticalAlignment = Alignment.CenterVertically
                ) {
                    Text("📍", fontSize = 24.sp)

                    Spacer(modifier = Modifier.width(12.dp))

                    Column {
                        Text(
                            "LOCATION STATUS",
                            fontSize = 11.sp,
                            fontWeight = FontWeight.Bold,
                            color = ResqDark
                        )
                        Text(
                            "Location integration pending",
                            fontSize = 12.sp,
                            color = Color.Gray
                        )
                    }
                }
            }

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

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = Color(0xFFE5F1E6)
                    )
                ) {
                    Column(modifier = Modifier.padding(16.dp)) {
                        Text(
                            "SOS DETAILS READY",
                            color = Color(0xFF246B37),
                            fontWeight = FontWeight.Bold
                        )

                        Spacer(modifier = Modifier.height(8.dp))

                        Text("Emergency: $selectedEmergency")

                        Text(
                            "Message: ${
                                emergencyMessage.ifBlank {
                                    "No additional details"
                                }
                            }"
                        )

                        if (!sosConfirmed) {
                            Spacer(modifier = Modifier.height(12.dp))

                            Text(
                                "Review the details before confirming.",
                                fontSize = 12.sp,
                                color = Color.DarkGray
                            )

                            Spacer(modifier = Modifier.height(12.dp))

                            Button(
                                onClick = {
                                    focusManager.clearFocus()
                                    keyboardController?.hide()
                                    sosConfirmed = true
                                },
                                modifier = Modifier.fillMaxWidth(),
                                colors = ButtonDefaults.buttonColors(
                                    containerColor = ResqRed
                                )
                            ) {
                                Text("CONFIRM SOS")
                            }

                            Spacer(modifier = Modifier.height(8.dp))

                            OutlinedButton(
                                onClick = {
                                    showConfirmation = false
                                    sosConfirmed = false
                                },
                                modifier = Modifier.fillMaxWidth()
                            ) {
                                Text("CANCEL")
                            }
                        }
                    }
                }
            }

            if (sosConfirmed) {
                Spacer(modifier = Modifier.height(16.dp))

                Card(
                    modifier = Modifier.fillMaxWidth(),
                    colors = CardDefaults.cardColors(
                        containerColor = Color(0xFFE5F1E6)
                    )
                ) {
                    Text(
                        "SOS CONFIRMED LOCALLY — NOT TRANSMITTED",
                        modifier = Modifier.padding(16.dp),
                        color = Color(0xFF246B37),
                        fontWeight = FontWeight.Bold
                    )
                }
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


@Composable
fun EmergencyCard(
    name: String,
    selected: Boolean,
    modifier: Modifier = Modifier,
    onClick: () -> Unit
) {
    val icon = when (name.lowercase()) {
        "medical" -> Icons.Filled.MedicalServices
        "flood" -> Icons.Filled.WaterDrop
        "fire" -> Icons.Filled.LocalFireDepartment
        else -> Icons.Filled.ReportProblem
    }

    val borderColor = animateColorAsState(
        targetValue = if (selected) ResqRed else Color(0xFFE1E5E0),
        animationSpec = tween(250),
        label = "border"
    )

    val backgroundColor = animateColorAsState(
        targetValue = if (selected) Color(0xFFFFEEEE) else Color.White,
        animationSpec = tween(250),
        label = "background"
    )

    val iconColor = animateColorAsState(
        targetValue = if (selected) ResqRed else ResqDark,
        animationSpec = tween(250),
        label = "icon"
    )

    val scale = animateFloatAsState(
        targetValue = if (selected) 1.04f else 1f,
        animationSpec = tween(200),
        label = "scale"
    )

    Card(
        modifier = modifier
            .height(105.dp)
            .graphicsLayer {
                scaleX = scale.value
                scaleY = scale.value
            }
            .border(
                width = if (selected) 2.dp else 1.dp,
                color = borderColor.value,
                shape = RoundedCornerShape(14.dp)
            )
            .clickable { onClick() },
        colors = CardDefaults.cardColors(
            containerColor = backgroundColor.value
        ),
        shape = RoundedCornerShape(14.dp)
    ) {
        Column(
            modifier = Modifier
                .fillMaxSize()
                .padding(12.dp),
            verticalArrangement = Arrangement.Center,
            horizontalAlignment = Alignment.CenterHorizontally
        ) {
            Icon(
                imageVector = icon,
                contentDescription = "$name emergency",
                tint = iconColor.value,
                modifier = Modifier.size(30.dp)
            )

            Spacer(modifier = Modifier.height(7.dp))

            Text(
                text = name,
                fontSize = 14.sp,
                fontWeight = FontWeight.SemiBold,
                color = ResqDark
            )
        }
    }
}
