package com.resqnet.app.ui.sos.components

import androidx.compose.animation.animateColorAsState
import androidx.compose.animation.core.animateFloatAsState
import androidx.compose.animation.core.tween
import androidx.compose.foundation.border
import androidx.compose.foundation.clickable
import androidx.compose.foundation.layout.Arrangement
import androidx.compose.foundation.layout.Column
import androidx.compose.foundation.layout.Spacer
import androidx.compose.foundation.layout.fillMaxSize
import androidx.compose.foundation.layout.height
import androidx.compose.foundation.layout.padding
import androidx.compose.foundation.layout.size
import androidx.compose.foundation.shape.RoundedCornerShape
import androidx.compose.material.icons.Icons
import androidx.compose.material.icons.filled.LocalFireDepartment
import androidx.compose.material.icons.filled.MedicalServices
import androidx.compose.material.icons.filled.ReportProblem
import androidx.compose.material.icons.filled.WaterDrop
import androidx.compose.material3.Card
import androidx.compose.material3.CardDefaults
import androidx.compose.material3.Icon
import androidx.compose.material3.Text
import androidx.compose.runtime.Composable
import androidx.compose.ui.Alignment
import androidx.compose.ui.Modifier
import androidx.compose.ui.graphics.Color
import androidx.compose.ui.graphics.graphicsLayer
import androidx.compose.ui.text.font.FontWeight
import androidx.compose.ui.unit.dp
import androidx.compose.ui.unit.sp
import com.resqnet.app.ui.theme.ResqCardBorder
import com.resqnet.app.ui.theme.ResqCardSelected
import com.resqnet.app.ui.theme.ResqDark
import com.resqnet.app.ui.theme.ResqRed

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
        targetValue = if (selected) ResqRed else ResqCardBorder,
        animationSpec = tween(250),
        label = "border"
    )

    val backgroundColor = animateColorAsState(
        targetValue = if (selected) ResqCardSelected else Color.White,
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
