package com.resqnet.app.domain.sos

data class SosDraft(
    val messageId: String,
    val category: EmergencyCategory,
    val description: String,
    val creationTimeMillis: Long,
    val location: SosLocation = SosLocation.unavailable(),
    val batteryLevelPercent: Int? = null,
)
