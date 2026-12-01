package com.resqnet.app.domain.sos

import java.util.UUID

fun interface TimeProvider {
    fun currentTimeMillis(): Long
}

fun interface MessageIdProvider {
    fun generateId(): String
}

class SosDraftFactory(
    private val timeProvider: TimeProvider = TimeProvider { System.currentTimeMillis() },
    private val messageIdProvider: MessageIdProvider = MessageIdProvider { UUID.randomUUID().toString() },
) {
    fun create(
        category: EmergencyCategory,
        description: String,
        location: SosLocation = SosLocation.unavailable(),
        batteryLevelPercent: Int? = null,
    ): SosDraft {
        val messageId = messageIdProvider.generateId()
        require(messageId.isNotBlank()) { "messageId must not be blank" }

        val creationTimeMillis = timeProvider.currentTimeMillis()
        require(creationTimeMillis >= 0L) { "creationTimeMillis must be >= 0" }

        batteryLevelPercent?.let {
            require(it in 0..100) { "batteryLevelPercent must be in 0..100 when supplied" }
        }

        return SosDraft(
            messageId = messageId,
            category = category,
            description = description.trim(),
            creationTimeMillis = creationTimeMillis,
            location = location,
            batteryLevelPercent = batteryLevelPercent,
        )
    }
}
