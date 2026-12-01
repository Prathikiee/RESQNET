package com.resqnet.app.domain.sos

import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test
import java.util.UUID

class SosDraftFactoryTest {

    @Test
    fun create_withDeterministicProviders_populatesAllFieldsAndTrimsDescription() {
        val factory = SosDraftFactory(
            timeProvider = { 1793085339000L },
            messageIdProvider = { "fixed-uuid-1234" },
        )
        val location = SosLocation(
            status = LocationStatus.AVAILABLE,
            latitude = 12.97,
            longitude = 77.59,
            accuracyMeters = 5.0,
        )

        val draft = factory.create(
            category = EmergencyCategory.MEDICAL,
            description = "  Person collapsed near gate  ",
            location = location,
            batteryLevelPercent = 75,
        )

        assertEquals("fixed-uuid-1234", draft.messageId)
        assertEquals(EmergencyCategory.MEDICAL, draft.category)
        assertEquals("Person collapsed near gate", draft.description)
        assertEquals(1793085339000L, draft.creationTimeMillis)
        assertEquals(location, draft.location)
        assertEquals(75, draft.batteryLevelPercent)
    }

    @Test
    fun create_withDefaults_generatesUniqueValidUuidAndUnavailableLocation() {
        val factory = SosDraftFactory()

        val first = factory.create(
            category = EmergencyCategory.FIRE,
            description = "Smoke on second floor",
        )
        val second = factory.create(
            category = EmergencyCategory.FIRE,
            description = "Smoke on second floor",
        )

        assertNotEquals(first.messageId, second.messageId)
        assertEquals(first.messageId, UUID.fromString(first.messageId).toString())
        assertEquals(LocationStatus.UNAVAILABLE, first.location.status)
        assertNull(first.batteryLevelPercent)
        assertTrue(first.creationTimeMillis > 0L)
    }

    @Test
    fun create_invalidInputs_areRejected() {
        val blankIdFactory = SosDraftFactory(
            timeProvider = { 1000L },
            messageIdProvider = { "   " },
        )
        assertThrows(IllegalArgumentException::class.java) {
            blankIdFactory.create(category = EmergencyCategory.OTHER, description = "Help")
        }

        val negativeTimeFactory = SosDraftFactory(
            timeProvider = { -1L },
            messageIdProvider = { "id-1" },
        )
        assertThrows(IllegalArgumentException::class.java) {
            negativeTimeFactory.create(category = EmergencyCategory.OTHER, description = "Help")
        }

        val validFactory = SosDraftFactory(
            timeProvider = { 1000L },
            messageIdProvider = { "id-1" },
        )
        assertThrows(IllegalArgumentException::class.java) {
            validFactory.create(
                category = EmergencyCategory.FLOOD,
                description = "Rising water",
                batteryLevelPercent = 101,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            validFactory.create(
                category = EmergencyCategory.FLOOD,
                description = "Rising water",
                batteryLevelPercent = -1,
            )
        }
    }

    @Test
    fun create_boundaryBatteryAndTimestampValues_areAccepted() {
        val factory = SosDraftFactory(
            timeProvider = { 0L },
            messageIdProvider = { "boundary-id" },
        )

        val minBatteryDraft = factory.create(
            category = EmergencyCategory.MEDICAL,
            description = "Low battery",
            batteryLevelPercent = 0,
        )
        val maxBatteryDraft = factory.create(
            category = EmergencyCategory.MEDICAL,
            description = "Full battery",
            batteryLevelPercent = 100,
        )

        assertEquals(0L, minBatteryDraft.creationTimeMillis)
        assertEquals(0, minBatteryDraft.batteryLevelPercent)
        assertEquals(100, maxBatteryDraft.batteryLevelPercent)
    }

    @Test
    fun create_whitespaceOnlyDescription_becomesEmptyString() {
        val factory = SosDraftFactory(
            timeProvider = { 1000L },
            messageIdProvider = { "whitespace-id" },
        )

        val draft = factory.create(
            category = EmergencyCategory.OTHER,
            description = "   \t\n  ",
        )

        assertEquals("", draft.description)
    }
}
