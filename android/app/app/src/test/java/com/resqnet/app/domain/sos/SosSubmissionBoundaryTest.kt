package com.resqnet.app.domain.sos

import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertNotNull
import org.junit.Assert.assertNull
import org.junit.Assert.assertThrows
import org.junit.Assert.assertTrue
import org.junit.Test

class SosSubmissionBoundaryTest {

    @Test
    fun deliveryStates_includeAllDocumentedStatesAndDistinguishGatewayConfirmation() {
        val expectedStates = listOf(
            SosDeliveryState.READY,
            SosDeliveryState.PREPARING_SOS,
            SosDeliveryState.QUEUED_OFFLINE,
            SosDeliveryState.TRANSMITTING,
            SosDeliveryState.FORWARDED_TO_PEER,
            SosDeliveryState.RECEIVED_BY_GATEWAY,
            SosDeliveryState.DELIVERED_TO_DASHBOARD,
            SosDeliveryState.EXPIRED,
            SosDeliveryState.REJECTED_OR_FAILED,
        )

        assertEquals(expectedStates, SosDeliveryState.entries)
        assertFalse(SosDeliveryState.READY.isConfirmedByGatewayOrDashboard)
        assertFalse(SosDeliveryState.PREPARING_SOS.isConfirmedByGatewayOrDashboard)
        assertFalse(SosDeliveryState.QUEUED_OFFLINE.isConfirmedByGatewayOrDashboard)
        assertFalse(SosDeliveryState.TRANSMITTING.isConfirmedByGatewayOrDashboard)
        assertFalse(SosDeliveryState.FORWARDED_TO_PEER.isConfirmedByGatewayOrDashboard)
        assertTrue(SosDeliveryState.RECEIVED_BY_GATEWAY.isConfirmedByGatewayOrDashboard)
        assertTrue(SosDeliveryState.DELIVERED_TO_DASHBOARD.isConfirmedByGatewayOrDashboard)
        assertFalse(SosDeliveryState.EXPIRED.isConfirmedByGatewayOrDashboard)
        assertFalse(SosDeliveryState.REJECTED_OR_FAILED.isConfirmedByGatewayOrDashboard)
    }

    @Test
    fun submissionResultOutcomes_separateLocalPreparationFromGatewayAcknowledgement() {
        val localOnly = SosSubmissionResult.LocalOnly(messageId = "msg-1")
        assertEquals(SosDeliveryState.PREPARING_SOS, localOnly.deliveryState)
        assertFalse(localOnly.deliveryState.isConfirmedByGatewayOrDashboard)

        val queued = SosSubmissionResult.QueuedOffline(messageId = "msg-2")
        assertEquals(SosDeliveryState.QUEUED_OFFLINE, queued.deliveryState)
        assertFalse(queued.deliveryState.isConfirmedByGatewayOrDashboard)

        val gatewayReceived = SosSubmissionResult.GatewayAcknowledged(
            messageId = "msg-3",
            deliveryState = SosDeliveryState.RECEIVED_BY_GATEWAY,
            acknowledgement = null,
        )
        assertEquals(SosDeliveryState.RECEIVED_BY_GATEWAY, gatewayReceived.deliveryState)
        assertNull(gatewayReceived.acknowledgement)

        val dashboardDelivered = SosSubmissionResult.GatewayAcknowledged(
            messageId = "msg-4",
            deliveryState = SosDeliveryState.DELIVERED_TO_DASHBOARD,
            acknowledgement = SosGatewayAcknowledgement(
                acknowledgementId = "ack-001",
                isDuplicate = true,
            ),
        )
        assertEquals(SosDeliveryState.DELIVERED_TO_DASHBOARD, dashboardDelivered.deliveryState)
        assertNotNull(dashboardDelivered.acknowledgement)
        assertEquals("ack-001", dashboardDelivered.acknowledgement?.acknowledgementId)
        assertTrue(dashboardDelivered.acknowledgement?.isDuplicate == true)

        val expired = SosSubmissionResult.Failed(
            messageId = "msg-5",
            deliveryState = SosDeliveryState.EXPIRED,
            isRetryable = false,
        )
        assertEquals(SosDeliveryState.EXPIRED, expired.deliveryState)
        assertFalse(expired.isRetryable)
    }

    @Test
    fun submissionResultValidation_rejectsInconsistentStatesAndBlankIds() {
        assertThrows(IllegalArgumentException::class.java) {
            SosSubmissionResult.LocalOnly(messageId = "  ")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosGatewayAcknowledgement(acknowledgementId = "")
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosSubmissionResult.GatewayAcknowledged(
                messageId = "msg-1",
                deliveryState = SosDeliveryState.QUEUED_OFFLINE,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosSubmissionResult.GatewayAcknowledged(
                messageId = "msg-1",
                deliveryState = SosDeliveryState.DELIVERED_TO_DASHBOARD,
                acknowledgement = null,
            )
        }
        assertThrows(IllegalArgumentException::class.java) {
            SosSubmissionResult.Failed(
                messageId = "msg-1",
                deliveryState = SosDeliveryState.DELIVERED_TO_DASHBOARD,
            )
        }
    }

    @Test
    fun localOnlyGateway_preservesDraftWithoutFalseGatewayOrDashboardAcknowledgement() = runBlocking {
        val gateway: SosSubmissionGateway = LocalOnlySosSubmissionGateway()
        val draft = SosDraftFactory(
            timeProvider = { 1793085339000L },
            messageIdProvider = { "local-draft-1" },
        ).create(
            category = EmergencyCategory.MEDICAL,
            description = "Local SOS test",
            location = SosLocation.unavailable(),
        )

        val result = gateway.submit(draft)

        assertTrue(result is SosSubmissionResult.LocalOnly)
        assertEquals("local-draft-1", result.messageId)
        assertEquals(SosDeliveryState.PREPARING_SOS, result.deliveryState)
        assertFalse(result.deliveryState.isConfirmedByGatewayOrDashboard)
    }
}
