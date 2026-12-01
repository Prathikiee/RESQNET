package com.resqnet.app.domain.sos

data class SosGatewayAcknowledgement(
    val acknowledgementId: String,
    val isDuplicate: Boolean = false,
) {
    init {
        require(acknowledgementId.isNotBlank()) {
            "acknowledgementId must not be blank"
        }
    }
}

sealed interface SosSubmissionResult {
    val messageId: String
    val deliveryState: SosDeliveryState

    data class LocalOnly(
        override val messageId: String,
    ) : SosSubmissionResult {
        override val deliveryState: SosDeliveryState = SosDeliveryState.PREPARING_SOS

        init {
            require(messageId.isNotBlank()) { "messageId must not be blank" }
        }
    }

    data class QueuedOffline(
        override val messageId: String,
    ) : SosSubmissionResult {
        override val deliveryState: SosDeliveryState = SosDeliveryState.QUEUED_OFFLINE

        init {
            require(messageId.isNotBlank()) { "messageId must not be blank" }
        }
    }

    data class GatewayAcknowledged(
        override val messageId: String,
        override val deliveryState: SosDeliveryState,
        val acknowledgement: SosGatewayAcknowledgement? = null,
    ) : SosSubmissionResult {
        init {
            require(messageId.isNotBlank()) { "messageId must not be blank" }
            require(deliveryState.isConfirmedByGatewayOrDashboard) {
                "GatewayAcknowledged requires RECEIVED_BY_GATEWAY or DELIVERED_TO_DASHBOARD"
            }
            if (deliveryState == SosDeliveryState.DELIVERED_TO_DASHBOARD) {
                require(acknowledgement != null) {
                    "DELIVERED_TO_DASHBOARD requires a SosGatewayAcknowledgement"
                }
            }
        }
    }

    data class Failed(
        override val messageId: String,
        override val deliveryState: SosDeliveryState = SosDeliveryState.REJECTED_OR_FAILED,
        val isRetryable: Boolean = false,
    ) : SosSubmissionResult {
        init {
            require(messageId.isNotBlank()) { "messageId must not be blank" }
            require(
                deliveryState == SosDeliveryState.EXPIRED ||
                    deliveryState == SosDeliveryState.REJECTED_OR_FAILED,
            ) {
                "Failed requires EXPIRED or REJECTED_OR_FAILED"
            }
        }
    }
}
