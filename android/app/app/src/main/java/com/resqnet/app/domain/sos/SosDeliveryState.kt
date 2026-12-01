package com.resqnet.app.domain.sos

enum class SosDeliveryState {
    READY,
    PREPARING_SOS,
    QUEUED_OFFLINE,
    TRANSMITTING,
    FORWARDED_TO_PEER,
    RECEIVED_BY_GATEWAY,
    DELIVERED_TO_DASHBOARD,
    EXPIRED,
    REJECTED_OR_FAILED,
    ;

    val isConfirmedByGatewayOrDashboard: Boolean
        get() = this == RECEIVED_BY_GATEWAY || this == DELIVERED_TO_DASHBOARD
}
