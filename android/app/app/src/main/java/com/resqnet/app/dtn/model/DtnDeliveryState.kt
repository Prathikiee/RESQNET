package com.resqnet.app.dtn.model

/**
 * Lifecycle and delivery tracking state for DTN envelopes.
 */
enum class DtnDeliveryState {
    /** Stored locally in DTN queue, waiting for suitable radio connection or peer. */
    QUEUED_OFFLINE,

    /** Active transmission/forwarding attempt in progress over transport layer. */
    TRANSMITTING,

    /** Successfully forwarded to a peer mesh node for store-carry-forward relay. */
    FORWARDED_TO_PEER,

    /** Reached final destination or authorized gateway node. */
    DELIVERED_TO_GATEWAY,

    /** Message creation TTL expired before successful delivery. */
    EXPIRED,

    /** Exceeded maximum retry attempts or permanently dropped. */
    FAILED;

    companion object {
        fun fromString(value: String): DtnDeliveryState = try {
            valueOf(value)
        } catch (_: Exception) {
            QUEUED_OFFLINE
        }
    }
}
