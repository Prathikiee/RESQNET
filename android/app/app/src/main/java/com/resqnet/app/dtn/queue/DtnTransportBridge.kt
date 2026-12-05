package com.resqnet.app.dtn.queue

import com.resqnet.app.dtn.model.DtnEnvelope

/**
 * Decoupled integration boundary between DTN storage/queue and Mesh Transport (Prathik's module).
 *
 * Implementations guarantee atomic state transitions and persistent store-carry-forward
 * semantics across BLE and Wi-Fi Direct disconnections and application restarts.
 */
interface DtnTransportBridge {
    /**
     * Purges expired envelopes and returns up to [limit] eligible `QUEUED_OFFLINE` envelopes
     * ordered by descending priority (`CRITICAL` -> `URGENT` -> `ROUTINE`) and ascending TTL expiry.
     */
    suspend fun getPendingEnvelopesForTransmission(limit: Int): List<DtnEnvelope>

    /**
     * Atomically claims an eligible, non-expired `QUEUED_OFFLINE` envelope for transmission
     * by transitioning it to `TRANSMITTING`. Returns `true` if claimed, `false` otherwise.
     */
    suspend fun onTransmissionStarted(messageId: String): Boolean

    /**
     * Records successful transmission of a `TRANSMITTING` envelope.
     * Transitions to `DELIVERED_TO_GATEWAY` when [reachedGateway] is `true`, or
     * `FORWARDED_TO_PEER` when relayed to an intermediary mesh peer.
     */
    suspend fun onTransmissionSuccess(messageId: String, reachedGateway: Boolean)

    /**
     * Records a failed or timed-out transmission attempt for a `TRANSMITTING` envelope.
     * Schedules exponential retry backoff in `QUEUED_OFFLINE`, transitions to `FAILED` once
     * `maxRetries` is reached, or marks `EXPIRED` if TTL has elapsed.
     */
    suspend fun onTransmissionFailed(messageId: String)
}
