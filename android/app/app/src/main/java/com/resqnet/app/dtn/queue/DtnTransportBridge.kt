package com.resqnet.app.dtn.queue

import com.resqnet.app.dtn.model.DtnEnvelope

/**
 * Decoupled integration boundary between DTN storage/queue and Mesh Transport (Prathik's module).
 */
interface DtnTransportBridge {
    suspend fun getPendingEnvelopesForTransmission(limit: Int): List<DtnEnvelope>
    suspend fun onTransmissionStarted(messageId: String): Boolean
    suspend fun onTransmissionSuccess(messageId: String, reachedGateway: Boolean)
    suspend fun onTransmissionFailed(messageId: String)
}
