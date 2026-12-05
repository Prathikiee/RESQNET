# RESQNET DTN-to-Mesh Integration Contract & Handoff Document

This document defines the integration contract between the Delay-Tolerant Networking (DTN) Engine (Pooja's module) and the Mesh Transport layer (Prathik's module). It specifies the exact interfaces, concurrency safeguards, state machine transitions, and integration patterns required for store-carry-forward relay over BLE and Wi-Fi Direct.

---

## 1. Responsibilities of DTN and Mesh Transport

* **DTN Engine (Storage & Lifecycle Management):**
  - Maintains persistent store-carry-forward message envelopes in an encrypted SQLite database via Room (`resqnet_dtn.db`).
  - Enforces priority sorting (Critical $\rightarrow$ Urgent $\rightarrow$ Routine), TTL expiration purging, and bounded queue capacity enforcement without evicting Critical or Transmitting messages.
  - Exposes thread-safe pending message retrieval, atomic transmission claiming, and state transition updates via `DtnTransportBridge`.
  - Performs secure cryptographic verification and replay deduplication for incoming packets via `SecureDtnIngress`.

* **Mesh Transport Layer (Prathik's Module):**
  - Manages peer discovery, connection lifecycles, and packet transmission over BLE and Wi-Fi Direct.
  - Polls pending envelopes from the DTN engine when peer links become available.
  - Notifies DTN of transmission lifecycle events (start, success, failure) to synchronize message delivery states.

---

## 2. Exact `DtnTransportBridge` Method Signatures

The integration boundary is defined by the `DtnTransportBridge` interface (`com.resqnet.app.dtn.queue.DtnTransportBridge`):

```kotlin
interface DtnTransportBridge {
    suspend fun getPendingEnvelopesForTransmission(limit: Int): List<DtnEnvelope>
    suspend fun onTransmissionStarted(messageId: String): Boolean
    suspend fun onTransmissionSuccess(messageId: String, reachedGateway: Boolean)
    suspend fun onTransmissionFailed(messageId: String)
}
```

---

## 3. Message Retrieval and Atomic Claiming Sequence

To transmit messages to a connected peer:
1. **Poll Pending Messages:** Mesh transport calls `getPendingEnvelopesForTransmission(limit)` on `DtnQueueManager` (which implements `DtnTransportBridge`).
   - Automatically purges expired messages first.
   - Queries envelopes where `delivery_state = 'QUEUED_OFFLINE'`, `ttl_expiry > now`, and `next_retry_time IS NULL OR next_retry_time <= now`.
   - Returns messages sorted by `priority DESC` then `ttl_expiry ASC`.
2. **Atomic Claiming:** Before sending an envelope over the wire, transport calls `onTransmissionStarted(messageId)`.
   - Executes an atomic SQL update setting `delivery_state = 'TRANSMITTING'` **only if** current state is `QUEUED_OFFLINE`.
   - Returns `true` if successfully claimed; `false` if already claimed by a concurrent worker or peer.

---

## 4. Required Behavior After Successful Peer Transmission

* When a message is successfully forwarded to a neighboring relay peer (without gateway confirmation), transport calls:
  ```kotlin
  bridge.onTransmissionSuccess(messageId = messageId, reachedGateway = false)
  ```
* **State Transition:** Updates message state to `FORWARDED_TO_PEER` (conditional on state being `TRANSMITTING`).
* **Retention Behavior:** Successfully forwarded (`FORWARDED_TO_PEER`) messages are retained in SQLite storage for audit and relay verification until their absolute TTL expires (`ttl_expiry <= now`), at which point they are purged to bound storage growth.

---

## 5. Required Behavior After Gateway Delivery Acknowledgement

* When end-to-end delivery acknowledgment from a gateway node is received, transport calls:
  ```kotlin
  bridge.onTransmissionSuccess(messageId = messageId, reachedGateway = true)
  ```
* **State Transition:** Updates message state to `DELIVERED_TO_GATEWAY` (conditional on state being `TRANSMITTING`).
* **Retention Behavior:** Retained for audit/telemetry until absolute TTL expiry (`ttl_expiry <= now`), then purged.

---

## 6. Failure and Retry Handling

* When transmission to a peer fails or times out, transport calls:
  ```kotlin
  bridge.onTransmissionFailed(messageId = messageId)
  ```
* **Retry Policy & Backoff:**
  - Requires current state to be `TRANSMITTING` (stale/duplicate callbacks are ignored).
  - Increments `retryCount`.
  - If `retryCount >= maxRetries` (default 5), transitions state to `FAILED` (terminal state with `next_retry_time = null`).
  - Otherwise, computes truncated exponential backoff delay with jitter (base 1s, max 60s) and schedules `next_retry_time = now + backoff`, returning state to `QUEUED_OFFLINE`.

---

## 7. Duplicate Transmission Prevention

* **Claim Guard:** `onTransmissionStarted(messageId)` atomically transitions `QUEUED_OFFLINE` $\rightarrow$ `TRANSMITTING`. If affected rows = 0, transmission is aborted.
* **State Guard:** Success and failure callbacks require state to be `TRANSMITTING`. Duplicate callbacks on completed/terminal messages have no effect.
* **Deduplication Store:** Incoming duplicate packets are dropped via `RoomReplayRecordStore` using unique message IDs.

---

## 8. TTL and Message Expiry Behavior

* Messages carry an absolute TTL expiry timestamp (`ttl_expiry`).
* Expired messages (`ttl_expiry <= now`) are automatically purged during `getPendingEnvelopesForTransmission` and capacity enforcement.
* Expired messages are excluded from active queue counts and transmission candidate selection.

---

## 9. Startup Recovery Behavior

* On application startup, `DtnResqnetApplication` asynchronously executes `DtnQueueManager.initializeOnStartup()`.
* Resets any envelopes left in `TRANSMITTING` state back to `QUEUED_OFFLINE` to recover from process termination or app crashes.

---

## 10. Expected Integration Sequence and Pseudocode for the Mesh Team

```kotlin
// Obtained from DtnResqnetApplication.dtnQueueManager
val transportBridge: DtnTransportBridge = (application as DtnResqnetApplication).dtnQueueManager!!

// When a peer connects and radio link is available:
suspend fun coordinateMeshTransmission() {
    val pendingMessages = transportBridge.getPendingEnvelopesForTransmission(limit = 10)
    for (envelope in pendingMessages) {
        val claimed = transportBridge.onTransmissionStarted(envelope.messageId)
        if (!claimed) continue // Already transmitting elsewhere

        try {
            val sentSuccessfully = transmitOverBleOrWifiDirect(envelope)
            if (sentSuccessfully) {
                val reachedGateway = checkIsGatewayNode()
                transportBridge.onTransmissionSuccess(envelope.messageId, reachedGateway)
            } else {
                transportBridge.onTransmissionFailed(envelope.messageId)
            }
        } catch (e: Exception) {
            transportBridge.onTransmissionFailed(envelope.messageId)
        }
    }
}
```

---

## 11. Unresolved Decisions or Assumptions (Proposed / Coordination Required)

1. **Batching Limit:** `getPendingEnvelopesForTransmission` accepts a `limit` parameter. Currently set by caller (default 10 recommended for BLE MTU windows). *Coordination:* Confirm optimal batch size for BLE vs. Wi-Fi Direct MTU.
2. **Gateway Discovery Signal:** How transport determines `reachedGateway` boolean in `onTransmissionSuccess`. *Assumption:* Transport inspects node metadata or packet destination headers during connection handshake.
3. **Transport Callback Dispatch Thread:** All `DtnTransportBridge` methods are `suspend` functions implemented with Room coroutine DAOs and `withTransaction`. *Assumption:* Mesh transport invokes them from a coroutine scope (e.g., `Dispatchers.IO`), which is fully supported.

---

## 12. Verification Status & Next Milestone

* **DTN Persistence Milestone (Verified):**
  - **217/217** JVM/Robolectric unit tests passing (including `DtnQueueManager.enqueueOutboundEnvelope` atomic outbound enqueue, rollback, concurrency, capacity protection, and `DtnTransportBridge` lifecycle tests).
  - **10/10** DTN-owned instrumented tests passing on physical **OPPO CPH2705 (Android 15 / API 35)** (`DtnPersistenceInstrumentedTest`), verifying Room SQLite persistence, outbound deduplication and original-envelope preservation across restart, TTL cleanup, interrupted-transmission recovery, priority-ordered `DtnTransportBridge` retrieval, retransmission prevention, and `v1 → v2` migration (`MIGRATION_1_2`) with zero DTN production-code changes during final verification.
  - **Known Security Blocker:** The separate signed-ingress integration test (`duplicateRejectionAfterRestart_rejectsDuplicateOutboundAndIngressReplay`) remains blocked on `CPH2705` by Medha's Android Keystore Ed25519 issue (`KEY_PURPOSE_MISMATCH` in `AndroidKeystoreEd25519Backend` / `Ed25519PublicKeyCodec`).
* **Next Milestone:** **DTN-to-SOS outbound integration** (`DtnSosSubmissionGateway`), pending cross-team agreement on gateway X25519 encryption key provisioning (`DEC-02`), canonical signed bytes and AAD (`DEC-03`), and wire serialization (`DEC-06`, `DEC-14`) — tracked in `docs/dtn-sos-integration-decisions.md`.
