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

## 10. Implemented Mesh-to-DTN Integration Architecture

The mesh transport integration is implemented across `com.resqnet.app.mesh` and wired in `DtnResqnetApplication`:

- **Protocol Configuration (`MeshProtocolConfig`):**
  - Preserves BLE Service UUID `df0ee6ce-493b-4e02-adb3-ef15ba88282a` and pairs provisional GATT incoming Characteristic UUID `df0ee6ce-493b-4e02-adb3-ef15ba88282b` (`BLE_MAX_WRITE_CHUNK_BYTES = 512`, `DEFAULT_FRAME_REASSEMBLY_CONFIG` max envelope `16,384` bytes, max `512` chunks, `30s` session timeout).
  - Configures provisional Wi-Fi Direct DNS-SD (`_resqnet._tcp`, default port `48951`, TCP frame size `1,400` bytes).
- **BLE Transport (`BleMeshNodeHost`, `BleAdvertiser`, `BleScanner`, `BleGattIncomingReceiver`, `BleGattOutgoingSender`):**
  - `BleGattOutgoingSender` queries `DtnTransportBridge.getPendingEnvelopesForTransmission`, opens a single `BluetoothGatt` session per peer flush, negotiates ATT MTU (`requestMtu(517)` with fallback down to `23`), chunks `rawEnvelopeBytes` via `TransportFrameChunker`, executes up to `3` hop-level retries for transient GATT busy states, and calls `onTransmissionSuccess(..., reachedGateway)` or `NonCancellable` `onTransmissionFailed(...)`.
  - On link drop (`CONNECTION_LOST` / `TIMED_OUT`), remaining unclaimed envelopes are left untouched in `QUEUED_OFFLINE` without retry penalties.
  - `BleMeshNodeHost` tracks bounded peer sessions with cooldown/backoff, rolls back partial starts (including async failures), cancels active transfers on `stop()`, and monitors `BluetoothAdapter.ACTION_STATE_CHANGED`.
- **Wi-Fi Direct Transport (`WifiDirectNodeHost`, `WifiDirectDiscoveryManager`, `WifiDirectConnectionManager`, `WifiDirectSocketReceiver`, `WifiDirectSocketSender`):**
  - Discovers RESQNET `_resqnet._tcp` services, negotiates Group Owner / Client links, exchanges `PEER_HELLO` listen ports for bidirectional GO ↔ Client sync, streams length-bounded `0x5251` frames over TCP, awaits explicit `ACK_ENQUEUED` / `ACK_REJECTED` / `ACK_FAILED` before updating `DtnTransportBridge`, and clears partial fragments in `TransportFrameReassembler` on socket disconnect.
- **Unified Coordinator (`MeshTransportCoordinator`):**
  - Coordinates `BleMeshNodeHost` and `WifiDirectNodeHost` independently, awaits `DtnResqnetApplication.startupRecoveryJob` before initial outbound flushes, and triggers cross-transport sync when new outbound SOS bundles or verified inbound relay bundles are queued.

---

## 11. Unresolved Decisions or Assumptions (Proposed / Coordination Required)

1. **Batching Limit (`DEC-07`):** Default `10` envelopes per BLE flush (`BleGattOutgoingSender.DEFAULT_MAX_BATCH_COUNT`) and `20` per Wi-Fi Direct flush (`WifiDirectSocketSender.DEFAULT_MAX_BATCH_COUNT`). Optimal physical batch size awaits hardware benchmarking.
2. **Gateway Discovery Signal (`DEC-12` / `DEC-13`):** Both BLE and Wi-Fi Direct default `reachedGateway = false` (`FORWARDED_TO_PEER`) so messages are never falsely marked `DELIVERED_TO_GATEWAY` without explicit authenticated gateway confirmation.
3. **Transport Callback Dispatch Thread:** All `DtnTransportBridge` and `MeshToDtnIngressBridge` operations run asynchronously off the main/Binder thread (`Dispatchers.IO`).

---

## 12. Verification Status & Next Milestone

* **DTN Persistence Milestone (Verified):**
  - **217/217** JVM/Robolectric unit tests passing (including `DtnQueueManager.enqueueOutboundEnvelope` atomic outbound enqueue, rollback, concurrency, capacity protection, and `DtnTransportBridge` lifecycle tests).
  - **10/10** DTN-owned instrumented tests passing on physical **OPPO CPH2705 (Android 15 / API 35)** (`DtnPersistenceInstrumentedTest`), verifying Room SQLite persistence, outbound deduplication and original-envelope preservation across restart, TTL cleanup, interrupted-transmission recovery, priority-ordered `DtnTransportBridge` retrieval, retransmission prevention, and `v1 → v2` migration (`MIGRATION_1_2`) with zero DTN production-code changes during final verification.
  - **Known Security Blocker:** The separate signed-ingress integration test (`duplicateRejectionAfterRestart_rejectsDuplicateOutboundAndIngressReplay`) remains blocked on `CPH2705` by Medha's Android Keystore Ed25519 issue (`KEY_PURPOSE_MISMATCH` in `AndroidKeystoreEd25519Backend` / `Ed25519PublicKeyCodec`).
* **Mesh & Network Software Completion (Unit/Robolectric + Loopback TCP Verified):**
  - All BLE (permissions, adapter, advertiser, scanner, GATT server/client MTU/chunking/rollback, `BleMeshNodeHost`), framing (`TransportFrameChunker`/`Reassembler`), `DEC-06` codec, `MeshTransportCoordinator`, and Wi-Fi Direct (permissions, adapter, DNS-SD discovery, connection manager, real loopback TCP socket transfer, `WifiDirectNodeHost`) software components are implemented, integrated with `DtnResqnetApplication`, and verified under JVM/Robolectric unit tests.
  - Physical radio interoperability, real ATT MTU negotiation, Wi-Fi Direct P2P group formation, and RF throughput benchmarks across inventory devices remain for physical-device testing (`docs/mesh-transport-design.md`).
