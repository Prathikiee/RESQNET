
# RESQNET DTN and Storage Design

## Owner
Pooja — DTN Engine and Database

## Objective
Retain eligible emergency messages during disconnection and
forward them when a suitable connection becomes available.

## Planned technology
- Room persistence library.
- SQLite database.
- Kotlin coroutines for asynchronous work.
- Bounded message queues.

## Planned message lifecycle
1. Receive a packet.
2. Validate its basic structure.
3. Ask the security layer to validate its authenticity.
4. Check message identity and duplicate state.
5. Store an eligible packet persistently.
6. Queue it for forwarding.
7. Forward it when a suitable peer becomes available.
8. Record delivery state or expire it according to policy.

## Requirements
- Unique message identifiers.
- Bounded storage and queue capacity.
- Priority-based forwarding policy.
- TTL and expiry handling.
- Duplicate suppression.
- Safe database transactions.
- Retry handling and persistent state.
- Structured event logging.

## Implemented Components (`android/app`)
- **Models & Lifecycle State**: `DtnEnvelope`, `DtnPriority` (`CRITICAL = 2`, `URGENT = 1`, `ROUTINE = 0`), `DtnDeliveryState` (`QUEUED_OFFLINE`, `TRANSMITTING`, `FORWARDED_TO_PEER`, `DELIVERED_TO_GATEWAY`, `EXPIRED`, `FAILED`).
- **Room Persistence (`resqnet_dtn.db`, v2)**: `DtnDatabase` (with non-destructive `MIGRATION_1_2`), `DtnDatabaseProvider`, `DtnEnvelopeEntity`, `DtnEnvelopeDao`, `DtnDedupEntity`, `DtnDedupDao`.
- **Queue & Lifecycle Engine**: `DtnQueueManager` (implementing `DtnTransportBridge`) providing atomic `enqueueOutboundEnvelope` (with `DtnOutboundEnqueueResult`), priority/TTL-ordered polling, atomic transmission claiming, exponential retry backoff with jitter, bounded capacity enforcement (`CRITICAL` and `TRANSMITTING` protection), TTL expiry purging, and `initializeOnStartup()` crash recovery.
- **Secure Ingress & Deduplication**: `SecureDtnIngress` and `RoomReplayRecordStore` executing signature/trust/replay verification and envelope insertion in a single Room transaction.
- **Application Startup Recovery**: `DtnResqnetApplication` initializes DTN components and runs `initializeOnStartup()` asynchronously on `Dispatchers.IO`.

## Verification Status (Completed DTN Persistence Milestone)
- **Unit Tests (JVM / Robolectric)**: **217/217** unit tests passing across 29 suites (`testDebugUnitTest`), covering `DtnQueueManagerTest`, `DtnEnvelopeDaoTest`, `DtnMigrationTest`, `SecureDtnIngressTest`, `RoomReplayRecordStoreTest`, `DtnResqnetApplicationTest`, and SOS/security modules.
- **Physical Device Instrumented Verification (OPPO CPH2705, Android 15 / API 35)**: **10/10 DTN-owned instrumented tests passing** in `DtnPersistenceInstrumentedTest`:
  - `DtnDatabaseProvider` singleton initialization without mutating production data.
  - Outbound envelope persistence (`dtn_envelopes`) and deduplication record persistence (`dtn_dedup_cache`) on Android ART SQLite.
  - Database close/reopen survival and original-envelope preservation.
  - Outbound deduplication across database restart (`outboundDeduplicationAfterRestart_rejectsDuplicateAndPreservesOriginalEnvelope`).
  - Interrupted `TRANSMITTING` envelope recovery (`initializeOnStartup()`) after restart.
  - Expired envelope and dedup-record TTL cleanup.
  - `DtnTransportBridge` priority-ordered retrieval of recovered messages.
  - Retransmission prevention for `FORWARDED_TO_PEER` and `DELIVERED_TO_GATEWAY` bundles across restart.
  - Room `v1 → v2` schema migration compatibility (`MIGRATION_1_2`).
  - **No DTN production-code changes** were required during the final device verification pass.
- **Known Cross-Module Blocker**:
  - **1/11** instrumented test in `DtnPersistenceInstrumentedTest` (`duplicateRejectionAfterRestart_rejectsDuplicateOutboundAndIngressReplay`) remains blocked on `CPH2705` by Medha's Android Keystore Ed25519 issue (`KeyManagementFailure(code=KEY_PURPOSE_MISMATCH, safeMessage="Existing Keystore asymmetric key is not an Ed25519 signing key")` in `AndroidKeystoreEd25519Backend` / `Ed25519PublicKeyCodec`), which is also reproduced independently by `Ed25519SigningInstrumentedTest#api33NativeAndroidKeystoreEd25519InteroperatesWithTinkVerifier` and `TrustReplayCoordinatorInstrumentedTest`.

## Next Milestone
**DTN-to-SOS Outbound Integration** (`DtnSosSubmissionGateway` wired into `SosViewModel` / `MainActivity` and `DtnDatabase` `MIGRATION_2_3` if explicit HPKE fields are persisted), **pending cross-team agreement on**:
1. **Payload Encryption & Recipient Key Provisioning (`DEC-02`)**: Concrete `EncryptionKeyProvider` and gateway X25519 public key distribution.
2. **Canonical Signed Bytes & AES-GCM AAD (`DEC-03`)**: Deterministic signed byte stream and AAD layout.
3. **Wire Serialization & Category Exposure (`DEC-06`, `DEC-14`)**: Agreed `raw_envelope_bytes` format and plaintext category policy.

See [dtn-sos-integration-decisions.md](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/docs/dtn-sos-integration-decisions.md) for the full decision register, DTN architecture, and test plan.

## Status
DTN persistence, queue lifecycle, outbound deduplication, startup recovery, and `v1 → v2` migration are physically verified on OPPO CPH2705 (Android 15). DTN-to-SOS outbound sealing integration is specified and awaits security/wire-protocol sign-off (`DEC-02`, `DEC-03`, `DEC-06`, `DEC-14`) and Medha's Android Keystore Ed25519 fix.
