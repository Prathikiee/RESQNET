# RESQNET SOS-to-DTN Integration Decisions & Architecture Specification

**Status:** `ARCHITECTURE & DECISION SPECIFICATION — PENDING OWNER SIGN-OFF`  
**Author / Owner:** Pooja (DTN Engine & Software Lead)  
**Target Module:** `android/app` (`com.resqnet.app.dtn`, `com.resqnet.app.domain.sos`, `com.resqnet.app.security`)  
**Related Documents:**
- [wire-protocol-v1.md](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/docs/wire-protocol-v1.md)
- [dtn-design.md](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/docs/dtn-design.md)
- [security-design.md](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/docs/security-design.md)
- [dtn-mesh-integration-contract.md](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/docs/dtn-mesh-integration-contract.md)

> [!IMPORTANT]
> **Purpose & Scope Guardrail:**  
> This document records the unresolved cross-team cryptographic and wire-protocol decisions blocking `DtnSosSubmissionGateway` and specifies the DTN-side architecture, Room migration plan, security component wiring, and test strategy. **No production code changes, dummy production keys, or unapproved wire formats are introduced.**

---

## 1. Unresolved Cross-Module Decisions

### 1.1 `DEC-02`: Gateway X25519 Public Key Provisioning

- **Current Implementation:**
  - [TinkHpkeDekCipher](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/crypto/TinkHpkeDekCipher.kt) implements RFC 9180 HPKE DEK encapsulation (`DHKEM_X25519_HKDF_SHA256`, `HKDF_SHA256`, `AES_256_GCM`, `NO_PREFIX`) via `encapsulateDek(recipientPublicKey, dek, contextInfo)`.
  - [KeyModels.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/key/KeyModels.kt) defines `RecipientEncryptionKeyDescriptor(keyId: KeyId, publicKey: EncryptionPublicKey)`.
  - [KeyProtectionProvider.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/key/KeyProtectionProvider.kt) defines the `EncryptionKeyProvider` interface (`getRecipientEncryptionKey`, `listRecipientEncryptionKeys`, `getLocalDecryptionKey`).
  - [KeystoreProtectedHpkeRecipientKeyManager](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/keystore/HpkeRecipientKeyManager.kt) manages *local* HPKE decryption keys on a gateway node, not remote gateway public keys distributed to citizen devices.
- **Missing Dependency:**
  - No concrete `EncryptionKeyProvider` implementation exists for citizen/originating devices.
  - No gateway or backend X25519 `EncryptionPublicKey` (`32` bytes) and `KeyId` are provisioned in Android configuration, keystore, or offline enrollment storage.
  - [PayloadEncryptor](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/crypto/PayloadCipher.kt) has no implementation binding `SecureRandomDekGenerator` + `TinkAesGcmPayloadCipher` + `TinkHpkeDekCipher`.
- **Available Options:**
  - **Option A — App-Bundled Pinned Gateway/Backend Public Key Descriptor(s) + Dynamic Refresh:** Ship one or more pinned `RecipientEncryptionKeyDescriptor` entries (key ID + 32-byte X25519 public key) via build/config or signed trust bundle, backed by an `EncryptionKeyProvider` that also supports updating/rotating keys when online or via signed mesh announcements.
  - **Option B — Out-of-Band / QR / Pre-Deployment Provisioning Store Only:** Require each device to scan/import a gateway X25519 public key before sending SOS messages, stored in local Room/file key store and read by `EncryptionKeyProvider`.
  - **Option C — Pre-Shared Symmetric Group Key (Alternative in `wire-protocol-v1.md`):** Skip HPKE and share a single symmetric AES-256 key across all devices.
- **Advantages and Disadvantages:**
  - *Option A:* Works immediately offline at first launch for anonymous citizens (`DEC-01` offline accessibility); supports key rotation when signed updates arrive; requires careful key-pinning management at release time.
  - *Option B:* Eliminates hardcoded release keys, but blocks anonymous citizens who have never pre-enrolled or scanned a gateway QR code during an unexpected disaster.
  - *Option C:* Simpler packet layout (no encapsulated DEK), but breaks per-gateway isolation and compromises confidentiality across the entire mesh if any single device is extracted (contravenes existing `TinkHpkeDekCipher` investment).
- **Recommended Approach:**
  - **Option A** implemented behind `EncryptionKeyProvider` (combined with `PayloadEncryptor`), using a real, non-dummy X25519 gateway/backend public key provisioned at build/deployment time and paired with a matching private key held only by authorized gateways/backend (`DEC-12`). Never fall back to dummy/static test keys in production builds; if `listRecipientEncryptionKeys()` returns empty or `KEY_NOT_FOUND`, fail closed.
- **Responsible Team Member:** **Medha** (Cryptography & Application Security), coordinated with **Manvitha** (Backend/Gateway key custody under `DEC-12`).
- **Acceptance Criteria:**
  1. A concrete `EncryptionKeyProvider` implementation is registered and returns at least one valid, non-zero 32-byte X25519 `RecipientEncryptionKeyDescriptor` on citizen devices (or fails closed with `KeyManagementFailure` if unprovisioned).
  2. A `PayloadEncryptor` implementation (or composite sealer) executes `SecureRandomDekGenerator` -> `TinkAesGcmPayloadCipher` -> `TinkHpkeDekCipher` and wipes transient `SecretKeyMaterial` DEKs in `finally`/`use`.
  3. An SOS payload encrypted on a citizen device decapsulates and decrypts cleanly via `CoordinatorGatewayDecryptionPort` on a gateway holding the corresponding private key, and fails decryption (`AUTHENTICATION_TAG_MISMATCH`) under any other key.

---

### 1.2 `DEC-03`: Canonical Signed Bytes and AES-GCM AAD

- **Current Implementation:**
  - [HybridEd25519SigningProvider](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/keystore/HybridEd25519SigningProvider.kt) signs arbitrary `canonicalPayload: ByteArray` and [TinkEd25519SignatureVerifier](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/crypto/TinkEd25519SignatureVerifier.kt) verifies it.
  - [TinkAesGcmPayloadCipher](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/crypto/TinkAesGcmPayloadCipher.kt) accepts `associatedData: ByteArray?` and binds it into the AES-256-GCM tag.
  - [SecurityVerificationRequest](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/verification/SecurityVerificationCoordinator.kt) expects `canonicalPayload: ByteArray` for signature verification, and [GatewayDecryptionRequest](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/integration/GatewayDecryptionBoundary.kt) expects `hpkeContextInfo: ByteArray?` and `payloadAssociatedData: ByteArray?`.
  - [wire-protocol-v1.md Section 4.3](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/docs/wire-protocol-v1.md#L248-L281) proposes big-endian length-prefixed `canonical_signed_bytes` and `AAD`, marked `OPEN`.
- **Missing Dependency:**
  - No Kotlin canonical byte encoder/decoder exists to produce identical `canonical_signed_bytes` and `AAD` (and optional `hpkeContextInfo`) on both the originating device (`MessageSigner`) and verifying relays/gateways (`SecurityVerificationCoordinator` + `CoordinatorGatewayDecryptionPort`).
  - `wire-protocol-v1.md` Section 4.3 lists `recipient_key_id`, `nonce_iv`, `auth_tag`, `encrypted_payload_bytes` in `canonical_signed_bytes`, but has not yet finalized whether `encapsulated_dek` and `coarse_category` are included in the signed stream.
- **Available Options:**
  - **Option A — Dedicated Deterministic Big-Endian Binary Canonical Stream (`DataOutputStream`-style length-prefixed fields):** Explicit versioned binary framing over immutable header + security fields (`protocol_version || message_id || sender_identity || creation_time || ttl_expiry || priority || location_flag || recipient_key_id || encapsulated_dek || nonce_iv || auth_tag || encrypted_payload` + `coarse_category` if plaintext), independent of transport wire encoding (`DEC-06`), with `AAD = protocol_version || message_id || sender_identity || creation_time || priority || location_flag`.
  - **Option B — Canonical Hashing / Protobuf Deterministic Sub-message:** Serialize a canonical header+payload Protobuf sub-message and sign its SHA-256 digest (or raw bytes). Note that standard Protobuf serialization is *not* guaranteed canonical across unknown fields or map/field ordering unless strictly constrained.
- **Advantages and Disadvantages:**
  - *Option A:* Zero dependence on Protobuf/JSON canonicalization quirks; guarantees byte-for-byte reproducibility across Kotlin/Android, Python/backend, and C/embedded implementations; isolates mutable relay fields completely. Slightly more boilerplate (one pure Kotlin codec class with `ByteBuffer`/length prefixes).
  - *Option B:* Reuses Protobuf schema if `DEC-06` chooses Protobuf, but risks signature mismatches across languages/runtimes if encoding defaults or zero-value fields differ.
- **Recommended Approach:**
  - **Option A** — a pure-Kotlin, zero-external-dependency deterministic Big-Endian binary canonical encoder for both `canonicalSignedBytes` (including `encapsulated_dek` and `recipient_key_id` so DEK encapsulation cannot be swapped in transit) and `associatedData` (`AAD`), and optionally `hpkeContextInfo` binding `message_id || protocol_version`.
- **Responsible Team Member:** **Medha** (Security owner of `DEC-03`), with **Pooja** (DTN) and **Prathik** (Transport) verifying field alignment.
- **Acceptance Criteria:**
  1. Canonical encoding is deterministic across runs and platforms (fixed Big-Endian widths and 4-byte or 2-byte UTF-8/byte lengths).
  2. Mutating any signed header field (`priority`, `ttl_expiry`, `creation_time`, `sender_identity`, `recipient_key_id`, `encapsulated_dek`, `nonce_iv`, `auth_tag`, `encrypted_payload`) causes `TinkEd25519SignatureVerifier` to return `INVALID_SIGNATURE`.
  3. Mutating any AAD-bound header field causes `TinkAesGcmPayloadCipher.decrypt` to fail with `AUTHENTICATION_TAG_MISMATCH`.
  4. Mutable relay metadata (hop count, RSSI, local timestamps) is excluded from `canonicalSignedBytes` and `AAD`.

---

### 1.3 `DEC-06`: Raw Envelope Serialization Format (`raw_envelope_bytes`)

- **Current Implementation:**
  - [DtnEnvelope](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/model/DtnEnvelope.kt) and [DtnEnvelopeEntity](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/db/DtnEnvelopeEntity.kt) carry `rawEnvelopeBytes: ByteArray`, which mesh transport transmits over BLE/Wi-Fi Direct.
  - [experiments/simulator/envelope.proto](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/experiments/simulator/envelope.proto) defines a `proto3` benchmark message (`resqnet.wire.v1.MessageEnvelope`), but it is **not** wired into `android/app/app/build.gradle.kts` or `gradle/libs.versions.toml` and currently lacks an `encapsulated_dek` field.
  - No JSON, CBOR, or Protobuf serialization dependency exists in [libs.versions.toml](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/gradle/libs.versions.toml).
- **Missing Dependency:**
  - Approved wire envelope format (`raw_envelope_bytes`) and confidential inner SOS payload format (`PlaintextPayload` inside AES-256-GCM) agreed upon by Transport (Prathik), Security (Medha), DTN (Pooja), and Gateway/Dashboard (Manvitha).
- **Available Options:**
  - **Option A — Binary Protobuf (`proto3` / `protobuf-javalite`)**: Compact binary wire bytes, matching `experiments/simulator/envelope.proto` once updated with `encapsulated_dek`.
  - **Option B — Binary CBOR or Fixed Binary Framing (no new Gradle plugin)**: Compact binary encoding using either CBOR or a self-describing binary envelope header + TLV fields.
  - **Option C — Canonical JSON + Base64**: Human-readable, matches draft REST example in `wire-protocol-v1.md` Section 7.2, but adds ~33% Base64 overhead on binary keys/signatures/ciphertexts over BLE GATT.
- **Advantages and Disadvantages:**
  - *Option A (Protobuf):* Smallest BLE airtime footprint, strongly typed schema shared with Python/backend, eliminates Base64 bloat. Requires adding `protobuf-javalite` and Protobuf Gradle plugin to `android/app`.
  - *Option B (Versioned Binary Codec in pure Kotlin):* Zero Gradle/dependency additions, smallest payload, full control over exact byte layout (`MAGIC` + `version` + fields). Requires maintaining a matching parser in backend/dashboard if Option A of `DEC-12` (backend decryption) is chosen.
  - *Option C (JSON + Base64):* Zero binary parser needed on web dashboard, easy debugging, but significantly increases BLE chunk count and MTU fragmentation risk.
- **Recommended Approach:**
  - **Option A (Protobuf `MessageEnvelope`)** for `raw_envelope_bytes` on the BLE/Wi-Fi Direct wire (extending [envelope.proto](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/experiments/simulator/envelope.proto) with `bytes encapsulated_dek = 14`), **or** if the team wants zero new build plugins for the mini-project timeline, **Option B** (a compact binary codec using standard `java.nio.ByteBuffer` for `raw_envelope_bytes` and compact JSON via `org.json.JSONObject`—built into Android SDK—for the inner encrypted SOS `PlaintextPayload`). Note that `TinkEd25519SignatureVerifier` and `SecureDtnIngress` do not depend on `raw_envelope_bytes` format as long as `WireEnvelopeCodec.encode(envelope)` and `WireEnvelopeCodec.decode(rawBytes)` round-trip losslessly.
- **Responsible Team Member:** **Prathik** (Mesh Transport owner of `DEC-06`), with **Medha** and **Manvitha**.
- **Acceptance Criteria:**
  1. `encode(envelope) -> rawEnvelopeBytes -> decode(rawEnvelopeBytes)` round-trips all fields (`protocolVersion`, `messageId`, `senderIdentity`, `creationTime`, `ttlExpiry`, `priority`, `coarseCategory`, `locationFlag`, `recipientKeyId`, `encapsulatedDek`, `nonceIv`, `authTag`, `signature`, `encryptedPayload`) with zero data loss.
  2. Total serialized size of a typical SOS bundle is documented and verified against Prathik's BLE MTU chunking limits (`DEC-07`).
  3. Malformed/truncated wire bytes fail structural validation cleanly before touching cryptographic verification or Room DB.

---

### 1.4 `DEC-14`: `coarse_category` Exposure

- **Current Implementation:**
  - [DtnEnvelope](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/model/DtnEnvelope.kt#L15) and [DtnEnvelopeEntity](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/db/DtnEnvelopeEntity.kt#L41-L42) store `coarseCategory: Int` (`coarse_category INTEGER NOT NULL`), while [EmergencyCategory](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/domain/sos/EmergencyCategory.kt) defines `MEDICAL`, `FLOOD`, `FIRE`, `OTHER`.
  - However, DTN priority queueing in [DtnEnvelopeDao.getPendingEnvelopes](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/db/DtnEnvelopeDao.kt#L16-L23) sorts strictly by `priority DESC, ttl_expiry ASC` — it does **not** query or route on `coarse_category`.
  - [wire-protocol-v1.md](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/docs/wire-protocol-v1.md#L181) and [Decision Register](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/docs/wire-protocol-v1.md#L710) mark `DEC-14` as `OPEN`.
- **Missing Dependency:**
  - Policy agreement between Security (Medha) and UI/Gateway (Manvitha) on whether `coarse_category` is placed in the plaintext envelope header or restricted strictly to the AES-256-GCM encrypted payload (with a fixed sentinel/unspecified value such as `0` in the plaintext header).
- **Available Options:**
  - **Option A — Include `coarse_category` in Plaintext Header:** Maps `EmergencyCategory` (`MEDICAL`, `FLOOD`, `FIRE`, `OTHER`) to integer codes in the plaintext envelope header so relays/gateways can inspect incident category without decrypting.
  - **Option B — Encrypt Category Inside Payload Only (Sentinel `0` in Plaintext Header):** Keep emergency category strictly inside the AES-256-GCM encrypted payload; relays route using `priority` (`CRITICAL`, `URGENT`, `ROUTINE`) only, and `coarse_category` in the plaintext header/DB column is fixed to `0` (`UNSPECIFIED`).
- **Advantages and Disadvantages:**
  - *Option A:* Allows future category-aware relay heuristics or triage telemetry before decryption, but leaks emergency type metadata to passive BLE eavesdroppers.
  - *Option B:* Minimizes plaintext metadata leakage (stronger privacy under `security-design.md`) with zero impact on DTN priority scheduling because DTN already schedules strictly on `priority` and `ttl_expiry`.
- **Recommended Approach:**
  - **Option B** (category strictly inside encrypted `PlaintextPayload`; plaintext header `coarse_category = 0` unless an explicit relay routing requirement is approved) — preserves `DtnEnvelopeEntity` schema compatibility while minimizing passive metadata leakage.
- **Responsible Team Member:** **Medha** & **Manvitha** (`DEC-14`), with **Pooja** confirming no DTN scheduling dependency.
- **Acceptance Criteria:**
  1. Written mapping rule recorded for `SosDraft.category` -> `DtnEnvelope.coarseCategory` (either explicit enum table under Option A, or constant `0` under Option B) and `SosDraft.category` -> `DtnPriority`.
  2. Encrypted inner payload preserves the exact `EmergencyCategory` value for authorized gateway/backend decryption.

---

### 1.5 DTN Envelope Storage: Explicit `recipient_key_id` & `encapsulated_dek` Columns vs. Embedding in `raw_envelope_bytes`

- **Current Implementation:**
  - [DtnEnvelopeEntity](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/db/DtnEnvelopeEntity.kt) (`DtnDatabase` version `2`) stores explicit columns for `nonce_iv`, `auth_tag`, `signature`, `encrypted_payload`, and `raw_envelope_bytes`, **but has no `recipient_key_id` or `encapsulated_dek` columns**.
  - [GatewayDecryptionRequest](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/integration/GatewayDecryptionBoundary.kt#L23-L30) requires `encapsulatedDek: HpkeEncapsulatedDek`, `sealedPayload: AesGcmSealedPayload`, and `decryptionKey: DecryptionKeyHandle` (which carries `keyId: KeyId?`).
- **Missing Dependency:**
  - Schema decision on whether `recipient_key_id` and `encapsulated_dek` are promoted to first-class columns on `DtnEnvelope` / `DtnEnvelopeEntity` (via `DtnDatabase` v2 -> v3) or extracted on-demand by parsing `raw_envelope_bytes` at the gateway boundary.
- **Available Options:**
  - **Option A — Explicit Columns & Domain Fields (`recipient_key_id` + `encapsulated_dek`) via Room Migration v2 -> v3:** Add `recipientKeyId: String?` and `encapsulatedDek: ByteArray?` (or non-null with safe v2 migration defaults) to `DtnEnvelope` and `DtnEnvelopeEntity`.
  - **Option B — Embed Only in `raw_envelope_bytes`:** Keep `DtnEnvelopeEntity` at Room v2 without new columns; only `raw_envelope_bytes` contains `recipient_key_id` and `encapsulated_dek`, so gateways must re-parse `raw_envelope_bytes` to construct `GatewayDecryptionRequest`.
- **Advantages and Disadvantages:**
  - *Option A:* Consistent with existing `DtnEnvelopeEntity` design (which already stores `nonce_iv`, `auth_tag`, `signature`, and `encrypted_payload` explicitly alongside `raw_envelope_bytes`); allows gateways to construct `GatewayDecryptionRequest` directly from `DtnEnvelope` without re-deserializing `raw_envelope_bytes`, and allows querying/auditing key IDs during key rotation. Requires a clean `MIGRATION_2_3`.
  - *Option B:* Avoids a Room database migration, but breaks symmetry with the other cryptographic fields on `DtnEnvelopeEntity` and forces gateway code to couple tightly to wire deserialization just to read `recipient_key_id` and `encapsulated_dek`.
- **Recommended Approach:**
  - **Option A** — add explicit `recipient_key_id` and `encapsulated_dek` fields to `DtnEnvelope` and `DtnEnvelopeEntity` via a non-destructive `MIGRATION_2_3` (preserving `raw_envelope_bytes` for zero-copy BLE/Wi-Fi Direct relay transmission).
- **Responsible Team Member:** **Pooja** (DTN Engine & Database), coordinated with **Medha** (Security) and **Prathik** (Transport).
- **Acceptance Criteria:**
  1. `DtnDatabase.MIGRATION_2_3` preserves all existing v2 rows without data loss or destructive fallback.
  2. `DtnEnvelope` provides all inputs needed by both `DtnTransportBridge` (wire relay via `rawEnvelopeBytes`) and `GatewayDecryptionRequest` (gateway decryption via `recipientKeyId`, `encapsulatedDek`, `nonceIv`, `authTag`, `encryptedPayload`, `signature`).

---

## 2. DTN-Side Architecture (Ready for Implementation Upon Decision Sign-Off)

### 2.1 `DtnSosSubmissionGateway` Responsibilities

`DtnSosSubmissionGateway` (`com.resqnet.app.dtn.sos.DtnSosSubmissionGateway` implementing [SosSubmissionGateway](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/domain/sos/SosSubmissionGateway.kt)) serves as the sole bridge from UI SOS confirmation (`SosViewModel.submitConfirmedSos()`) to persistent DTN storage:

1. **Validate Input & Check Offline-First Readiness**:
   - Accept `SosDraft` (`messageId`, `category`, `description`, `creationTimeMillis`, `location`, `batteryLevelPercent`).
   - Do **not** require cellular, internet, BLE peer, or gateway connectivity. Originating an SOS offline is the primary success path.
2. **Map Routing Metadata**:
   - Map `SosDraft.category` -> `DtnPriority` (policy to confirm with Manvitha/Pooja; e.g., `MEDICAL`/`FIRE`/`FLOOD` -> `CRITICAL` or category-based policy, `OTHER` -> `URGENT`/`CRITICAL`).
   - Compute `ttlExpiry = draft.creationTimeMillis + defaultTtlMillis` (e.g., 24 hours, configurable and strictly `> creationTimeMillis`).
   - Set `locationFlag` (`0` = `LocationStatus.AVAILABLE`, `1` = `LocationStatus.UNAVAILABLE` per [wire-protocol-v1.md Section 3.1](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/docs/wire-protocol-v1.md#L182)).
   - Set `coarseCategory` per `DEC-14`.
3. **Obtain Cryptographic Identities & Keys (Fail-Closed)**:
   - Obtain/create device Ed25519 signing identity via `HybridEd25519SigningProvider.getOrCreateSigningKey(citizenSigningKeyHandle)` -> `SigningKeyDescriptor` (`publicKey`).
   - Fetch active authorized gateway/backend `RecipientEncryptionKeyDescriptor` via `EncryptionKeyProvider`. If unavailable or invalid, abort before touching the database and return `SosSubmissionResult.Failed(messageId = draft.messageId, deliveryState = SosDeliveryState.REJECTED_OR_FAILED, isRetryable = false)` (or `isRetryable = true` if transient keystore lock).
4. **Encrypt & Sign via Existing Security Primitives**:
   - Serialize `SosDraft` confidential payload to `PlaintextPayload` (`DEC-06` inner payload format).
   - Construct `AAD` (`DEC-03`).
   - Generate ephemeral 32-byte DEK via `SecureRandomDekGenerator`, encrypt payload via `TinkAesGcmPayloadCipher.encrypt(dek, plaintext, aad)`, encapsulate DEK via `TinkHpkeDekCipher.encapsulateDek(recipient.publicKey, dek, contextInfo)`, and immediately close/wipe `SecretKeyMaterial` DEK.
   - Build `canonicalSignedBytes` (`DEC-03`) and sign with `HybridEd25519SigningProvider.sign(signingKeyHandle, canonicalSignedBytes)`.
   - Serialize `rawEnvelopeBytes` (`DEC-06` `WireEnvelopeCodec`).
5. **Construct & Persist `DtnEnvelope` Atomically**:
   - Build `DtnEnvelope(..., deliveryState = DtnDeliveryState.QUEUED_OFFLINE, retryCount = 0, lastAttemptTime = 0L, nextRetryTime = null, createdAtLocal = nowMillis())`.
   - Call `dtnQueueManager.enqueueOutboundEnvelope(envelope)`.
6. **Return Authoritative `SosSubmissionResult`**:
   - **Only** if `enqueueOutboundEnvelope` commits cleanly -> return `SosSubmissionResult.QueuedOffline(messageId = draft.messageId)`.
   - If key acquisition, encryption, signing, serialization, capacity enforcement, or SQLite persistence fails -> return `SosSubmissionResult.Failed(messageId = draft.messageId, deliveryState = SosDeliveryState.REJECTED_OR_FAILED, isRetryable = ...)`.
   - Re-throw `CancellationException` cleanly without swallowing coroutine cancellation.
   - Redact private keys, DEKs, raw GPS coordinates, and SQL paths from any logs (`wire-protocol-v1.md` Section 9.1).

---

### 2.2 Proposed `DtnQueueManager.enqueueOutboundEnvelope` Transaction

Add `suspend fun enqueueOutboundEnvelope(envelope: DtnEnvelope): OutboundEnqueueResult` (or `Boolean`/sealed result) to [DtnQueueManager](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/queue/DtnQueueManager.kt):

```text
database.withTransaction {
  1. val now = currentTimeMillis()
  2. Validate envelope invariants (non-blank messageId, ttlExpiry > now, deliveryState == QUEUED_OFFLINE).
  3. Purge expired envelopes & dedup records: purgeExpiredMessagesInternal(now).
  4. Duplicate check:
     - Check envelopeDao().getEnvelopeById(envelope.messageId) != null OR
       active non-expired dedupDao().getRecordById(envelope.messageId).
     - If already present/seen -> abort/return Duplicate (no duplicate row written).
  5. Pre-insertion bounded queue capacity check (capacity = maxCapacity):
     - val activeCount = envelopeDao().countActiveEnvelopes(now)
     - If activeCount >= maxCapacity:
         val neededSlots = (activeCount - maxCapacity) + 1
         Query lowest-priority eviction candidates: priority < 2 AND delivery_state = 'QUEUED_OFFLINE'
         ordered by priority ASC, creation_time ASC LIMIT :neededSlots.
         - If candidates.size < neededSlots:
             Throw/return CapacityExhausted (or if envelope.priority == CRITICAL, note that
             NON-CRITICAL items are already exhausted; never evict CRITICAL or TRANSMITTING).
         - Delete candidate IDs and re-verify countActiveEnvelopes(now) < maxCapacity.
  6. Insert envelope:
     - val envRowId = envelopeDao().insertEnvelope(envelope.toEntity())
     - If envRowId == -1L -> throw exception to roll back transaction.
  7. Insert originating-node deduplication record:
     - val dedupRowId = dedupDao().insertRecord(
           DtnDedupEntity(
               messageId = envelope.messageId,
               firstSeenTime = now,
               expiresAt = envelope.ttlExpiry,
           )
       )
     - If dedupRowId == -1L (unless expired record replaced cleanly) -> throw exception to roll back transaction.
}
```

**Why seeding `dtn_dedup_cache` at origination matters:**  
When a neighboring mesh peer relays the citizen's own SOS back over BLE (epidemic flooding), `SecureDtnIngress` -> `DefaultReplayDetector` -> `RoomReplayRecordStore` checks `dtn_dedup_cache` and drops the echoed packet as `REPLAY_DETECTED` instead of hitting an `EnvelopePersistenceFailedException` on duplicate primary key in `dtn_envelopes`.

*(Note on `enforceQueueCapacity()` compatibility: existing `enforceQueueCapacity()` checks `activeCount > maxCapacity` for post-insert/periodic trimming and has existing unit tests verifying `activeCount == maxCapacity` returns `true`. Keep `enforceQueueCapacity()` unchanged for backward compatibility, and enforce the `activeCount >= maxCapacity` pre-insert slot reservation inside `enqueueOutboundEnvelope`.)*

---

### 2.3 Required `DtnEnvelope` & `DtnEnvelopeEntity` Changes (Pending Decision 1.5)

If **Option A** of Section 1.5 is approved:

- **Changes to [DtnEnvelope](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/model/DtnEnvelope.kt):**
  - Add `val recipientKeyId: String? = null` (or non-null `String` once all test/relay fixtures supply it; nullable default preserves source compatibility for existing constructors and v2 migrated rows).
  - Add `val encapsulatedDek: ByteArray? = null` (included in `equals()`, `hashCode()`, `toEntity()`, and `fromEntity()`, copying defensively).
- **Changes to [DtnEnvelopeEntity](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/db/DtnEnvelopeEntity.kt):**
  - Add `@ColumnInfo(name = "recipient_key_id") val recipientKeyId: String? = null`
  - Add `@ColumnInfo(name = "encapsulated_dek") val encapsulatedDek: ByteArray? = null`
  - Update `equals()` and `hashCode()` to include `recipientKeyId` and `encapsulatedDek.contentEquals(...)` / `contentHashCode()`.

---

### 2.4 Proposed Room Migration v2 to v3 (Do Not Implement Yet)

In [DtnDatabase.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/db/DtnDatabase.kt) and [DtnDatabaseProvider.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/db/DtnDatabaseProvider.kt):

- Bump `@Database(..., version = 3, exportSchema = false)` (keep `MIGRATION_1_2` intact).
- Add `MIGRATION_2_3`:
  ```kotlin
  val MIGRATION_2_3 = object : Migration(2, 3) {
      override fun migrate(db: SupportSQLiteDatabase) {
          db.execSQL("ALTER TABLE dtn_envelopes ADD COLUMN recipient_key_id TEXT DEFAULT NULL")
          db.execSQL("ALTER TABLE dtn_envelopes ADD COLUMN encapsulated_dek BLOB DEFAULT NULL")
      }
  }
  ```
- Register `.addMigrations(DtnDatabase.MIGRATION_1_2, DtnDatabase.MIGRATION_2_3)` in `DtnDatabaseProvider.buildDatabase`.
- Keep destructive migration **disabled** (consistent with `DtnDatabaseProvider` contract).
- Extend [DtnMigrationTest.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/test/java/com/resqnet/app/dtn/db/DtnMigrationTest.kt) with a `v2 -> v3` test verifying existing v2 rows (including `next_retry_time`) survive migration with `NULL` `recipient_key_id` and `encapsulated_dek`.

---

### 2.5 Rollback & Failure Handling

- **Atomicity**: Both `dtn_envelopes` and `dtn_dedup_cache` writes execute inside one `database.withTransaction { ... }` block. Any failure (insert conflict, SQLite I/O error, capacity exhaustion) aborts the transaction cleanly so zero partial state remains.
- **UI Honesty**: `SosViewModel` transitions to `SosDeliveryState.QUEUED_OFFLINE` **only** when `DtnSosSubmissionGateway.submit()` returns `SosSubmissionResult.QueuedOffline`. Any exception or failure returns `SosSubmissionResult.Failed` (`SosDeliveryState.REJECTED_OR_FAILED`), never `LocalOnly` or `GatewayAcknowledged`.
- **No Unhandled Crashes**: All expected failures (`SecurityOutcome.Failure`, serialization failure, `SQLiteException`, capacity exhaustion) are caught and mapped to `SosSubmissionResult.Failed`, while `CancellationException` is always rethrown.

---

### 2.6 Compatibility with `DtnTransportBridge`

- [DtnTransportBridge](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/dtn/queue/DtnTransportBridge.kt) keeps its exact 4 method signatures:
  - `getPendingEnvelopesForTransmission(limit: Int): List<DtnEnvelope>`
  - `onTransmissionStarted(messageId: String): Boolean`
  - `onTransmissionSuccess(messageId: String, reachedGateway: Boolean)`
  - `onTransmissionFailed(messageId: String)`
- Outbound SOS bundles inserted by `enqueueOutboundEnvelope` land directly in `dtn_envelopes` with `delivery_state = 'QUEUED_OFFLINE'`, valid `ttl_expiry`, `priority`, and `raw_envelope_bytes`. Prathik's mesh layer polls and relays them via `DtnTransportBridge` identically to relayed envelopes without any interface change.

---

## 3. Reusable Security Components & Integration Mapping

| Existing Component | Location | Role in SOS-to-DTN & Verification Flow | Integration Notes |
|---|---|---|---|
| `HybridEd25519SigningProvider` | [HybridEd25519SigningProvider.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/keystore/HybridEd25519SigningProvider.kt) | Implements `SigningKeyManager` & `MessageSigner`. Provisions device Ed25519 key (`getOrCreateSigningKey`) and signs canonical SOS envelope bytes (`sign`). | Needs app-level singleton wiring in `DtnResqnetApplication` and a fixed citizen `SigningKeyHandle` alias (e.g. `"resqnet.citizen.signing.primary"`). |
| `TinkEd25519SignatureVerifier` | [TinkEd25519SignatureVerifier.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/crypto/TinkEd25519SignatureVerifier.kt) | Implements `SignatureVerifier`. Used by `SecurityVerificationCoordinator` in `SecureDtnIngress` (relays) and `CoordinatorGatewayDecryptionPort` (gateways). | Already wired in `DtnResqnetApplication.DtnInitializer.createIngress`. |
| `SecureRandomDekGenerator` | [DekGenerator.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/crypto/DekGenerator.kt) | Generates fresh 32-byte `SecretKeyMaterial` DEK per SOS message. | Wrap DEK lifecycle in `.use { dek -> ... }` so bytes are wiped immediately after encryption + HPKE encapsulation. |
| `TinkAesGcmPayloadCipher` | [TinkAesGcmPayloadCipher.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/crypto/TinkAesGcmPayloadCipher.kt) | Implements `DekPayloadCipher`. Encrypts serialized SOS payload + `DEC-03` AAD -> `AesGcmSealedPayload` (`nonce`, `ciphertext`, `authenticationTag`). | Output maps directly to `DtnEnvelope.nonceIv`, `encryptedPayload`, and `authTag`. |
| `TinkHpkeDekCipher` | [TinkHpkeDekCipher.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/security/crypto/TinkHpkeDekCipher.kt) | Implements `HpkeDekCipher`. Encapsulates per-message DEK under gateway X25519 `EncryptionPublicKey` (`DEC-02`) -> `HpkeEncapsulatedDek`. | On originating citizen devices, `encapsulateDek` requires only the recipient public key (not local private keys); `HpkePrivateKeySessionProvider` is only needed on decrypting gateways. |

### Missing Interfaces & Provisioning Dependencies
1. **`EncryptionKeyProvider` Implementation (`DEC-02`)**: No production implementation exists yet for `getRecipientEncryptionKey` / `listRecipientEncryptionKeys` to supply a provisioned gateway/backend `RecipientEncryptionKeyDescriptor`.
2. **`PayloadEncryptor` / Envelope Sealer (`DEC-02`, `DEC-03`)**: `PayloadEncryptor` (`PayloadCipher.kt`) has no implementation yet combining `DekGenerator`, `TinkAesGcmPayloadCipher`, and `TinkHpkeDekCipher`.
3. **Canonical Signing & Wire Envelope Codecs (`DEC-03`, `DEC-06`, `DEC-14`)**:
   - `SosPayloadCodec`: `SosDraft` <-> canonical encrypted `PlaintextPayload`.
   - `CanonicalEnvelopeSignerInput`: `DtnEnvelope` metadata + ciphertext + encapsulated DEK -> `canonicalSignedBytes` + `AAD`.
   - `WireEnvelopeCodec`: `DtnEnvelope` <-> `rawEnvelopeBytes`.
4. **Application Wiring**: [DtnResqnetApplication.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/DtnResqnetApplication.kt) and [MainActivity.kt](file:///D:/College/3rd%20Year/MiniProject/final/resqnet/android/app/app/src/main/java/com/resqnet/app/MainActivity.kt) must construct and inject `DtnSosSubmissionGateway` into `SosViewModel` once the dependencies above are available.

---

## 4. Test Architecture Specification

All test fixtures will generate ephemeral test keys dynamically (via `TinkEd25519Support.generateRawKeyPair()` and `TinkHpkeSupport.generateRecipientKeyPair()` / `KeystoreProtectedHpkeRecipientKeyManager` with test `KeyProtectionProvider`) — **production code must never embed or fall back to dummy keys**.

| Test Scenario | Layer / Target | Setup & Key Assertions |
|---|---|---|
| **1. Successful encrypted SOS bundle creation** | `DtnSosSubmissionGateway` + `DtnQueueManager` | Submit valid `SosDraft` (both `LocationStatus.AVAILABLE` and `UNAVAILABLE`) with ephemeral test gateway HPKE key & test `HybridEd25519SigningProvider`. Assert `SosSubmissionResult.QueuedOffline`, `dtn_envelopes` row exists in `QUEUED_OFFLINE` with non-empty `encryptedPayload`, `nonceIv` (12B), `authTag` (16B), `signature` (64B), `encapsulatedDek`, `rawEnvelopeBytes`, and matching `dtn_dedup_cache` row. |
| **2. Signature verification** | `DtnSosSubmissionGateway` -> `SecureDtnIngress` / `TinkEd25519SignatureVerifier` | Reconstruct `SecurityVerificationRequest` from outbound `DtnEnvelope` canonical signed bytes; verify `SignatureVerificationStatus.VALID`. Flip 1 byte in signed header or ciphertext/signature and verify `SIGNATURE_INVALID` / `DtnIngressResult.Rejected`. |
| **3. HPKE recipient key handling** | `DtnSosSubmissionGateway` -> `CoordinatorGatewayDecryptionPort` | Decapsulate `encapsulatedDek` with matching gateway `DecryptionKeyHandle` and decrypt `AesGcmSealedPayload` with matching AAD -> recovered plaintext matches original `SosDraft`. Verify wrong gateway key or tampered `encapsulatedDek` / AAD returns `GatewayDecryptionOutcome.Rejected` (`AUTHENTICATION_TAG_MISMATCH`). |
| **4. Persistence transaction rollback** | `DtnQueueManager.enqueueOutboundEnvelope` + `DtnSosSubmissionGateway` | Simulate `DtnEnvelopeDao.insertEnvelope` or `DtnDedupDao.insertRecord` returning `-1L` or throwing `SQLiteException`. Assert Room transaction rolls back completely (`countEnvelopes() == 0` and `countRecords() == 0`) and gateway returns `SosSubmissionResult.Failed` (never `QueuedOffline`). |
| **5. Duplicate suppression** | `DtnQueueManager` + `SecureDtnIngress` | Enqueue an outbound `SosDraft`, then (a) attempt duplicate `enqueueOutboundEnvelope` with the same `messageId` and (b) feed the serialized bundle back into `SecureDtnIngress` (simulating an echoed relay). Assert duplicate is rejected (`REPLAY_DETECTED`), `countEnvelopes() == 1`, and original row is untouched. |
| **6. Restart recovery** | File-backed `DtnDatabase` + `DtnQueueManager` + `DtnSosSubmissionGateway` | Enqueue SOS into file-backed Room DB, simulate in-flight `TRANSMITTING` state, close DB, reopen with new `DtnQueueManager`, run `initializeOnStartup()`, and assert bundle recovers to `QUEUED_OFFLINE` and is returned by `DtnTransportBridge.getPendingEnvelopesForTransmission()`. |
| **7. Invalid or unavailable recipient key** | `DtnSosSubmissionGateway` | Configure `EncryptionKeyProvider` returning `KEY_NOT_FOUND`, empty key list, or malformed/all-zero 32-byte X25519 key. Assert submission fails closed with `SosSubmissionResult.Failed(REJECTED_OR_FAILED)`, zero DB rows written, and no dummy key fallback. |
| **8. Queue capacity exhaustion** | `DtnQueueManager` (`maxCapacity = 3`) | Fill queue with `CRITICAL` / `TRANSMITTING` envelopes so no eviction candidates exist; attempt `enqueueOutboundEnvelope` for a lower-priority SOS. Assert rejection/rollback (`countEnvelopes() == 3`, zero orphan `dtn_dedup_cache` record, `SosSubmissionResult.Failed`). Also test when `ROUTINE` items *can* be evicted to admit a new `CRITICAL` SOS. |
