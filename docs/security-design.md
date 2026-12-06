
# RESQNET Security Design

## Owner
Medha — Cryptography and Application Security

## Security objectives
1. Protect emergency message confidentiality.
2. Detect unauthorized message modification.
3. Authenticate the sender using digital signatures.
4. Reject duplicate or replayed messages.
5. Restrict message decryption to authorized receivers.

## Planned cryptographic components
- AES-256-GCM for authenticated payload encryption.
- Ed25519 for digital signatures.
- Android Keystore for protected key management.
- A defined key-distribution and trust policy.

## Design decisions to finalize
- How sender public keys are authenticated.
- How encryption keys reach authorized gateways.
- Which packet fields are signed.
- How nonce uniqueness is maintained.
- How replay state survives application restarts.
- How keys are rotated or revoked.
- How cryptographic failures are reported.

## Required negative tests
- Modified ciphertext.
- Invalid authentication tag.
- Invalid digital signature.
- Modified signed header.
- Duplicate packet submission.
- Expired message.
- Unknown or unauthorized sender.

## Proposed sender authentication and authorization policy (DEC-01)
**Recommendation Status:** `PROPOSED — PENDING TEAM APPROVAL` (Decision `DEC-01` remains `OPEN` in `docs/wire-protocol-v1.md` until formal team review and approval; the security-module trust engine and authority-credential validator interfaces are implemented and unit-tested under fail-closed defaults while authority provisioning remains `OPEN`.)

### Rationale
- **Offline emergency accessibility:** Citizens must be able to originate SOS messages immediately during infrastructure failures without prior agency enrollment, account creation, or online Certificate Authority (CA) access.
- **Separation of signature validity from authorization:** Any device can generate an Ed25519 key pair and produce a mathematically valid signature. A valid signature proves message integrity and possession of the corresponding private key, not verified real-world identity or emergency authority. Likewise, citizen account registration alone does not establish verified identity or authority.
- **Least privilege for responder operations:** Responder-only operations must require explicit, offline-verifiable authorization credentials bound to a trusted authority, preventing privilege escalation from self-generated or registered citizen keys.
- **Disconnected verification:** Because RESQNET operates without internet connectivity, receiving devices need locally available responder trust credentials and revocation state to enforce authorization offline.

### Sender categories
RESQNET defines two citizen categories and one authorized responder category:

1. **Citizens — Anonymous citizens**
   - May send SOS messages without creating an account.
   - Generate an Ed25519 signing key pair on their device and sign outgoing SOS messages.
   - A valid signature proves possession of the corresponding private key, not real-world identity.
   - Do not receive responder privileges.

2. **Citizens — Registered citizens**
   - May send SOS messages.
   - Account registration does not automatically establish verified real-world identity.
   - Generate an Ed25519 signing key pair on their device and sign outgoing SOS messages.
   - Registration does not grant responder privileges.

3. **Authorized responders**
   - Must undergo controlled device enrollment.
   - Their Ed25519 public keys must be authenticated by a trusted authorization authority.
   - Their credentials must identify the authorized device/key and permitted role or privileges.
   - Receiving devices must verify both the digital signature and responder authorization.
   - Credentials must support expiry and revocation.
   - Agency-issued certificates are the preferred candidate; QR-based offline provisioning may be evaluated as an enrollment mechanism.

### Verification requirements
A receiving device must separately:
1. Verify the Ed25519 signature.
2. Determine the sender category.
3. Apply the appropriate authorization policy.
4. Reject unauthorized attempts to perform responder-only operations.

A mathematically valid signature alone must never grant responder privileges.

### Offline requirements
Previously provisioned responder trust credentials and revocation information must be available to devices operating without internet connectivity.

### Unresolved matters (`OPEN`)
The following items remain `OPEN` and unresolved pending team review and security design completion:
- The actual emergency agency or authorization authority.
- Final certificate format and issuance infrastructure.
- QR enrollment protocol.
- Offline revocation distribution and synchronization.
- Credential expiry and lifecycle details.
- Final authorization policy for individual responder privileges.
- How citizen public keys are discovered, authenticated, or remembered by receiving devices for signature verification and replay protection.

## Implementation & Verification Status

### Component Status Classification
- **Implemented, wired into application lifecycle, and unit-tested (host JVM / Robolectric):**
  - Inbound verification pipeline wired in `DtnResqnetApplication`: `TinkEd25519SignatureVerifier` + `DefaultSenderTrustEvaluator(credentialValidator = AuthoritySignedResponderCredentialValidator(trustAnchorProvider, signatureVerifier), revocationChecker = FileOfflineRevocationStore(filesDir/resqnet_trust))` + `DefaultReplayDetector(FailClosedReplayRecordStoreAdapter(RoomReplayRecordStore), freshnessPolicy = ProposedDtnFreshnessPolicies.RECOMMENDED_DTN_FRESHNESS_POLICY)` → `CoordinatorMeshIncomingSecurityPort` → `SecureDtnIngress` → `MeshToDtnIngressBridge` (backed by `Dec06BinaryWireEnvelopeCodec` and strict `InboundEnvelopeValidator` / `StrictDec03InboundEnvelopeValidator`).
  - Outbound SOS security pipeline wired in `DtnResqnetApplication` & `MainActivity`: `SosViewModel` → `DtnSecureSosSubmissionGateway` → `OutboundSosSecuritySealer` → `HybridEd25519SigningProvider` + `FileProvisionedRecipientKeyStore` + `SecureRandomDekGenerator` + `TinkAesGcmPayloadCipher` + `TinkHpkeDekCipher` (`"RESQNET-SOS-HPKE-V1"`) + `Dec03CanonicalCodec` + `Dec06BinaryWireEnvelopeCodec` → `DtnQueueManager` (Room v3 DB). Fails closed (`KEY_NOT_FOUND` -> `SosSubmissionResult.Failed`) without plaintext fallback when no valid provisioned gateway X25519 public key exists.
  - Provisioning, integrity, and release guards (`SecurityProvisioning.kt`):
    - **`FileProvisionedRecipientKeyStore`** (`filesDir/resqnet_trust/recipient_keys.bin`, `"RQRP"` + SHA-256 digest, atomic temp-file + `fd.sync` move) stores non-secret gateway X25519 public keys, epoch/validity metadata, and active key selection while preserving superseded non-expired keys (`getRecipientEncryptionKey(keyId)`) so in-flight DTN messages stay decryptable across rotations.
    - **`AuthoritySignedGatewayKeyImporter`** (`"RESQNET-GWKEY-V1"`) validates authority Ed25519 signatures via `OfflineAuthorityTrustAnchorProvider`, checks expiry/epoch rollback, and enforces `SecurityProvisioningGuard` (`DEBUG_TEST_ONLY` blocked in `!BuildConfig.DEBUG`).
  - Ed25519 Keystore & Wrapped-Tink compatibility (`Ed25519PublicKeyCodec`, `Ed25519SigningKeyBackend`, `HybridEd25519SigningProvider`):
    - Strict ASN.1 DER SPKI parser (`extractRawFromSpkiDetailed`) supports canonical RFC 8410 Ed25519 SPKI and OEM explicit-`NULL` parameter DER encodings while separating wrong-algorithm OIDs (`KEY_PURPOSE_MISMATCH`) from malformed DER (`MALFORMED_CRYPTOGRAPHIC_INPUT`).
    - When a **freshly generated** native Keystore Ed25519 alias fails post-generation inspection (`allowPartialCleanup == true`), only that newly created partial alias is deleted and `AndroidKeystoreEd25519Backend` returns `AlgorithmUnsupported`, allowing `HybridEd25519SigningProvider` to fall back cleanly to `WrappedTinkEd25519Backend` (hardware AES-256-GCM wrapped Tink producing identical raw 64B RFC 8032 signatures). Pre-existing incompatible Keystore entries are **never** automatically deleted or overwritten.
  - Persistent DTN Room database migrated to **version 3** (`MIGRATION_1_2`, `MIGRATION_2_3`) persisting `recipient_key_id` and `encapsulated_dek` with schema export enabled (`schemas/.../3.json`); legacy pre-v3 rows fail closed via `hasValidDec03EncapsulationMetadata() == false`.
  - Android manifest backup/extraction exclusions (`allowBackup="false"`, `resqnet_security`, `resqnet_trust`, `database`, `sharedpref`).
- **Implemented — Medha provisional (`IMPLEMENTED — MEDHA PROVISIONAL`, awaiting external/team review or external provisioning):**
  - `DEC-03` canonical codec (`Dec03CanonicalCodec`), `DEC-06` binary wire codec (`Dec06BinaryWireEnvelopeCodec` `"RQW1"`), HPKE context string `"RESQNET-SOS-HPKE-V1"`, `DEC-14` encrypted category default (`coarse_category = 0`), `DEC-04` DTN freshness bounds (`72h` max age, `5m` max future skew).
  - Offline responder credential & persistent revocation contracts (`AuthoritySignedResponderCredentialValidator` `RESQNET-CRED-V1`, `UnprovisionedAuthorityTrustAnchorProvider`, `ProvisionedAuthorityTrustAnchorProvider`, `FileOfflineRevocationStore` `RQRL` under `resqnet_trust/revocations.bin`).
  - Gateway decryption & `DEC-12` attestation security boundary (`CoordinatorGatewayDecryptionPort.verifyAndDecryptDec03`, `DefaultGatewayIngestionSecurityService`, `DtnEnvelopeGatewayMapper`, `GatewayAttestationService`, `GatewayAttestationVerifier`, `DtnResqnetApplication.createGatewayIngestionSecurityService`).
- **Blocked — external provisioning / infrastructure:**
  - `DEC-02`: One-time operational enrollment of a legitimate emergency agency Ed25519 trust anchor (`OfflineAuthorityTrustAnchorProvider`) and signed gateway X25519 public key bundle (`"RESQNET-GWKEY-V1"`) on citizen devices.
  - `DEC-01` / `DEC-05`: Emergency agency CA trust anchors and multi-device DTN CRL synchronization.
  - `DEC-11`: Backend REST ingestion server (no backend HTTP server exists in this repository).
- **Requires physical validation (`REQUIRES PHYSICAL VALIDATION`):**
  - OPPO CPH2705 (Android 15 / ColorOS 15) native Ed25519 `KeyInfo.purposes` / SPKI / fallback verification via `connectedDebugAndroidTest`.
  - Android Keystore `HARDWARE_STRONGBOX` / `HARDWARE_TEE` wrapping keys (API 26–32), native `AndroidKeyStore` Ed25519 KeyMint keys (API 33+), and live BLE / Wi-Fi Direct transfers on physical devices.

### Operational Key Enrollment & Physical-Device Testing Guide
1. **Gateway Key Generation:** Gateway device generates or loads its local X25519 HPKE keypair via `KeystoreProtectedHpkeRecipientKeyManager.getOrCreateRecipientKey(...)` and exports only the non-secret `EncryptionPublicKey` (`32B`) + `KeyId`.
2. **Authority Signing & Citizen Import:** The emergency agency authority signs a `GatewayRecipientKeyClaims` (`"RESQNET-GWKEY-V1"`) bundle using its Ed25519 CA key; citizen devices verify and store it via `DtnResqnetApplication.gatewayKeyImporter?.importSignedBundle(...)`. Until this bundle is imported (or if corrupted/expired/debug-origin-in-release), citizen SOS sealing fails closed with `KEY_NOT_FOUND`.
3. **Physical-Device Test Execution (from `android/app`):**
   - Attach inventory phones via USB (`adb devices -l`).
   - Run instrumentation suite: `.\gradlew.bat :app:connectedDebugAndroidTest --console=plain` (verifying `Ed25519SigningInstrumentedTest`, `HpkeKeystoreInstrumentedTest`, `AndroidKeystoreKeyProtectionProviderInstrumentedTest`, `AesGcmDekPayloadInstrumentedTest`, `TrustReplayCoordinatorInstrumentedTest`, `DtnPersistenceInstrumentedTest`).
   - Collect logcat for `RESQNET` / `AndroidKeyStore` on OPPO CPH2705 (Android 15) to verify native vs wrapped Tink fallback behavior on hardware.

## Security Decision Register (Medha Solo Completion Status)

> Note: No decision is falsely marked team-approved; provisional technical choices implemented by Medha carry `IMPLEMENTED — MEDHA PROVISIONAL`, external blockers carry `BLOCKED — EXTERNAL PROVISIONING`, and hardware-dependent checks carry `REQUIRES PHYSICAL VALIDATION`.

| Decision | Owner | Status | Proposed / Provisional Implementation & Security Rationale | Implementation Dependency | Supporting Tests | Required Approver |
|---|---|---|---|---|---|---|
| **DEC-01** | Medha | `IMPLEMENTED — MEDHA PROVISIONAL` (`BLOCKED — EXTERNAL PROVISIONING` for agency CA) | Citizens (`ANONYMOUS_CITIZEN`, `REGISTERED_CITIZEN`) originate SOS offline; `AUTHORIZED_RESPONDER` & `RESPONDER_ONLY_OPERATION` fail closed unless verified against `AuthoritySignedResponderCredentialValidator` (`RESQNET-CRED-V1`, wired in `DtnResqnetApplication`) bound to `OfflineAuthorityTrustAnchorProvider` + sender key + expiry + clear revocation. | Live agency Ed25519 trust anchor provisioning (`ProvisionedAuthorityTrustAnchorProvider`) | `DefaultSenderTrustEvaluatorTest`, `TrustAndVerificationModelsTest`, `OfflineTrustAndRevocationTest`, `SecurityProvisioningTest`, `TrustReplayCoordinatorInstrumentedTest` | Medha & Team |
| **DEC-02** | Medha | `IMPLEMENTED — MEDHA PROVISIONAL` (`BLOCKED — EXTERNAL PROVISIONING` for agency CA/bundle) | Per-payload ephemeral 256-bit DEK encrypted with AES-256-GCM and encapsulated via RFC 9180 HPKE X25519 (`info = "RESQNET-SOS-HPKE-V1"`). Wired to `FileProvisionedRecipientKeyStore` (`filesDir/resqnet_trust/recipient_keys.bin`) + `AuthoritySignedGatewayKeyImporter` (`"RESQNET-GWKEY-V1"`), retaining old `KeyId`s during rotation and enforcing `SecurityProvisioningGuard`. | Signed `"RESQNET-GWKEY-V1"` gateway pubkey enrollment with agency CA trust anchor | `SecurityProvisioningTest`, `TinkHpkeDekCipherTest`, `OutboundSosSecuritySealerTest`, `DtnSecureSosSubmissionGatewayTest`, `GatewayEndToEndIntegrationTest`, `HpkeKeystoreInstrumentedTest` | Medha & Manvitha |
| **DEC-03** | Medha | `IMPLEMENTED — MEDHA PROVISIONAL` | Wire-agnostic Big-Endian binary `DEC-03-SIG-V1` (`RESQNET-SIG-V1`) & `DEC-03-AAD-V1` (`RESQNET-AAD-V1`) in `Dec03CanonicalCodec`, strictly enforced in `OutboundSosSecuritySealer`, `Dec06BinaryWireEnvelopeCodec`, `InboundEnvelopeValidator`, `CoordinatorGatewayDecryptionPort.verifyAndDecryptDec03`, `DtnEnvelopeGatewayMapper`, and persisted in Room v3 (`recipient_key_id`, `encapsulated_dek`). | Team ratification of provisional canonical layout & `"RESQNET-SOS-HPKE-V1"` HPKE context | `CanonicalEnvelopeEncoderTest`, `Dec03GatewayIntegrationTest`, `GatewayEndToEndIntegrationTest`, `Dec06BinaryWireEnvelopeCodecTest`, `DtnSecureSosSubmissionGatewayTest` | Medha & Team |
| **DEC-04** | Medha | `IMPLEMENTED — MEDHA PROVISIONAL` (`REQUIRES PHYSICAL VALIDATION` for Keystore hardware) | Ephemeral 256-bit DEK per SOS payload eliminates multi-message payload nonce reuse; `ProposedDtnFreshnessPolicies.RECOMMENDED_DTN_FRESHNESS_POLICY` (`72h` max age, `5m` max future skew) wired in `DtnResqnetApplication` with atomic Room `RoomReplayRecordStore`. | Team confirmation of `72h`/`5m` bounds; physical device verification of Keystore wrapping keys | `DefaultReplayDetectorTest`, `RoomReplayRecordStoreTest`, `TinkAesGcmPayloadCipherTest`, `OfflineTrustAndRevocationTest`, `AesGcmDekPayloadInstrumentedTest` | Medha & Team |
| **DEC-05** | Medha | `IMPLEMENTED — MEDHA PROVISIONAL` (`BLOCKED — EXTERNAL PROVISIONING` for CRL gossip) | Monotonic, expiring `OfflineRevocationSnapshot` persisted atomically in backup-excluded `filesDir/resqnet_trust/revocations.bin` (`FileOfflineRevocationStore`, wired in `DtnResqnetApplication`); stale/expired/missing snapshots fail closed (`STATUS_UNAVAILABLE`) for responder claims. | Signed CRL issuer key & DTN CRL gossip sync across mesh | `OfflineTrustAndRevocationTest`, `DefaultSenderTrustEvaluatorTest`, `GatewayEndToEndIntegrationTest` | Medha & Team |
| **DEC-06** | Medha (provisional for Prathik) | `IMPLEMENTED — MEDHA PROVISIONAL` | Concrete Big-Endian binary wire codec `Dec06BinaryWireEnvelopeCodec` (`RQW1`) preserving all `DEC-03` fields + `recipient_key_id` + `encapsulated_dek` + credentials, wired into `DtnResqnetApplication` (`MeshToDtnIngressBridge` & `DtnSecureSosSubmissionGateway`). | Full-team ratification | `Dec06BinaryWireEnvelopeCodecTest`, `DtnSecureSosSubmissionGatewayTest`, `MeshToDtnIngressBridgeTest` | Prathik & Team |
| **DEC-07** | Medha / Prathik | `IMPLEMENTED — MEDHA PROVISIONAL` (`REQUIRES PHYSICAL VALIDATION`) | Bounded BLE GATT chunking & reassembly (`TransportFrameHeader` `0x5251`, `TransportFrameChunker`, `TransportFrameReassembler`, `BleGattOutgoingSender`, `BleGattIncomingReceiver`, `BleMeshNodeHost`). | Physical BLE MTU & airtime throughput verification across Android inventory devices | `BleGattIncomingReceiverTest`, `BleGattOutgoingSenderAndHostTest`, `MeshToDtnIngressBridgeTest` | Prathik & Team |
| **DEC-11** | Manvitha (no backend in repo) | `BLOCKED — NO BACKEND SERVICE IN REPOSITORY` | Gateway REST ingestion & dashboard API contracts (`docs/dashboard-api-contract.md`, `dashboard/src/data/dashboardDataSource.ts`) validated fail-closed with incident deduplication; no backend HTTP server exists in `D:\RESQNET`. | External FastAPI/backend service deployment outside current repository | `dashboardDataSource.test.ts`, `App.test.tsx` | Manvitha |
| **DEC-12** | Medha / Manvitha | `IMPLEMENTED — MEDHA PROVISIONAL` (`BLOCKED — NO BACKEND SERVICE IN REPOSITORY`) | Gateway verifies sig + trust + replay + recipient key ID and reconstructs `DEC-03-AAD-V1` before HPKE/AES decrypt; `DefaultGatewayIngestionSecurityService` + `GatewayAttestationService` (`DEC-12-ATT-V1`) mint attestations strictly from authentic `Decrypted` outcomes. | Backend HTTP endpoint (`DEC-11`) & gateway trust-anchor registration | `Dec03GatewayIntegrationTest`, `GatewayEndToEndIntegrationTest`, `OutboundSosSecuritySealerTest`, `SecurityIntegrationContractsTest` | Medha & Manvitha |
| **DEC-14** | Medha / Manvitha | `IMPLEMENTED — MEDHA PROVISIONAL` | Emergency category encrypted inside confidential inner AES-256-GCM JSON payload (`DtnSecureSosSubmissionGateway`); plaintext `coarse_category = 0` authenticated in AAD and signature. | Team confirmation of encrypted-only category metadata | `DtnSecureSosSubmissionGatewayTest`, `CanonicalEnvelopeEncoderTest` | Medha & Manvitha |
