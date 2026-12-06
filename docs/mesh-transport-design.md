# RESQNET Mesh & Network Transport Design

## Owner
Prathik — Mesh Transport, Radio Abstraction, Packet Framing, and Peer Interfaces

## Objective
Provide offline peer discovery, privacy-preserving link management, bounded framing/reassembly, and reliable hop-by-hop store-carry-forward delivery over Bluetooth Low Energy (BLE) and Wi-Fi Direct without compromising cryptographic verification or DTN persistence invariants.

---

## Implemented Architecture (`android/app`)

### 1. Protocol Configuration (`com.resqnet.app.mesh.config.MeshProtocolConfig`)
- **BLE Service UUID (`wire-protocol-v1.md` Section 6.1):** `df0ee6ce-493b-4e02-adb3-ef15ba88282a` (preserved).
- **BLE Incoming Characteristic UUID (`PROVISIONAL`):** `df0ee6ce-493b-4e02-adb3-ef15ba88282b` (`PROPERTY_WRITE | PROPERTY_WRITE_NO_RESPONSE`, `PERMISSION_WRITE`), matching `BleGattIncomingReceiverTest` and exposed via `BleMeshEndpointConfig`.
- **BLE Framing / MTU Bounds (`PROVISIONAL`):**
  - `BLE_MIN_ATT_MTU = 23` (`20`-byte ATT write payload), `BLE_DEFAULT_REQUESTED_MTU = 517`, `BLE_MAX_WRITE_CHUNK_BYTES = 512`.
  - Effective frame length computed via `TransportFrameChunker.maxFrameBytesForAttMtu(attMtu, configuredMaxFrameBytes)`.
- **Wi-Fi Direct Configuration (`WifiDirectEndpointConfig`, `PROVISIONAL`):**
  - DNS-SD service instance `"resqnet"`, service type `"_resqnet._tcp"`.
  - Default TCP port `48951` (ephemeral `0` supported for test/dynamic bind), `WIFI_DIRECT_MAX_FRAME_BYTES = 1400`, connect timeout `10s`, transfer timeout `20s`.
- **Bounded Reassembly (`FrameReassemblyConfig`):**
  - `maxEnvelopeBytes = 16,384` (16 KiB), `maxChunksPerMessage = 512`, `maxConcurrentSessions = 16`, `sessionTimeoutMillis = 30,000` ms.

### 2. BLE Transport Stack
- **Permissions & Adapter (`BlePermissionManager`, `BleAdapterManager`):**
  - API 31+ requires `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`, `BLUETOOTH_ADVERTISE` (explicit capability subsets).
  - API 26–30 requires `ACCESS_FINE_LOCATION` for scanning.
  - Verifies `FEATURE_BLUETOOTH_LE`, adapter availability, and `BluetoothAdapter.isEnabled`.
- **Discovery (`BleAdvertiser`, `BleScanner`):**
  - `BleAdvertiser` broadcasts only the RESQNET Service UUID (`setIncludeDeviceName(false)`, `setIncludeTxPowerLevel(false)`).
  - `BleScanner` filters on the Service UUID and maps `BluetoothDevice.address` strictly internally to an ephemeral per-session `BlePeer.peerId`.
- **GATT Server & Client (`BleGattIncomingReceiver`, `BleGattOutgoingSender`):**
  - `BleGattIncomingReceiver` serializes per-peer incoming writes via per-session `Mutex`, guards against post-disconnect stale writes, tracks negotiated `onMtuChanged`, cleans up `BluetoothGattServer` on `onServiceAdded` failures, and guarantees `sendResponse` when `responseNeeded = true`.
  - `BleGattOutgoingSender` negotiates ATT MTU before chunking, reuses a single GATT connection across a pending DTN batch, retries transient GATT busy write states (up to `3` chunk retries), fails closed on `PEER_REJECTED`, aborts remaining unclaimed batch envelopes on `CONNECTION_LOST`/`TIMED_OUT` without false retry penalties, and executes `NonCancellable` `onTransmissionFailed` rollback on failure or cancellation.
- **Host Lifecycle (`BleMeshNodeHost`):**
  - Starts GATT server, advertiser, and scanner atomically with synchronous and asynchronous failure rollback.
  - Maintains a bounded peer cache (`MAX_TRACKED_PEERS = 32`, `45s` stale prune) with per-peer sync cooldown (`5s`) and exponential failure backoff (`5s`..`60s`).
  - Monitors `BluetoothAdapter.ACTION_STATE_CHANGED` to tear down cleanly on `STATE_OFF` and recover on `STATE_ON`.

### 3. Wi-Fi Direct Transport Stack (`com.resqnet.app.mesh.wifidirect`)
- **Permissions & Adapter (`WifiDirectPermissionManager`, `WifiDirectAdapterManager`):**
  - API 33+ requires `NEARBY_WIFI_DEVICES`; API 26–32 requires `ACCESS_FINE_LOCATION`.
  - Manifest also declares `ACCESS_WIFI_STATE`, `CHANGE_WIFI_STATE`, `INTERNET`, and optional `android.hardware.wifi.direct`.
- **Discovery & Connection (`WifiDirectDiscoveryManager`, `WifiDirectConnectionManager`):**
  - Advertises and discovers `_resqnet._tcp` DNS-SD services carrying the listening TCP port in TXT records without static MACs or PII; assigns ephemeral session `WifiDirectPeer.peerId`.
  - Manages `WifiP2pManager.connect(...)`, `GROUP_OWNER` vs `CLIENT` role resolution via `WifiP2pInfo`, disconnects, and `cancelConnect`/`removeGroup`/`channel.close()` teardown.
- **Bounded Socket Transfer & Host (`WifiDirectSocketReceiver`, `WifiDirectSocketSender`, `WifiDirectNodeHost`):**
  - Streams length-bounded TCP records (`RECORD_DATA_FRAME` wrapping `0x5251` frames, `RECORD_PEER_HELLO` for bidirectional Group Owner → Client socket discovery, `RECORD_END_OF_BATCH`) with explicit per-frame receiver acks (`ACK_AWAITING_MORE`, `ACK_ENQUEUED`, `ACK_REJECTED`, `ACK_FAILED`).
  - Purges incomplete reassembly buffers on socket EOF/IOException and rolls back DTN state via `NonCancellable` `onTransmissionFailed` whenever transfer fails or the peer rejects the frame.

### 4. Wire Framing, Security Boundary & App Coordination
- **Shared Framing & Security Pipeline:** Both BLE and Wi-Fi Direct pass all inbound frames exclusively through:
  `TransportFrameReassembler` (`0x5251`) → `Dec06BinaryWireEnvelopeCodec` (`"RQW1"`) → `InboundEnvelopeValidator` (`StrictDec03InboundEnvelopeValidator`) → `SecureDtnIngress` → `DtnDatabase`.
- **Application Lifecycle & Runtime Permissions (`DtnResqnetApplication`, `MainActivity`, `MeshPermissionPolicy`, `MeshPermissionController`, `MeshStatusAndPermissionsCard`, `MeshTransportCoordinator`):**
  - `MeshPermissionPolicy` enforces API-level requirements (`BLUETOOTH_SCAN`/`BLUETOOTH_CONNECT`/`BLUETOOTH_ADVERTISE` on API 31+, `NEARBY_WIFI_DEVICES` on API 33+, `ACCESS_FINE_LOCATION` on API 26–30 BLE scan and API 26–32 Wi-Fi Direct, plus configurable API 33+ Wi-Fi Direct location discovery compatibility) and requests strictly permissions required by enabled transports.
  - `MeshTransportCoordinator` starts only when required permissions for at least one enabled transport are granted, starts/stops BLE and Wi-Fi Direct independently across partial grants, awaits `startupRecoveryJob` before initial outbound sync, and suspends affected transports immediately upon runtime revocation via `reconcilePermissions()`.
  - `MainActivity` + `MeshPermissionController` + `MeshStatusAndPermissionsCard` provide user-initiated permission prompts, temporary vs permanent denial handling (`Open Mesh Settings`), `onStart`/`onStop` gating, and `onResume` revocation reconciliation without modifying `SosViewModel` SOS submission or security paths.

---

## Known Software / External Gaps
1. **Gateway Role Authentication (`DEC-12` / `DEC-13`):** Mesh transports default `reachedGateway = false` (`FORWARDED_TO_PEER`) because peer-to-peer gateway role authentication and reverse dashboard ACK propagation (`DEC-13`) remain unratified.
2. **Foreground Service:** Mesh transports currently run during `MainActivity` active foreground lifecycle (`onStart`/`onResume`/`onStop`); long-lived screen-off background mesh relay would require a dedicated Android foreground service (`connectedDevice` type) once team scope calls for it.
3. **External Security / Backend Blockers:** Gateway key provisioning (`DEC-02`), authority CA provisioning (`DEC-01`), backend REST ingestion (`DEC-11`), and Android Keystore Ed25519 hardware testing remain outside Mesh & Network scope.

---

## Physical-Device Testing Checklist (Tomorrow with Medha)
1. **Provision Permissions & Radios on Test Devices (`SM-A156E`, `CPH2705`, `V2355`):**
   - Grant `BLUETOOTH_SCAN`, `BLUETOOTH_CONNECT`, `BLUETOOTH_ADVERTISE`, `NEARBY_WIFI_DEVICES`, and `ACCESS_FINE_LOCATION` (or via App Info / `adb shell pm grant`).
   - Enable Bluetooth, Wi-Fi, and Location services on both devices.
2. **BLE Discovery & Advertising Interoperability:**
   - Verify `BleAdvertiser` starts (`ADVERTISE_MODE_LOW_POWER`) and `BleScanner` discovers peer `ServiceUuid = df0ee6ce-493b-4e02-adb3-ef15ba88282a` across Samsung (`API 36`), OPPO (`API 35`), and Vivo (`API 36`).
   - Confirm no static MAC addresses or device names leak in BLE advertisements or logs.
3. **BLE GATT MTU Negotiation & Throughput Benchmark (`DEC-07`):**
   - Measure negotiated `onMtuChanged` values across device pairs (expect `185`–`517` bytes) and fallback behavior if MTU stays `23`.
   - Measure end-to-end airtime and chunk count for a real `Dec06` (`RQW1`) SOS envelope.
4. **BLE End-to-End Relay & DTN Rollback on Radio Drop:**
   - Originator creates SOS offline (with Medha's debug/provisioned gateway key) → auto-sync transfers over BLE GATT → Relay verifies signature, stores in Room `resqnet_dtn.db`, and re-forwards to 3rd device (`CoordinatorGatewayDecryptionPort` decrypts!).
   - Walk out of range / toggle Bluetooth OFF mid-transfer → verify sender rolls back `TRANSMITTING` → `QUEUED_OFFLINE`, receiver clears partial fragments, and reconnect completes delivery.
5. **Wi-Fi Direct P2P Discovery, Group Formation & Bidirectional Socket Sync:**
   - Verify `_resqnet._tcp` DNS-SD service discovery resolves peer port on Android 15/16.
   - Verify P2P connection (Client → Group Owner AND Group Owner → Client via `PEER_HELLO`) transfers queued SOS envelopes over `1400`B TCP frames.
   - Verify socket drop mid-batch leaves unclaimed messages untouched and recovers cleanly on reconnect.
6. **Hardware Security Co-Test (with Medha):**
   - Run `connectedDebugAndroidTest` including `TrustReplayCoordinatorInstrumentedTest`, `Ed25519SigningInstrumentedTest`, and `DtnPersistenceInstrumentedTest#duplicateRejectionAfterRestart_rejectsDuplicateOutboundAndIngressReplay` to confirm Medha's Keystore Ed25519 behavior on physical phones.
