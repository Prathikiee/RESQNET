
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
**Recommendation Status:** `PROPOSED — PENDING TEAM APPROVAL` (Decision `DEC-01` remains `OPEN` in `docs/wire-protocol-v1.md` until formal team review and approval; no cryptographic functionality is implemented or verified.)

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

## Status
Design preparation only. Cryptographic implementation is not yet verified.
