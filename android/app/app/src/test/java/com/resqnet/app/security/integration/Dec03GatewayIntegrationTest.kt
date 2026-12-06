package com.resqnet.app.security.integration

import com.resqnet.app.security.crypto.AesGcmSealedPayload
import com.resqnet.app.security.crypto.CanonicalHeaderMetadata
import com.resqnet.app.security.crypto.CanonicalLocationFlag
import com.resqnet.app.security.crypto.CanonicalPriority
import com.resqnet.app.security.crypto.CanonicalSignedEnvelopeInput
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.HpkeDekCipher
import com.resqnet.app.security.crypto.HpkeEncapsulatedDek
import com.resqnet.app.security.crypto.PlaintextPayload
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
import com.resqnet.app.security.crypto.TinkEd25519Support
import com.resqnet.app.security.crypto.TinkHpkeDekCipher
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.DecryptionKeyHandle
import com.resqnet.app.security.key.EncryptionPublicKey
import com.resqnet.app.security.key.KeyAlias
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.KeyProtectionLevel
import com.resqnet.app.security.key.KeyProtectionProvider
import com.resqnet.app.security.key.KeyRole
import com.resqnet.app.security.key.ProtectedKeyBlob
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.SigningPublicKey
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.InMemoryHpkeKeyRecordStore
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.replay.ReplayCheckRequest
import com.resqnet.app.security.replay.ReplayEntry
import com.resqnet.app.security.replay.ReplayRecordStore
import com.resqnet.app.security.replay.ReplayStoreRecordOutcome
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import com.resqnet.app.security.verification.SecurityVerificationRequest
import com.resqnet.app.security.verification.SignatureOutcome
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class Dec03GatewayIntegrationTest {

    private val verifier = TinkEd25519SignatureVerifier()
    private val dekGenerator = SecureRandomDekGenerator()
    private val aeadCipher = TinkAesGcmPayloadCipher()

    @Test
    fun endToEndSignVerifyAndEncryptDecryptWithIndependentAadReconstruction() = runBlocking {
        val signingKeyPair = TinkEd25519Support.generateRawKeyPair()
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
            TestAesKeyProtectionProvider(),
            InMemoryHpkeKeyRecordStore(),
        )
        val realHpkeCipher = TinkHpkeDekCipher(hpkeManager)
        val spyHpke = SpyHpkeDekCipher(realHpkeCipher)

        try {
            val gatewayKeyId = KeyId("gw-prod-1")
            val gatewayHandle = DecryptionKeyHandle(KeyAlias("gw.dec03.1"), keyId = gatewayKeyId)
            val gatewayPub = (hpkeManager.getOrCreateRecipientKey(gatewayHandle) as SecurityOutcome.Success).value.publicKey!!

            val header = CanonicalHeaderMetadata.fromSecurityTypes(
                protocolVersion = 1,
                messageId = "dec03-e2e-001",
                senderPublicKey = SigningPublicKey(signingKeyPair.rawPublicKeyBytes),
                creationTimeMillis = 45_000L,
                ttlExpiryMillis = 120_000L,
                priority = CanonicalPriority.CRITICAL,
                coarseCategory = 2,
                locationFlag = CanonicalLocationFlag.AVAILABLE,
                recipientKeyId = gatewayKeyId,
            )
            val plaintextBytes = "RESQNET_SOS:FLOOR=3:ADULTS=2".encodeToByteArray()

            // Sender-side Encrypt-then-Sign sequence using DEC-03-AAD-V1 and DEC-03-SIG-V1
            val senderAad = (Dec03CanonicalCodec.encodeAssociatedDataValue(header) as SecurityOutcome.Success).value
            val (sealedPayload, encapsulatedDek) = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
                val sealed = (aeadCipher.encrypt(dek, PlaintextPayload(plaintextBytes), senderAad) as SecurityOutcome.Success).value
                val encap = (realHpkeCipher.encapsulateDek(gatewayPub, dek) as SecurityOutcome.Success).value
                sealed to encap
            }
            val canonicalSignedBytes = (
                Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                    CanonicalSignedEnvelopeInput.fromSealedPayload(header, sealedPayload, encapsulatedDek),
                ) as SecurityOutcome.Success
                ).value
            val signature = SignatureBytes(
                TinkEd25519Support.signRaw(
                    privateSeedBytes = signingKeyPair.privateSeedBytes,
                    rawPublicKeyBytes = signingKeyPair.rawPublicKeyBytes,
                    payload = canonicalSignedBytes,
                ),
            )

            // Relay verifies canonical signed bytes without decryption
            val relayReplayStore = SpyReplayRecordStore()
            val relayPort = CoordinatorMeshIncomingSecurityPort(
                SecurityVerificationCoordinator(
                    signatureVerifier = verifier,
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(relayReplayStore, currentTimeMillis = { 50_000L }),
                ),
            )
            val relayDecision = relayPort.verifyIncomingForRelay(
                SecurityVerificationRequest(
                    senderPublicKey = SigningPublicKey(signingKeyPair.rawPublicKeyBytes),
                    canonicalPayload = canonicalSignedBytes,
                    signature = signature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    replayCheckRequest = ReplayCheckRequest(header.messageId, header.creationTimeMillis, header.ttlExpiryMillis),
                ),
            )
            assertTrue(relayDecision.isEligibleForRelayForwarding)
            assertEquals(PayloadDecryptionOutcome.NOT_ATTEMPTED, relayDecision.verificationOutcome.payloadDecryptionOutcome)
            assertEquals(1, relayReplayStore.size())

            // Gateway independently reconstructs both DEC-03-SIG-V1 and DEC-03-AAD-V1 from parsed fields
            val gatewayReplayStore = SpyReplayRecordStore()
            val gatewayPort = CoordinatorGatewayDecryptionPort(
                coordinator = SecurityVerificationCoordinator(
                    signatureVerifier = verifier,
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(gatewayReplayStore, currentTimeMillis = { 50_000L }),
                ),
                hpkeDekCipher = spyHpke,
                payloadCipher = aeadCipher,
            )

            val outcome = gatewayPort.verifyAndDecryptDec03(
                Dec03GatewayDecryptionRequest(
                    header = header,
                    signature = signature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = encapsulatedDek,
                    sealedPayload = sealedPayload,
                    receivedCanonicalSignedBytes = canonicalSignedBytes,
                ),
            )

            assertTrue(outcome is GatewayDecryptionOutcome.Decrypted)
            val decrypted = outcome as GatewayDecryptionOutcome.Decrypted
            decrypted.use { result ->
                assertArrayEquals(plaintextBytes, result.toByteArray())
            }
            assertEquals(1, spyHpke.decapsulateCalls)
            assertEquals(1, gatewayReplayStore.size())
        } finally {
            signingKeyPair.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun recipientKeySubstitutionAndInconsistentOptionalFieldsRejectBeforeReplayAndHpke() = runBlocking {
        val signingKeyPair = TinkEd25519Support.generateRawKeyPair()
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
            TestAesKeyProtectionProvider(),
            InMemoryHpkeKeyRecordStore(),
        )
        val realHpkeCipher = TinkHpkeDekCipher(hpkeManager)
        val spyHpke = SpyHpkeDekCipher(realHpkeCipher)

        try {
            val expectedKeyId = KeyId("gw-expected")
            val wrongKeyId = KeyId("gw-substituted")
            val gatewayHandle = DecryptionKeyHandle(KeyAlias("gw.key.match"), keyId = expectedKeyId)
            val wrongHandle = DecryptionKeyHandle(KeyAlias("gw.key.match"), keyId = wrongKeyId)
            val noKeyIdHandle = DecryptionKeyHandle(KeyAlias("gw.key.match"), keyId = null)
            val gatewayPub = (hpkeManager.getOrCreateRecipientKey(gatewayHandle) as SecurityOutcome.Success).value.publicKey!!

            val replayStore = SpyReplayRecordStore()
            val port = CoordinatorGatewayDecryptionPort(
                coordinator = SecurityVerificationCoordinator(
                    signatureVerifier = verifier,
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 50_000L }),
                ),
                hpkeDekCipher = spyHpke,
                payloadCipher = aeadCipher,
            )

            // Signed envelope explicitly addressed to gw-expected
            val addressedHeader = CanonicalHeaderMetadata.fromSecurityTypes(
                messageId = "dec03-key-match-1",
                senderPublicKey = SigningPublicKey(signingKeyPair.rawPublicKeyBytes),
                creationTimeMillis = 45_000L,
                ttlExpiryMillis = 120_000L,
                priority = CanonicalPriority.URGENT,
                locationFlag = CanonicalLocationFlag.AVAILABLE,
                recipientKeyId = expectedKeyId,
            )
            val addressedAad = (Dec03CanonicalCodec.encodeAssociatedDataValue(addressedHeader) as SecurityOutcome.Success).value
            val (addressedSealed, addressedDek) = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
                (aeadCipher.encrypt(dek, PlaintextPayload("MSG".encodeToByteArray()), addressedAad) as SecurityOutcome.Success).value to
                    (realHpkeCipher.encapsulateDek(gatewayPub, dek) as SecurityOutcome.Success).value
            }
            val addressedSigBytes = (
                Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                    CanonicalSignedEnvelopeInput.fromSealedPayload(addressedHeader, addressedSealed, addressedDek),
                ) as SecurityOutcome.Success
                ).value
            val addressedSig = SignatureBytes(
                TinkEd25519Support.signRaw(signingKeyPair.privateSeedBytes, signingKeyPair.rawPublicKeyBytes, addressedSigBytes),
            )

            // 1. Recipient key handle substitution (gw-substituted vs gw-expected)
            val substitutedRes = port.verifyAndDecryptDec03(
                Dec03GatewayDecryptionRequest(
                    header = addressedHeader,
                    signature = addressedSig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = wrongHandle,
                    encapsulatedDek = addressedDek,
                    sealedPayload = addressedSealed,
                    receivedCanonicalSignedBytes = addressedSigBytes,
                ),
            ) as GatewayDecryptionOutcome.Rejected
            assertEquals(SecurityFailureCode.KEY_NOT_FOUND, substitutedRes.verificationOutcome.failure?.code)
            assertEquals(0, replayStore.recordCalls)
            assertEquals(0, spyHpke.decapsulateCalls)

            // 2. Envelope specifies recipient_key_id, local handle has keyId = null
            val missingHandleKeyIdRes = port.verifyAndDecryptDec03(
                Dec03GatewayDecryptionRequest(
                    header = addressedHeader,
                    signature = addressedSig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = noKeyIdHandle,
                    encapsulatedDek = addressedDek,
                    sealedPayload = addressedSealed,
                ),
            ) as GatewayDecryptionOutcome.Rejected
            assertEquals(SecurityFailureCode.KEY_NOT_FOUND, missingHandleKeyIdRes.verificationOutcome.failure?.code)
            assertEquals(0, replayStore.recordCalls)
            assertEquals(0, spyHpke.decapsulateCalls)

            // 3. Envelope omits recipient_key_id (null), local handle requires expectedKeyId
            val implicitHeader = CanonicalHeaderMetadata.fromSecurityTypes(
                messageId = "dec03-key-match-1",
                senderPublicKey = SigningPublicKey(signingKeyPair.rawPublicKeyBytes),
                creationTimeMillis = 45_000L,
                ttlExpiryMillis = 120_000L,
                priority = CanonicalPriority.URGENT,
                locationFlag = CanonicalLocationFlag.AVAILABLE,
                recipientKeyId = null,
            )
            val implicitAad = (Dec03CanonicalCodec.encodeAssociatedDataValue(implicitHeader) as SecurityOutcome.Success).value
            val (implicitSealed, implicitDek) = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
                (aeadCipher.encrypt(dek, PlaintextPayload("MSG".encodeToByteArray()), implicitAad) as SecurityOutcome.Success).value to
                    (realHpkeCipher.encapsulateDek(gatewayPub, dek) as SecurityOutcome.Success).value
            }
            val implicitSigBytes = (
                Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                    CanonicalSignedEnvelopeInput.fromSealedPayload(implicitHeader, implicitSealed, implicitDek),
                ) as SecurityOutcome.Success
                ).value
            val implicitSig = SignatureBytes(
                TinkEd25519Support.signRaw(signingKeyPair.privateSeedBytes, signingKeyPair.rawPublicKeyBytes, implicitSigBytes),
            )

            val inconsistentOptionalRes = port.verifyAndDecryptDec03(
                Dec03GatewayDecryptionRequest(
                    header = implicitHeader,
                    signature = implicitSig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = implicitDek,
                    sealedPayload = implicitSealed,
                ),
            ) as GatewayDecryptionOutcome.Rejected
            assertEquals(
                SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
                inconsistentOptionalRes.verificationOutcome.failure?.code,
            )
            assertEquals(0, replayStore.recordCalls)
            assertEquals(0, spyHpke.decapsulateCalls)

            // 4. Consistent (recipient_key_id = null, handle.keyId = null) succeeds
            val implicitOk = port.verifyAndDecryptDec03(
                Dec03GatewayDecryptionRequest(
                    header = implicitHeader,
                    signature = implicitSig,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = noKeyIdHandle,
                    encapsulatedDek = implicitDek,
                    sealedPayload = implicitSealed,
                ),
            )
            assertTrue(implicitOk is GatewayDecryptionOutcome.Decrypted)
            (implicitOk as GatewayDecryptionOutcome.Decrypted).close()
            assertEquals(1, spyHpke.decapsulateCalls)
            assertEquals(1, replayStore.recordCalls)
        } finally {
            signingKeyPair.privateSeedBytes.fill(0)
        }
    }

    @Test
    fun tamperingEncapsulatedDekNonceTagCiphertextHeaderOrVersionFailsBeforeReplayReservation() = runBlocking {
        val signingKeyPair = TinkEd25519Support.generateRawKeyPair()
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
            TestAesKeyProtectionProvider(),
            InMemoryHpkeKeyRecordStore(),
        )
        val realHpkeCipher = TinkHpkeDekCipher(hpkeManager)
        val spyHpke = SpyHpkeDekCipher(realHpkeCipher)

        try {
            val gatewayKeyId = KeyId("gw-tamper")
            val gatewayHandle = DecryptionKeyHandle(KeyAlias("gw.tamper"), keyId = gatewayKeyId)
            val gatewayPub = (hpkeManager.getOrCreateRecipientKey(gatewayHandle) as SecurityOutcome.Success).value.publicKey!!

            val validHeader = CanonicalHeaderMetadata.fromSecurityTypes(
                messageId = "dec03-tamper-id-99",
                senderPublicKey = SigningPublicKey(signingKeyPair.rawPublicKeyBytes),
                creationTimeMillis = 45_000L,
                ttlExpiryMillis = 120_000L,
                priority = CanonicalPriority.ROUTINE,
                coarseCategory = 0,
                locationFlag = CanonicalLocationFlag.UNAVAILABLE,
                recipientKeyId = gatewayKeyId,
            )
            val validAad = (Dec03CanonicalCodec.encodeAssociatedDataValue(validHeader) as SecurityOutcome.Success).value
            val (validSealed, validDek) = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { dek ->
                (aeadCipher.encrypt(dek, PlaintextPayload("CONFIDENTIAL".encodeToByteArray()), validAad) as SecurityOutcome.Success).value to
                    (realHpkeCipher.encapsulateDek(gatewayPub, dek) as SecurityOutcome.Success).value
            }
            val validSignedBytes = (
                Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                    CanonicalSignedEnvelopeInput.fromSealedPayload(validHeader, validSealed, validDek),
                ) as SecurityOutcome.Success
                ).value
            val validSignature = SignatureBytes(
                TinkEd25519Support.signRaw(signingKeyPair.privateSeedBytes, signingKeyPair.rawPublicKeyBytes, validSignedBytes),
            )

            val replayStore = SpyReplayRecordStore()
            val port = CoordinatorGatewayDecryptionPort(
                coordinator = SecurityVerificationCoordinator(
                    signatureVerifier = verifier,
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(replayStore, currentTimeMillis = { 50_000L }),
                ),
                hpkeDekCipher = spyHpke,
                payloadCipher = aeadCipher,
            )

            // Alternate validly-encapsulated DEK under same gateway key (proves DEK swap fails at Ed25519 BEFORE HPKE decapsulation)
            val alternateDek = (dekGenerator.generateDek() as SecurityOutcome.Success).value.use { otherDek ->
                (realHpkeCipher.encapsulateDek(gatewayPub, otherDek) as SecurityOutcome.Success).value
            }

            val attackRequests = listOf(
                // 1. Header priority tampering without re-signing
                Dec03GatewayDecryptionRequest(
                    header = CanonicalHeaderMetadata.fromSecurityTypes(
                        messageId = validHeader.messageId,
                        senderPublicKey = SigningPublicKey(signingKeyPair.rawPublicKeyBytes),
                        creationTimeMillis = validHeader.creationTimeMillis,
                        ttlExpiryMillis = validHeader.ttlExpiryMillis,
                        priority = CanonicalPriority.CRITICAL,
                        coarseCategory = validHeader.coarseCategory,
                        locationFlag = CanonicalLocationFlag.UNAVAILABLE,
                        recipientKeyId = gatewayKeyId,
                    ),
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = validDek,
                    sealedPayload = validSealed,
                ),
                // 2. Parsed header disagrees with transmitted receivedCanonicalSignedBytes
                Dec03GatewayDecryptionRequest(
                    header = CanonicalHeaderMetadata.fromSecurityTypes(
                        messageId = "dec03-squatted-id",
                        senderPublicKey = SigningPublicKey(signingKeyPair.rawPublicKeyBytes),
                        creationTimeMillis = validHeader.creationTimeMillis,
                        ttlExpiryMillis = validHeader.ttlExpiryMillis,
                        priority = CanonicalPriority.ROUTINE,
                        locationFlag = CanonicalLocationFlag.UNAVAILABLE,
                        recipientKeyId = gatewayKeyId,
                    ),
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = validDek,
                    sealedPayload = validSealed,
                    receivedCanonicalSignedBytes = validSignedBytes,
                ),
                // 3. Encapsulated DEK substitution
                Dec03GatewayDecryptionRequest(
                    header = validHeader,
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = alternateDek,
                    sealedPayload = validSealed,
                ),
                // 4. Nonce tampering
                Dec03GatewayDecryptionRequest(
                    header = validHeader,
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = validDek,
                    sealedPayload = AesGcmSealedPayload(
                        nonce = validSealed.nonceBytes().also { it[0] = (it[0].toInt() xor 0x01).toByte() },
                        ciphertext = validSealed.ciphertextBytes(),
                        authenticationTag = validSealed.authenticationTagBytes(),
                    ),
                ),
                // 5. Auth tag tampering
                Dec03GatewayDecryptionRequest(
                    header = validHeader,
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = validDek,
                    sealedPayload = AesGcmSealedPayload(
                        nonce = validSealed.nonceBytes(),
                        ciphertext = validSealed.ciphertextBytes(),
                        authenticationTag = validSealed.authenticationTagBytes().also { it[0] = (it[0].toInt() xor 0x01).toByte() },
                    ),
                ),
                // 6. Ciphertext tampering
                Dec03GatewayDecryptionRequest(
                    header = validHeader,
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = validDek,
                    sealedPayload = AesGcmSealedPayload(
                        nonce = validSealed.nonceBytes(),
                        ciphertext = validSealed.ciphertextBytes().also { it[0] = (it[0].toInt() xor 0x01).toByte() },
                        authenticationTag = validSealed.authenticationTagBytes(),
                    ),
                ),
                // 7. Unknown protocol version
                Dec03GatewayDecryptionRequest(
                    header = CanonicalHeaderMetadata(
                        protocolVersion = 99,
                        messageId = validHeader.messageId,
                        senderPublicKey = validHeader.senderPublicKeyBytes(),
                        creationTimeMillis = validHeader.creationTimeMillis,
                        ttlExpiryMillis = validHeader.ttlExpiryMillis,
                        priority = validHeader.priority,
                        coarseCategory = validHeader.coarseCategory,
                        locationFlag = validHeader.locationFlag,
                        recipientKeyId = validHeader.recipientKeyId,
                    ),
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = validDek,
                    sealedPayload = validSealed,
                ),
                // 8. Cross-domain substitution (AAD passed as canonical signed bytes) & truncated canonical bytes
                Dec03GatewayDecryptionRequest(
                    header = validHeader,
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = validDek,
                    sealedPayload = validSealed,
                    receivedCanonicalSignedBytes = validAad.toByteArray(),
                ),
                // 9. Caller-supplied mismatched AAD rejected BEFORE signature/replay/decryption
                Dec03GatewayDecryptionRequest(
                    header = validHeader,
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = validDek,
                    sealedPayload = validSealed,
                    receivedAssociatedData = "FORGED-AAD".encodeToByteArray(),
                ),
            )

            for (attack in attackRequests) {
                val res = port.verifyAndDecryptDec03(attack)
                assertTrue(res is GatewayDecryptionOutcome.Rejected)
                assertEquals(ReplayOutcome.NOT_CHECKED, res.verificationOutcome.replayOutcome)
                assertEquals(PayloadDecryptionOutcome.NOT_ATTEMPTED, res.verificationOutcome.payloadDecryptionOutcome)
            }

            // CRITICAL INVARIANT: None of those canonical/tamper rejections poisoned the replay store or called HPKE decapsulate
            assertEquals(0, replayStore.recordCalls)
            assertEquals(0, replayStore.size())
            assertEquals(0, spyHpke.decapsulateCalls)

            // Genuine envelope afterwards MUST succeed cleanly (no replay squatting occurred)
            val ok = port.verifyAndDecryptDec03(
                Dec03GatewayDecryptionRequest(
                    header = validHeader,
                    signature = validSignature,
                    claimedCategory = SenderCategory.ANONYMOUS_CITIZEN,
                    requestedOperation = SecurityOperation.SEND_SOS,
                    decryptionKey = gatewayHandle,
                    encapsulatedDek = validDek,
                    sealedPayload = validSealed,
                    receivedCanonicalSignedBytes = validSignedBytes,
                    receivedAssociatedData = validAad.toByteArray(),
                ),
            )
            assertTrue(ok is GatewayDecryptionOutcome.Decrypted)
            assertEquals(SignatureOutcome.SIGNATURE_VERIFIED, ok.verificationOutcome.signatureOutcome)
            assertEquals(1, replayStore.recordCalls)
            assertEquals(1, spyHpke.decapsulateCalls)
            (ok as GatewayDecryptionOutcome.Decrypted).close()
        } finally {
            signingKeyPair.privateSeedBytes.fill(0)
        }
    }

    private class SpyReplayRecordStore : ReplayRecordStore {
        private val delegate = InMemoryReplayRecordStore()
        var recordCalls: Int = 0
            private set

        override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> {
            recordCalls++
            return delegate.recordIfAbsent(entry)
        }

        override suspend fun purgeExpired(nowMillis: Long): SecurityOutcome<Int> =
            delegate.purgeExpired(nowMillis)

        fun size(): Int = delegate.size()
    }

    private class SpyHpkeDekCipher(
        private val delegate: HpkeDekCipher,
    ) : HpkeDekCipher {
        var decapsulateCalls: Int = 0
            private set

        override suspend fun encapsulateDek(
            recipientPublicKey: EncryptionPublicKey,
            dek: SecretKeyMaterial,
            contextInfo: ByteArray?,
        ): SecurityOutcome<HpkeEncapsulatedDek> =
            delegate.encapsulateDek(recipientPublicKey, dek, contextInfo)

        override suspend fun decapsulateDek(
            recipientKey: DecryptionKeyHandle,
            encapsulatedDek: HpkeEncapsulatedDek,
            contextInfo: ByteArray?,
        ): SecurityOutcome<SecretKeyMaterial> {
            decapsulateCalls++
            return delegate.decapsulateDek(recipientKey, encapsulatedDek, contextInfo)
        }
    }

    private class TestAesKeyProtectionProvider : KeyProtectionProvider {
        private val keys = ConcurrentHashMap<String, SecretKey>()
        private val random = SecureRandom()

        override fun supportedProtectionLevels(role: KeyRole): Set<KeyProtectionLevel> =
            setOf(KeyProtectionLevel.KEYSTORE_WRAPPED_SOFTWARE)

        override suspend fun protectKeyMaterial(
            wrappingKey: WrappingKeyHandle,
            keyMaterial: SecretKeyMaterial,
        ): SecurityOutcome<ProtectedKeyBlob> {
            val key = keys.computeIfAbsent(wrappingKey.alias.value) {
                KeyGenerator.getInstance("AES").apply { init(256, random) }.generateKey()
            }
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            val iv = ByteArray(12).also { random.nextBytes(it) }
            cipher.init(Cipher.ENCRYPT_MODE, key, GCMParameterSpec(128, iv))
            return SecurityOutcome.Success(
                ProtectedKeyBlob(
                    ciphertext = keyMaterial.useBytes { cipher.doFinal(it) },
                    metadata = iv,
                ),
            )
        }

        override suspend fun unprotectKeyMaterial(
            wrappingKey: WrappingKeyHandle,
            protectedBlob: ProtectedKeyBlob,
        ): SecurityOutcome<SecretKeyMaterial> {
            val key = keys.getValue(wrappingKey.alias.value)
            val cipher = Cipher.getInstance("AES/GCM/NoPadding")
            cipher.init(Cipher.DECRYPT_MODE, key, GCMParameterSpec(128, protectedBlob.toMetadataByteArray()))
            return SecurityOutcome.Success(
                SecretKeyMaterial.takeOwnership(cipher.doFinal(protectedBlob.toCiphertextByteArray())),
            )
        }

        override suspend fun deleteWrappingKey(wrappingKey: WrappingKeyHandle): SecurityOutcome<Unit> {
            keys.remove(wrappingKey.alias.value)
            return SecurityOutcome.Success(Unit)
        }
    }
}
