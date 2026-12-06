package com.resqnet.app.security.integration

import com.resqnet.app.domain.sos.EmergencyCategory
import com.resqnet.app.domain.sos.LocationStatus
import com.resqnet.app.domain.sos.SosDraft
import com.resqnet.app.domain.sos.SosLocation
import com.resqnet.app.security.crypto.CanonicalPriority
import com.resqnet.app.security.crypto.Dec03CanonicalCodec
import com.resqnet.app.security.crypto.SecureRandomDekGenerator
import com.resqnet.app.security.crypto.SignatureBytes
import com.resqnet.app.security.crypto.TinkAesGcmPayloadCipher
import com.resqnet.app.security.crypto.TinkEd25519SignatureVerifier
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
import com.resqnet.app.security.key.RecipientEncryptionKeyDescriptor
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.SigningKeyHandle
import com.resqnet.app.security.key.WrappingKeyHandle
import com.resqnet.app.security.keystore.HybridEd25519SigningProvider
import com.resqnet.app.security.keystore.InMemoryHpkeKeyRecordStore
import com.resqnet.app.security.keystore.InMemorySigningKeyRecordStore
import com.resqnet.app.security.keystore.KeystoreProtectedHpkeRecipientKeyManager
import com.resqnet.app.security.replay.DefaultReplayDetector
import com.resqnet.app.security.replay.InMemoryReplayRecordStore
import com.resqnet.app.security.replay.ReplayEntry
import com.resqnet.app.security.replay.ReplayRecordStore
import com.resqnet.app.security.replay.ReplayStoreRecordOutcome
import com.resqnet.app.security.trust.DefaultSenderTrustEvaluator
import com.resqnet.app.security.trust.SecurityOperation
import com.resqnet.app.security.trust.SenderCategory
import com.resqnet.app.security.verification.PayloadDecryptionOutcome
import com.resqnet.app.security.verification.ReplayOutcome
import com.resqnet.app.security.verification.SecurityVerificationCoordinator
import kotlinx.coroutines.CancellationException
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertFalse
import org.junit.Assert.assertTrue
import org.junit.Test
import java.security.SecureRandom
import java.util.concurrent.ConcurrentHashMap
import javax.crypto.Cipher
import javax.crypto.KeyGenerator
import javax.crypto.SecretKey
import javax.crypto.spec.GCMParameterSpec

class OutboundSosSecuritySealerTest {

    private val verifier = TinkEd25519SignatureVerifier()
    private val aeadCipher = TinkAesGcmPayloadCipher()
    private val dekGenerator = SecureRandomDekGenerator()

    @Test
    fun outboundSealRelayVerifyGatewayDecryptAndAttestationEndToEndPipeline() = runBlocking {
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeManager = KeystoreProtectedHpkeRecipientKeyManager(
            keyProtectionProvider = keyProtection,
            recordStore = InMemoryHpkeKeyRecordStore(),
        )
        val hpkeCipher = TinkHpkeDekCipher(hpkeManager)

        val gatewayKeyId = KeyId("gw-region-1")
        val gatewayDecryptionHandle = DecryptionKeyHandle(KeyAlias("gw.enc.1"), keyId = gatewayKeyId)
        val gatewayEncDesc = (hpkeManager.getOrCreateRecipientKey(gatewayDecryptionHandle) as SecurityOutcome.Success).value
        val recipientResolver = ProvisionedRecipientEncryptionKeyProvider(
            listOf(RecipientEncryptionKeyDescriptor(gatewayKeyId, gatewayEncDesc.publicKey!!)),
        )

        val gatewaySigningHandle = SigningKeyHandle(KeyAlias("gw.attest.sign"))
        val gatewaySigningDesc = (signingProvider.getOrCreateSigningKey(gatewaySigningHandle) as SecurityOutcome.Success).value

        val sealer = OutboundSosSecuritySealer(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            encryptionKeyProvider = recipientResolver,
            dekGenerator = dekGenerator,
            payloadCipher = aeadCipher,
            hpkeDekCipher = hpkeCipher,
        )

        val draft = SosDraft(
            messageId = "sos-outbound-001",
            category = EmergencyCategory.MEDICAL,
            description = "Collapsed stairwell",
            creationTimeMillis = 100_000L,
            location = SosLocation(
                status = LocationStatus.AVAILABLE,
                latitude = 12.9716,
                longitude = 77.5946,
                accuracyMeters = 4.5,
                fixTimestampMillis = 99_500L,
            ),
            batteryLevelPercent = 74,
        )
        val secretPlaintext = """{"category":"MEDICAL","text":"Collapsed stairwell","lat":12.9716,"lon":77.5946}""".encodeToByteArray()
        val hpkeCtx = "RESQNET-OUTBOUND-V1".encodeToByteArray()

        val sealRequest = OutboundSosSealRequest(
            draft = draft,
            plaintextPayload = secretPlaintext,
            ttlExpiryMillis = 500_000L,
            priority = CanonicalPriority.CRITICAL,
            coarseCategory = 0, // DEC-14 privacy default
            signingKeyHandle = SigningKeyHandle(KeyAlias("citizen.sos.signing")),
            preferredRecipientKeyId = gatewayKeyId,
            hpkeContextInfo = hpkeCtx,
        )
        val sealedOutcome = sealer.sealAndSign(sealRequest)
        assertTrue(sealedOutcome is SecurityOutcome.Success)
        val sealedEnvelope = (sealedOutcome as SecurityOutcome.Success).value
        sealRequest.wipeSensitiveBuffers()
        assertTrue(sealRequest.plaintextPayloadBytes().all { it == 0.toByte() })

        // Verify canonical byte stream starts with domain tag and decodes cleanly
        val decodedCanonical =
            (Dec03CanonicalCodec.decodeAndValidateCanonicalSignedBytes(sealedEnvelope.canonicalSignedBytes()) as SecurityOutcome.Success).value
        assertEquals(sealedEnvelope.header, decodedCanonical.header)
        assertArrayEquals(sealedEnvelope.encapsulatedDek.toByteArray(), decodedCanonical.encapsulatedDekBytes())

        // Relay verifies strictly through Dec03 inbound adapter without decryption
        val relayReplayStore = CountingReplayStore()
        val relayAdapter = StrictDec03MeshIncomingSecurityAdapter(
            CoordinatorMeshIncomingSecurityPort(
                SecurityVerificationCoordinator(
                    signatureVerifier = verifier,
                    senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                    replayDetector = DefaultReplayDetector(relayReplayStore, currentTimeMillis = { 120_000L }),
                ),
            ),
        )
        val relayResult = relayAdapter.validateAndVerifyForRelay(sealedEnvelope.toDec03InboundFields())
        assertTrue(relayResult is Dec03InboundVerificationOutcome.Verified)
        val verifiedRelay = relayResult as Dec03InboundVerificationOutcome.Verified
        assertEquals(gatewayKeyId.value, verifiedRelay.validatedEnvelope.dtnPersistenceContract.recipientKeyId)
        assertEquals(PayloadDecryptionOutcome.NOT_ATTEMPTED, verifiedRelay.relayDecision.verificationOutcome.payloadDecryptionOutcome)
        assertEquals(1, relayReplayStore.recordCalls)

        // Strict inbound adapter rejects forged correspondence before touching replay store
        val tamperedInbound = Dec03InboundEnvelopeFields(
            protocolVersion = 1,
            messageId = "sos-tampered-id",
            senderPublicKeyBytes = sealedEnvelope.header.senderPublicKeyBytes(),
            creationTimeMillis = draft.creationTimeMillis,
            ttlExpiryMillis = 500_000L,
            priorityRaw = CanonicalPriority.CRITICAL.wireCode,
            coarseCategory = 0,
            locationFlag = 0,
            recipientKeyId = gatewayKeyId.value,
            encapsulatedDekBytes = sealedEnvelope.encapsulatedDek.toByteArray(),
            nonceIv = sealedEnvelope.sealedPayload.nonceBytes(),
            authTag = sealedEnvelope.sealedPayload.authenticationTagBytes(),
            signature = sealedEnvelope.signature.toByteArray(),
            encryptedPayload = sealedEnvelope.sealedPayload.ciphertextBytes(),
            transmittedCanonicalSignedBytes = sealedEnvelope.canonicalSignedBytes(),
        )
        val tamperedRelay = relayAdapter.validateAndVerifyForRelay(tamperedInbound)
        assertTrue(tamperedRelay is Dec03InboundVerificationOutcome.Rejected)
        assertEquals(ReplayOutcome.NOT_CHECKED, (tamperedRelay as Dec03InboundVerificationOutcome.Rejected).verificationOutcome.replayOutcome)
        assertEquals(1, relayReplayStore.recordCalls)

        // Gateway independently verifies, decrypts, and issues signed DEC-12 attestation
        val gwReplayStore = CountingReplayStore()
        val gatewayPort = CoordinatorGatewayDecryptionPort(
            coordinator = SecurityVerificationCoordinator(
                signatureVerifier = verifier,
                senderTrustEvaluator = DefaultSenderTrustEvaluator(),
                replayDetector = DefaultReplayDetector(gwReplayStore, currentTimeMillis = { 120_000L }),
            ),
            hpkeDekCipher = hpkeCipher,
            payloadCipher = aeadCipher,
        )
        val gwReq = sealedEnvelope.toDec03GatewayDecryptionRequest(gatewayDecryptionHandle)
        val gwOutcome = gatewayPort.verifyAndDecryptDec03(gwReq)
        assertTrue(gwOutcome is GatewayDecryptionOutcome.Decrypted)
        val decrypted = gwOutcome as GatewayDecryptionOutcome.Decrypted

        val attestationService = GatewayAttestationService(
            gatewayId = "gw-android-01",
            gatewaySigningKeyHandle = gatewaySigningHandle,
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            currentTimeMillis = { 120_500L },
        )
        val attestationOutcome = attestationService.issueAttestation(gwReq, decrypted)
        assertTrue(attestationOutcome is SecurityOutcome.Success)
        val signedAttestation = (attestationOutcome as SecurityOutcome.Success).value

        decrypted.use { plainHolder ->
            assertArrayEquals(secretPlaintext, plainHolder.toByteArray())
        }
        assertTrue(decrypted.isClosed)

        val expectedOriginSha = GatewayAttestationService.sha256(
            sealedEnvelope.canonicalSignedBytes() + sealedEnvelope.signature.toByteArray(),
        )
        val expectedPayloadSha = GatewayAttestationService.sha256(secretPlaintext)
        val attVerifier = GatewayAttestationVerifier(
            signatureVerifier = verifier,
            authorizedGatewayKeyProvider = { gwId ->
                if (gwId == "gw-android-01") gatewaySigningDesc.publicKey else null
            },
        )
        val verifiedAttestation = attVerifier.verify(
            attestation = signedAttestation,
            expectedOriginEnvelopeSha256 = expectedOriginSha,
            expectedPayloadSha256 = expectedPayloadSha,
        )
        assertTrue(verifiedAttestation is SecurityOutcome.Success)

        // Attestation rejects issuing on a rejected gateway outcome or mismatched digests
        val rejectedReplay = gatewayPort.verifyAndDecryptDec03(gwReq)
        assertTrue(rejectedReplay is GatewayDecryptionOutcome.Rejected)
        val deniedAtt = attestationService.issueAttestation(gwReq, rejectedReplay)
        assertTrue(deniedAtt is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.UNAUTHORIZED_SENDER, (deniedAtt as SecurityOutcome.Failure).failure.code)

        val untrustedVerifier = GatewayAttestationVerifier(verifier) { null }
        val untrustedRes = untrustedVerifier.verify(signedAttestation)
        assertTrue(untrustedRes is SecurityOutcome.Failure)
    }

    @Test
    fun outboundSealerFailsClosedWhenRecipientKeyUnprovisionedOrInputsMalformed() = runBlocking {
        val keyProtection = InMemoryAesProtectionProvider()
        val signingProvider = HybridEd25519SigningProvider(
            keyProtectionProvider = keyProtection,
            recordStore = InMemorySigningKeyRecordStore(),
            apiLevelProvider = { 30 },
            keystoreBackendProvider = { null },
        )
        val hpkeCipher = TinkHpkeDekCipher(
            KeystoreProtectedHpkeRecipientKeyManager(keyProtection, InMemoryHpkeKeyRecordStore()),
        )

        val unprovisionedSealer = OutboundSosSecuritySealer(
            signingKeyManager = signingProvider,
            messageSigner = signingProvider,
            encryptionKeyProvider = UnprovisionedEncryptionKeyProvider(),
            dekGenerator = dekGenerator,
            payloadCipher = aeadCipher,
            hpkeDekCipher = hpkeCipher,
        )

        val baseDraft = SosDraft(
            messageId = "sos-fail-closed-1",
            category = EmergencyCategory.FIRE,
            description = "Smoke",
            creationTimeMillis = 10_000L,
        )

        // Missing DEC-02 provisioned gateway key -> KEY_NOT_FOUND
        val noKeyOutcome = unprovisionedSealer.sealAndSign(
            OutboundSosSealRequest(
                draft = baseDraft,
                plaintextPayload = "SOS".encodeToByteArray(),
                ttlExpiryMillis = 50_000L,
                priority = CanonicalPriority.URGENT,
                signingKeyHandle = SigningKeyHandle(KeyAlias("citizen.unprov")),
            ),
        )
        assertTrue(noKeyOutcome is SecurityOutcome.Failure)
        assertEquals(SecurityFailureCode.KEY_NOT_FOUND, (noKeyOutcome as SecurityOutcome.Failure).failure.code)

        // Empty plaintext -> MALFORMED_CRYPTOGRAPHIC_INPUT
        val emptyOutcome = unprovisionedSealer.sealAndSign(
            OutboundSosSealRequest(
                draft = baseDraft,
                plaintextPayload = ByteArray(0),
                ttlExpiryMillis = 50_000L,
                priority = CanonicalPriority.URGENT,
                signingKeyHandle = SigningKeyHandle(KeyAlias("citizen.empty")),
            ),
        )
        assertTrue(emptyOutcome is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            (emptyOutcome as SecurityOutcome.Failure).failure.code,
        )

        // Invalid TTL -> MALFORMED_CRYPTOGRAPHIC_INPUT
        val badTtlOutcome = unprovisionedSealer.sealAndSign(
            OutboundSosSealRequest(
                draft = baseDraft,
                plaintextPayload = "SOS".encodeToByteArray(),
                ttlExpiryMillis = 10_000L,
                priority = CanonicalPriority.URGENT,
                signingKeyHandle = SigningKeyHandle(KeyAlias("citizen.ttl")),
            ),
        )
        assertTrue(badTtlOutcome is SecurityOutcome.Failure)
        assertEquals(
            SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT,
            (badTtlOutcome as SecurityOutcome.Failure).failure.code,
        )

        // Registering all-zero invalid X25519 key is rejected
        val invalidReg = ProvisionedRecipientEncryptionKeyProvider().registerRecipientKey(
            RecipientEncryptionKeyDescriptor(KeyId("bad-gw"), EncryptionPublicKey(ByteArray(32))),
        )
        assertTrue(invalidReg is SecurityOutcome.Failure)

        // CancellationException propagates cleanly from MessageSigner
        val cancellingSealer = OutboundSosSecuritySealer(
            signingKeyManager = signingProvider,
            messageSigner = object : com.resqnet.app.security.crypto.MessageSigner {
                override suspend fun sign(
                    signingKey: SigningKeyHandle,
                    canonicalPayload: ByteArray,
                ): SecurityOutcome<SignatureBytes> {
                    throw CancellationException("Cancelled signing")
                }
            },
            encryptionKeyProvider = ProvisionedRecipientEncryptionKeyProvider(
                listOf(
                    RecipientEncryptionKeyDescriptor(
                        KeyId("gw-ok"),
                        (
                            KeystoreProtectedHpkeRecipientKeyManager(
                                keyProtection,
                                InMemoryHpkeKeyRecordStore(),
                            ).getOrCreateRecipientKey(DecryptionKeyHandle(KeyAlias("gw.cancel")))
                                as SecurityOutcome.Success
                            ).value.publicKey!!,
                    ),
                ),
            ),
            dekGenerator = dekGenerator,
            payloadCipher = aeadCipher,
            hpkeDekCipher = hpkeCipher,
        )
        var cancelled = false
        try {
            cancellingSealer.sealAndSign(
                OutboundSosSealRequest(
                    draft = baseDraft,
                    plaintextPayload = "SOS".encodeToByteArray(),
                    ttlExpiryMillis = 50_000L,
                    priority = CanonicalPriority.ROUTINE,
                    signingKeyHandle = SigningKeyHandle(KeyAlias("citizen.cancel")),
                ),
            )
        } catch (_: CancellationException) {
            cancelled = true
        }
        assertTrue(cancelled)
    }

    private class CountingReplayStore : ReplayRecordStore {
        private val delegate = InMemoryReplayRecordStore()
        var recordCalls = 0
            private set

        override suspend fun recordIfAbsent(entry: ReplayEntry): SecurityOutcome<ReplayStoreRecordOutcome> {
            recordCalls++
            return delegate.recordIfAbsent(entry)
        }

        override suspend fun purgeExpired(nowMillis: Long): SecurityOutcome<Int> =
            delegate.purgeExpired(nowMillis)

        fun size(): Int = delegate.size()
    }

    private class InMemoryAesProtectionProvider : KeyProtectionProvider {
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
