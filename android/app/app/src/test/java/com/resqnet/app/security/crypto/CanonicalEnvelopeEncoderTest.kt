package com.resqnet.app.security.crypto

import com.resqnet.app.security.failure.AuthenticationFailure
import com.resqnet.app.security.failure.SecurityFailureCode
import com.resqnet.app.security.failure.SecurityOutcome
import com.resqnet.app.security.key.KeyId
import com.resqnet.app.security.key.SecretKeyMaterial
import com.resqnet.app.security.key.SigningPublicKey
import kotlinx.coroutines.runBlocking
import org.junit.Assert.assertArrayEquals
import org.junit.Assert.assertEquals
import org.junit.Assert.assertNotEquals
import org.junit.Assert.assertNull
import org.junit.Assert.assertTrue
import org.junit.Test
import java.nio.ByteBuffer
import java.nio.ByteOrder

class CanonicalEnvelopeEncoderTest {

    private val verifier = TinkEd25519SignatureVerifier()
    private val aesCipher = TinkAesGcmPayloadCipher()

    @Test
    fun goldenVector1ProducesExactDeterministicAadSignedBytesAndSignature() = runBlocking {
        val secretSeed = hexToBytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val senderPubKey = hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        try {
            val header = CanonicalHeaderMetadata.fromSecurityTypes(
                protocolVersion = 1,
                messageId = "msg-sos-001",
                senderPublicKey = SigningPublicKey(senderPubKey),
                creationTimeMillis = 0x0000019000000000L, // 1717986918400
                ttlExpiryMillis = 0x000001900036EE80L, // +3,600,000 ms (1717990518400)
                priority = CanonicalPriority.CRITICAL,
                coarseCategory = 0,
                locationFlag = CanonicalLocationFlag.AVAILABLE,
                recipientKeyId = KeyId("gw-alpha"),
            )

            val expectedAadHex =
                "524553514e45542d4141442d5631" + // "RESQNET-AAD-V1"
                    "0001" + // protocol_version = 1
                    "000b6d73672d736f732d303031" + // uint16(11) + "msg-sos-001"
                    "0020d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a" + // uint16(32) + pubkey
                    "0000019000000000" + // creation_time_millis
                    "000001900036ee80" + // ttl_expiry_millis
                    "02" + // priority = CRITICAL
                    "00000000" + // coarse_category = 0
                    "00" + // location_flag = AVAILABLE
                    "01000867772d616c706861" // present(0x01) + uint16(8) + "gw-alpha"

            val aadBytes = (Dec03CanonicalCodec.encodeAssociatedData(header) as SecurityOutcome.Success).value
            assertEquals(96, aadBytes.size)
            assertEquals(expectedAadHex, bytesToHex(aadBytes))

            val decodedAad = (Dec03CanonicalCodec.decodeAndValidateAssociatedData(aadBytes) as SecurityOutcome.Success).value
            assertEquals(header, decodedAad)

            val encapsulatedDek = ByteArray(80) { (it + 1).toByte() }
            val nonceIv = hexToBytes("a0a1a2a3a4a5a6a7a8a9aaab")
            val authTag = hexToBytes("b0b1b2b3b4b5b6b7b8b9babbbcbdbebf")
            val encryptedPayload = hexToBytes("deadbeef")

            val signedInput = CanonicalSignedEnvelopeInput(
                header = header,
                encapsulatedDek = encapsulatedDek,
                nonceIv = nonceIv,
                authTag = authTag,
                encryptedPayload = encryptedPayload,
            )

            val expectedSignedHex =
                "524553514e45542d5349472d5631" + // "RESQNET-SIG-V1"
                    expectedAadHex.removePrefix("524553514e45542d4141442d5631") +
                    "0100000050" + bytesToHex(encapsulatedDek) + // present(0x01) + uint32(80) + encapsulated_dek
                    "000ca0a1a2a3a4a5a6a7a8a9aaab" + // uint16(12) + nonce_iv
                    "0010b0b1b2b3b4b5b6b7b8b9babbbcbdbebf" + // uint16(16) + auth_tag
                    "00000004deadbeef" // uint32(4) + encrypted_payload

            val canonicalSignedBytes =
                (Dec03CanonicalCodec.encodeCanonicalSignedBytes(signedInput) as SecurityOutcome.Success).value
            assertEquals(expectedSignedHex, bytesToHex(canonicalSignedBytes))

            val decodedSigned =
                (Dec03CanonicalCodec.decodeAndValidateCanonicalSignedBytes(canonicalSignedBytes) as SecurityOutcome.Success).value
            assertEquals(signedInput, decodedSigned)

            // Determinism check: repeated encoding yields identical bytes
            val canonicalSignedBytes2 =
                (Dec03CanonicalCodec.encodeCanonicalSignedBytes(signedInput) as SecurityOutcome.Success).value
            assertArrayEquals(canonicalSignedBytes, canonicalSignedBytes2)

            // Ed25519 deterministic signature check against real verifier
            val signature = TinkEd25519Support.signRaw(
                privateSeedBytes = secretSeed,
                rawPublicKeyBytes = senderPubKey,
                payload = canonicalSignedBytes,
            )
            // Repeat RFC 8032 deterministic signing and assert exact Golden Vector 1 Ed25519 signature bytes
            val signatureRepeat = TinkEd25519Support.signRaw(
                privateSeedBytes = secretSeed,
                rawPublicKeyBytes = senderPubKey,
                payload = canonicalSignedBytes,
            )
            assertArrayEquals(signature, signatureRepeat)
            assertArrayEquals(
                hexToBytes(
                    "59c2e04a85c82c527648132e375baf77b6ff3151ae574da1fb5a3c159d189b54" +
                        "7c0d504c39ff0a7b192c05a6d666cbe94c5489907802c99fdef906f87b8d7b0b",
                ),
                signature,
            )

            val verification = verifier.verify(
                publicKey = SigningPublicKey(senderPubKey),
                canonicalPayload = canonicalSignedBytes,
                signature = SignatureBytes(signature),
            )
            assertTrue(verification.isCryptographicallyValid)
        } finally {
            secretSeed.fill(0)
        }
    }

    @Test
    fun goldenVector2HandlesAbsentOptionalRecipientFieldsAndRealAesGcmBinding() = runBlocking {
        val secretSeed = hexToBytes("4ccd089b28ff96da9db6c346ec114e0f5b8a319f35aba624da8cf6ed4fb8a6fb")
        val senderPubKey = hexToBytes("3d4017c3e843895a92b70aa74d1b7ebc9c982ccf2ec4968cc0cd55f12af4660c")
        val dekBytes = hexToBytes("000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f")
        val dek = SecretKeyMaterial.fromCopy(dekBytes)
        try {
            val header = CanonicalHeaderMetadata(
                protocolVersion = 1,
                messageId = "msg-absent-opt-002",
                senderPublicKey = senderPubKey,
                creationTimeMillis = 1718000000000L,
                ttlExpiryMillis = 1718003600000L,
                priority = CanonicalPriority.URGENT.wireCode,
                coarseCategory = 2,
                locationFlag = CanonicalLocationFlag.UNAVAILABLE.wireCode,
                recipientKeyId = null,
            )

            val aadValue = (Dec03CanonicalCodec.encodeAssociatedDataValue(header) as SecurityOutcome.Success).value
            val aadDecoded = (Dec03CanonicalCodec.decodeAndValidateAssociatedData(aadValue.toByteArray()) as SecurityOutcome.Success).value
            assertNull(aadDecoded.recipientKeyId)
            assertEquals(header, aadDecoded)

            val plaintext = "Trapped at floor 2; 2 adults".encodeToByteArray()
            val sealed = (
                aesCipher.encrypt(
                    dek = dek,
                    plaintext = PlaintextPayload(plaintext),
                    associatedData = aadValue,
                ) as SecurityOutcome.Success
                ).value

            val signedInput = CanonicalSignedEnvelopeInput.fromSealedPayload(
                header = header,
                sealedPayload = sealed,
                encapsulatedDek = null,
            )
            val canonicalBytes =
                (Dec03CanonicalCodec.encodeCanonicalSignedBytes(signedInput) as SecurityOutcome.Success).value
            val decoded =
                (Dec03CanonicalCodec.decodeAndValidateCanonicalSignedBytes(canonicalBytes) as SecurityOutcome.Success).value
            assertNull(decoded.encapsulatedDekBytes())
            assertEquals(signedInput, decoded)

            val signature = TinkEd25519Support.signRaw(secretSeed, senderPubKey, canonicalBytes)
            val verifyOutcome = verifier.verify(SigningPublicKey(senderPubKey), canonicalBytes, SignatureBytes(signature))
            assertTrue(verifyOutcome.isCryptographicallyValid)

            // Valid AAD decrypts cleanly
            val decrypted = (
                aesCipher.decrypt(
                    dek = dek,
                    encryptedData = sealed,
                    associatedData = aadValue.toByteArray(),
                ) as SecurityOutcome.Success
                ).value
            assertArrayEquals(plaintext, decrypted)

            // Tampering ANY AAD-bound header field fails AES-GCM tag verification
            val tamperedHeaders = listOf(
                header.copyWith(messageId = "msg-absent-opt-003"),
                header.copyWith(creationTimeMillis = header.creationTimeMillis + 1),
                header.copyWith(ttlExpiryMillis = header.ttlExpiryMillis + 1),
                header.copyWith(priority = CanonicalPriority.CRITICAL.wireCode),
                header.copyWith(coarseCategory = 3),
                header.copyWith(locationFlag = CanonicalLocationFlag.AVAILABLE.wireCode),
                header.copyWith(recipientKeyId = "gw-beta"),
                header.copyWith(senderPublicKey = senderPubKey.copyOf().also { it[0] = (it[0].toInt() xor 0x01).toByte() }),
            )
            for (tamperedHeader in tamperedHeaders) {
                val tamperedAad = (Dec03CanonicalCodec.encodeAssociatedData(tamperedHeader) as SecurityOutcome.Success).value
                val failOutcome = aesCipher.decrypt(dek, sealed, tamperedAad)
                assertTrue(failOutcome is SecurityOutcome.Failure)
                assertEquals(
                    SecurityFailureCode.AUTHENTICATION_TAG_MISMATCH,
                    (failOutcome as SecurityOutcome.Failure).failure.code,
                )
            }
        } finally {
            secretSeed.fill(0)
            dekBytes.fill(0)
            dek.close()
        }
    }

    @Test
    fun signatureRejectsTamperingOfEverySignedFieldAndEncapsulatedDek() = runBlocking {
        val secretSeed = hexToBytes("c5aa8df43f9f837bedb7442f31dcb7b166d38535076f094b85ce3a2e0b4458f7")
        val senderPubKey = hexToBytes("fc51cd8e6218a1a38da47ed00230f0580816ed13ba3303ac5deb911548908025")
        try {
            val baseHeader = CanonicalHeaderMetadata(
                protocolVersion = 1,
                messageId = "msg-tamper-check",
                senderPublicKey = senderPubKey,
                creationTimeMillis = 1718000000000L,
                ttlExpiryMillis = 1718003600000L,
                priority = CanonicalPriority.ROUTINE.wireCode,
                coarseCategory = 1,
                locationFlag = CanonicalLocationFlag.AVAILABLE.wireCode,
                recipientKeyId = "gw-1",
            )
            val baseDek = ByteArray(80) { 0x33 }
            val baseNonce = ByteArray(12) { 0x44 }
            val baseTag = ByteArray(16) { 0x55 }
            val baseCiphertext = byteArrayOf(1, 2, 3, 4, 5)
            val baseInput = CanonicalSignedEnvelopeInput(
                header = baseHeader,
                encapsulatedDek = baseDek,
                nonceIv = baseNonce,
                authTag = baseTag,
                encryptedPayload = baseCiphertext,
            )

            val validBytes = (Dec03CanonicalCodec.encodeCanonicalSignedBytes(baseInput) as SecurityOutcome.Success).value
            val validSig = SignatureBytes(TinkEd25519Support.signRaw(secretSeed, senderPubKey, validBytes))

            val mutatedInputs = listOf(
                baseInput.copyWithHeader(baseHeader.copyWith(messageId = "msg-tamper-other")),
                baseInput.copyWithHeader(baseHeader.copyWith(creationTimeMillis = 1718000000001L)),
                baseInput.copyWithHeader(baseHeader.copyWith(ttlExpiryMillis = 1718003600001L)),
                baseInput.copyWithHeader(baseHeader.copyWith(priority = CanonicalPriority.CRITICAL.wireCode)),
                baseInput.copyWithHeader(baseHeader.copyWith(coarseCategory = 9)),
                baseInput.copyWithHeader(baseHeader.copyWith(locationFlag = CanonicalLocationFlag.UNAVAILABLE.wireCode)),
                baseInput.copyWithHeader(baseHeader.copyWith(recipientKeyId = "gw-2")),
                baseInput.copyWithHeader(baseHeader.copyWith(recipientKeyId = null)),
                CanonicalSignedEnvelopeInput(baseHeader, baseDek.copyOf().also { it[0] = 0x34 }, baseNonce, baseTag, baseCiphertext),
                CanonicalSignedEnvelopeInput(baseHeader, null, baseNonce, baseTag, baseCiphertext),
                CanonicalSignedEnvelopeInput(baseHeader, baseDek, baseNonce.copyOf().also { it[0] = 0x45 }, baseTag, baseCiphertext),
                CanonicalSignedEnvelopeInput(baseHeader, baseDek, baseNonce, baseTag.copyOf().also { it[0] = 0x56 }, baseCiphertext),
                CanonicalSignedEnvelopeInput(baseHeader, baseDek, baseNonce, baseTag, baseCiphertext.copyOf().also { it[0] = 9 }),
            )

            for (mutated in mutatedInputs) {
                val mutatedBytes = (Dec03CanonicalCodec.encodeCanonicalSignedBytes(mutated) as SecurityOutcome.Success).value
                assertNotEquals(validBytes.toList(), mutatedBytes.toList())
                val verification = verifier.verify(SigningPublicKey(senderPubKey), mutatedBytes, validSig)
                assertEquals(SignatureVerificationStatus.INVALID, verification.status)
                assertEquals(SecurityFailureCode.INVALID_SIGNATURE, verification.failure?.code)
            }
        } finally {
            secretSeed.fill(0)
        }
    }

    @Test
    fun mutableRelayMetadataExclusionPreservesSignatureAcrossRelays() = runBlocking {
        // Relay-local metadata (hopCount, relayPeerId, rssiDbm, retryCount) is excluded by design.
        data class SimulatedRelayEnvelope(
            val header: CanonicalHeaderMetadata,
            val nonce: ByteArray,
            val tag: ByteArray,
            val ciphertext: ByteArray,
            val hopCount: Int,
            val relayPeerId: String,
            val rssiDbm: Int,
            val retryCount: Int,
        )

        val secretSeed = hexToBytes("9d61b19deffd5a60ba844af492ec2cc44449c5697b326919703bac031cae7f60")
        val senderPubKey = hexToBytes("d75a980182b10ab7d54bfed3c964073a0ee172f3daa62325af021a68f707511a")
        try {
            val header = CanonicalHeaderMetadata(
                protocolVersion = 1,
                messageId = "msg-hop-invariant",
                senderPublicKey = senderPubKey,
                creationTimeMillis = 1718000000000L,
                ttlExpiryMillis = 1718003600000L,
                priority = CanonicalPriority.URGENT.wireCode,
                coarseCategory = 0,
                locationFlag = CanonicalLocationFlag.AVAILABLE.wireCode,
                recipientKeyId = "gw-east",
            )
            val origin = SimulatedRelayEnvelope(
                header = header,
                nonce = ByteArray(12) { 1 },
                tag = ByteArray(16) { 2 },
                ciphertext = byteArrayOf(10, 20, 30),
                hopCount = 0,
                relayPeerId = "origin-device",
                rssiDbm = -45,
                retryCount = 0,
            )
            val originBytes = (
                Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                    CanonicalSignedEnvelopeInput(origin.header, null, origin.nonce, origin.tag, origin.ciphertext),
                ) as SecurityOutcome.Success
                ).value
            val sig = SignatureBytes(TinkEd25519Support.signRaw(secretSeed, senderPubKey, originBytes))

            val relayed = origin.copy(hopCount = 4, relayPeerId = "relay-peer-99", rssiDbm = -88, retryCount = 3)
            val relayedBytes = (
                Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                    CanonicalSignedEnvelopeInput(relayed.header, null, relayed.nonce, relayed.tag, relayed.ciphertext),
                ) as SecurityOutcome.Success
                ).value

            assertArrayEquals(originBytes, relayedBytes)
            assertTrue(verifier.verify(SigningPublicKey(senderPubKey), relayedBytes, sig).isCryptographicallyValid)
        } finally {
            secretSeed.fill(0)
        }
    }

    @Test
    fun decoderRejectsCrossDomainTruncationTrailingBytesInvalidUtf8AndNonCanonicalEncodings() {
        val pubKey = ByteArray(32) { 0x11 }
        val header = CanonicalHeaderMetadata(
            protocolVersion = 1,
            messageId = "msg-valid-01",
            senderPublicKey = pubKey,
            creationTimeMillis = 1000L,
            ttlExpiryMillis = 2000L,
            priority = 1,
            coarseCategory = 0,
            locationFlag = 0,
            recipientKeyId = "gw-1",
        )
        val aad = (Dec03CanonicalCodec.encodeAssociatedData(header) as SecurityOutcome.Success).value
        val signedInput = CanonicalSignedEnvelopeInput(
            header = header,
            encapsulatedDek = ByteArray(80) { 0x22 },
            nonceIv = ByteArray(12) { 0x33 },
            authTag = ByteArray(16) { 0x44 },
            encryptedPayload = byteArrayOf(1, 2, 3),
        )
        val sigBytes = (Dec03CanonicalCodec.encodeCanonicalSignedBytes(signedInput) as SecurityOutcome.Success).value

        // Cross-domain substitution must fail
        assertMalformed(Dec03CanonicalCodec.decodeAndValidateAssociatedData(sigBytes))
        assertMalformed(Dec03CanonicalCodec.decodeAndValidateCanonicalSignedBytes(aad))

        // Truncated streams must fail
        for (len in listOf(0, 5, aad.size - 1)) {
            assertMalformed(Dec03CanonicalCodec.decodeAndValidateAssociatedData(aad.copyOf(len)))
        }
        for (len in listOf(0, 14, sigBytes.size - 1)) {
            assertMalformed(Dec03CanonicalCodec.decodeAndValidateCanonicalSignedBytes(sigBytes.copyOf(len)))
        }

        // Trailing bytes must fail
        assertMalformed(Dec03CanonicalCodec.decodeAndValidateAssociatedData(aad + byteArrayOf(0x00)))
        assertMalformed(Dec03CanonicalCodec.decodeAndValidateCanonicalSignedBytes(sigBytes + byteArrayOf(0x00)))

        // Unsupported version
        val badVerAad = aad.copyOf().apply {
            this[14] = 0x00
            this[15] = 0x02
        }
        assertMalformed(Dec03CanonicalCodec.decodeAndValidateAssociatedData(badVerAad))

        // Non-canonical recipientKeyId presence byte (0x02)
        val nonCanonicalPresenceAad = aad.copyOf().apply {
            // 14 tag + 2 ver + 2 len + 12 msgId + 2 len + 32 pub + 8 ct + 8 ttl + 1 pri + 4 cat + 1 loc = index 86
            this[86] = 0x02
        }
        assertMalformed(Dec03CanonicalCodec.decodeAndValidateAssociatedData(nonCanonicalPresenceAad))

        // Invalid UTF-8 inside message_id (0xFF 0xFE replacement)
        val badUtf8Aad = aad.copyOf().apply {
            this[18] = 0xFF.toByte()
            this[19] = 0xFE.toByte()
        }
        assertMalformed(Dec03CanonicalCodec.decodeAndValidateAssociatedData(badUtf8Aad))

        // Length overflow / DoS guard in encrypted_payload uint32 length
        val hugeLenSig = sigBytes.copyOf()
        val payloadLenOffset = sigBytes.size - 3 - 4
        ByteBuffer.wrap(hugeLenSig, payloadLenOffset, 4).order(ByteOrder.BIG_ENDIAN).putInt(0x7FFF_FFFF)
        assertMalformed(Dec03CanonicalCodec.decodeAndValidateCanonicalSignedBytes(hugeLenSig))

        // Invalid encoder inputs
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(protocolVersion = 2)))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(messageId = "   ")))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(messageId = " padded ")))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(messageId = "bad\nline")))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(senderPublicKey = ByteArray(31))))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(creationTimeMillis = -1L)))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(ttlExpiryMillis = 1000L)))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(priority = 3)))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(coarseCategory = -1)))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(locationFlag = 2)))
        assertMalformed(Dec03CanonicalCodec.encodeAssociatedData(header.copyWith(recipientKeyId = "")))
        assertMalformed(
            Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                CanonicalSignedEnvelopeInput(header, ByteArray(10), ByteArray(12), ByteArray(16), byteArrayOf(1)),
            ),
        )
        assertMalformed(
            Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                CanonicalSignedEnvelopeInput(header, null, ByteArray(11), ByteArray(16), byteArrayOf(1)),
            ),
        )
        assertMalformed(
            Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                CanonicalSignedEnvelopeInput(header, null, ByteArray(12), ByteArray(15), byteArrayOf(1)),
            ),
        )
        assertMalformed(
            Dec03CanonicalCodec.encodeCanonicalSignedBytes(
                CanonicalSignedEnvelopeInput(header, null, ByteArray(12), ByteArray(16), ByteArray(0)),
            ),
        )
    }

    @Test
    fun defensiveCopyingAndRedactedToStringProtectSecretsAndMetadata() {
        val rawPub = ByteArray(32) { 0x5A }
        val rawDek = ByteArray(80) { 0x6B }
        val rawNonce = ByteArray(12) { 0x7C }
        val rawTag = ByteArray(16) { 0x8D.toByte() }
        val rawPayload = byteArrayOf(0x01, 0x02, 0x03)

        val header = CanonicalHeaderMetadata(
            protocolVersion = 1,
            messageId = "defensive-copy-id",
            senderPublicKey = rawPub,
            creationTimeMillis = 100L,
            ttlExpiryMillis = 200L,
            priority = 0,
            coarseCategory = 0,
            locationFlag = 1,
            recipientKeyId = "gw-def",
        )
        val signedInput = CanonicalSignedEnvelopeInput(
            header = header,
            encapsulatedDek = rawDek,
            nonceIv = rawNonce,
            authTag = rawTag,
            encryptedPayload = rawPayload,
        )

        // Mutate caller arrays after construction
        rawPub.fill(0)
        rawDek.fill(0)
        rawNonce.fill(0)
        rawTag.fill(0)
        rawPayload.fill(0)

        // Internal state remains intact
        assertTrue(header.senderPublicKeyBytes().all { it == 0x5A.toByte() })
        assertTrue(signedInput.encapsulatedDekBytes()!!.all { it == 0x6B.toByte() })
        assertTrue(signedInput.nonceIvBytes().all { it == 0x7C.toByte() })
        assertTrue(signedInput.authTagBytes().all { it == 0x8D.toByte() })
        assertArrayEquals(byteArrayOf(0x01, 0x02, 0x03), signedInput.encryptedPayloadBytes())

        // Redacted toString does not leak raw hex bytes
        val text = signedInput.toString()
        assertTrue(!text.contains("5a5a", ignoreCase = true))
        assertTrue(!text.contains("6b6b", ignoreCase = true))
        assertTrue(!text.contains("defensive-copy-id"))
    }

    private fun assertMalformed(outcome: SecurityOutcome<*>) {
        assertTrue("Expected SecurityOutcome.Failure, got $outcome", outcome is SecurityOutcome.Failure)
        val failure = (outcome as SecurityOutcome.Failure).failure
        assertTrue(failure is AuthenticationFailure)
        assertEquals(SecurityFailureCode.MALFORMED_CRYPTOGRAPHIC_INPUT, failure.code)
    }

    private fun CanonicalHeaderMetadata.copyWith(
        protocolVersion: Int = this.protocolVersion,
        messageId: String = this.messageId,
        senderPublicKey: ByteArray = this.senderPublicKeyBytes(),
        creationTimeMillis: Long = this.creationTimeMillis,
        ttlExpiryMillis: Long = this.ttlExpiryMillis,
        priority: Int = this.priority,
        coarseCategory: Int = this.coarseCategory,
        locationFlag: Int = this.locationFlag,
        recipientKeyId: String? = this.recipientKeyId,
    ): CanonicalHeaderMetadata = CanonicalHeaderMetadata(
        protocolVersion = protocolVersion,
        messageId = messageId,
        senderPublicKey = senderPublicKey,
        creationTimeMillis = creationTimeMillis,
        ttlExpiryMillis = ttlExpiryMillis,
        priority = priority,
        coarseCategory = coarseCategory,
        locationFlag = locationFlag,
        recipientKeyId = recipientKeyId,
    )

    private fun CanonicalSignedEnvelopeInput.copyWithHeader(newHeader: CanonicalHeaderMetadata): CanonicalSignedEnvelopeInput =
        CanonicalSignedEnvelopeInput(
            header = newHeader,
            encapsulatedDek = this.encapsulatedDekBytes(),
            nonceIv = this.nonceIvBytes(),
            authTag = this.authTagBytes(),
            encryptedPayload = this.encryptedPayloadBytes(),
        )

    private fun hexToBytes(hex: String): ByteArray {
        require(hex.length % 2 == 0)
        return ByteArray(hex.length / 2) { index ->
            hex.substring(index * 2, index * 2 + 2).toInt(16).toByte()
        }
    }

    private fun bytesToHex(bytes: ByteArray): String =
        bytes.joinToString(separator = "") { "%02x".format(it.toInt() and 0xFF) }
}
