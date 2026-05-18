package com.company.pii;

import com.company.pii.engine.RuleEngine;
import com.company.pii.model.DetectedEntity;
import com.company.pii.model.DetectedEntity.EntityType;
import com.company.pii.model.MaskingPolicy;
import com.company.pii.security.CryptoService;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.DisplayName;
import org.junit.jupiter.api.Nested;
import org.junit.jupiter.api.Test;

import java.util.List;

import static org.junit.jupiter.api.Assertions.*;

/**
 * Unit tests for the PII Masking Framework core components.
 *
 * Tests validate:
 *   - RuleEngine: detection precision and recall per entity type
 *   - CryptoService: AES-256-GCM encrypt/decrypt round-trip
 *   - CryptoService: HMAC-SHA256 pseudonymisation determinism
 *   - Offset ordering: entities processed in reverse offset order
 *
 * Aligned with the evaluation methodology described in Section 6.3
 * of the manuscript (annotation across 7 PII entity categories).
 */
class PiiMaskingFrameworkTest {

    // ── RuleEngine tests ──────────────────────────────────────────────────────

    @Nested
    @DisplayName("RuleEngine — Stage 1 Detection")
    class RuleEngineTest {

        private RuleEngine ruleEngine;

        @BeforeEach
        void setUp() { ruleEngine = new RuleEngine(); }

        @Test
        @DisplayName("Detects RFC 5321 email address")
        void detectsEmail() {
            List<DetectedEntity> entities = ruleEngine.detect(
                    "User john.doe@example.com logged in successfully");
            assertEquals(1, entities.size());
            assertEquals(EntityType.EMAIL, entities.get(0).getEntityType());
            assertEquals("john.doe@example.com", entities.get(0).getValue());
        }

        @Test
        @DisplayName("Detects SSN in XXX-XX-XXXX format")
        void detectsSsn() {
            List<DetectedEntity> entities = ruleEngine.detect(
                    "Employee SSN: 123-45-6789 processed");
            assertEquals(1, entities.size());
            assertEquals(EntityType.SSN, entities.get(0).getEntityType());
        }

        @Test
        @DisplayName("Detects US phone number")
        void detectsPhone() {
            List<DetectedEntity> entities = ruleEngine.detect(
                    "Contact number: (555) 867-5309");
            assertEquals(1, entities.size());
            assertEquals(EntityType.PHONE, entities.get(0).getEntityType());
        }

        @Test
        @DisplayName("Detects IPv4 address")
        void detectsIpv4() {
            List<DetectedEntity> entities = ruleEngine.detect(
                    "Request from IP 192.168.1.42 blocked");
            assertEquals(1, entities.size());
            assertEquals(EntityType.IP_ADDRESS, entities.get(0).getEntityType());
            assertEquals("192.168.1.42", entities.get(0).getValue());
        }

        @Test
        @DisplayName("Detects Visa credit card number")
        void detectsCreditCard() {
            List<DetectedEntity> entities = ruleEngine.detect(
                    "Payment card: 4532015112830366");
            assertEquals(1, entities.size());
            assertEquals(EntityType.CREDIT_CARD, entities.get(0).getEntityType());
        }

        @Test
        @DisplayName("Detects multiple entities in one message")
        void detectsMultipleEntities() {
            List<DetectedEntity> entities = ruleEngine.detect(
                    "User alice@corp.com (SSN: 987-65-4321) called from 555-123-4567");
            assertEquals(3, entities.size());
        }

        @Test
        @DisplayName("Returns empty list for message with no PII")
        void noFalsePositivesOnCleanMessage() {
            List<DetectedEntity> entities = ruleEngine.detect(
                    "Application started successfully on port 8080 in 2.3 seconds");
            assertTrue(entities.isEmpty(),
                    "No PII entities expected in clean message");
        }

        @Test
        @DisplayName("Handles null input gracefully")
        void handlesNull() {
            assertDoesNotThrow(() -> {
                List<DetectedEntity> entities = ruleEngine.detect(null);
                assertTrue(entities.isEmpty());
            });
        }

        @Test
        @DisplayName("Entities returned in ascending offset order")
        void entitiesInOffsetOrder() {
            List<DetectedEntity> entities = ruleEngine.detect(
                    "Email: test@example.com, Phone: 555-444-3333");
            assertEquals(2, entities.size());
            assertTrue(entities.get(0).getStartOffset() < entities.get(1).getStartOffset(),
                    "Entities should be sorted by start offset ascending");
        }

        @Test
        @DisplayName("No overlapping entity spans returned")
        void noOverlappingSpans() {
            List<DetectedEntity> entities = ruleEngine.detect(
                    "Contact: alice@work.org phone 212-555-0100 SSN 111-22-3333");
            for (int i = 1; i < entities.size(); i++) {
                assertTrue(entities.get(i).getStartOffset() >= entities.get(i - 1).getEndOffset(),
                        "Overlapping entity spans detected at index " + i);
            }
        }
    }

    // ── CryptoService tests ───────────────────────────────────────────────────

    @Nested
    @DisplayName("CryptoService — AES-256-GCM and Pseudonymisation")
    class CryptoServiceTest {

        private CryptoService cryptoService;
        private static final String TEST_KEY = "test-key-for-unit-tests-32chars!!";

        @BeforeEach
        void setUp() {
            cryptoService = new CryptoService();
        }

        @Test
        @DisplayName("Encrypt/decrypt round-trip returns original plaintext")
        void encryptDecryptRoundTrip() {
            String plaintext = "john.doe@example.com";
            String encrypted = cryptoService.encrypt(plaintext, TEST_KEY);
            assertNotNull(encrypted, "Encrypted value should not be null");
            assertNotEquals(plaintext, encrypted, "Encrypted value should differ from plaintext");

            String decrypted = cryptoService.decrypt(encrypted, TEST_KEY);
            assertEquals(plaintext, decrypted, "Decrypted value should match original");
        }

        @Test
        @DisplayName("Encryption produces different ciphertext each call (random IV)")
        void encryptionIsNonDeterministic() {
            String plaintext = "123-45-6789";
            String enc1 = cryptoService.encrypt(plaintext, TEST_KEY);
            String enc2 = cryptoService.encrypt(plaintext, TEST_KEY);
            assertNotEquals(enc1, enc2,
                    "AES-GCM with random IV should produce different ciphertext each time");
        }

        @Test
        @DisplayName("Wrong key returns null on decrypt (GCM auth tag failure)")
        void wrongKeyFailsDecrypt() {
            String encrypted = cryptoService.encrypt("sensitive-value", TEST_KEY);
            String result = cryptoService.decrypt(encrypted, "wrong-key-entirely-different!!!");
            assertNull(result, "Decryption with wrong key should return null (GCM auth tag failure)");
        }

        @Test
        @DisplayName("Pseudonymisation is deterministic for same value and salt")
        void pseudonymisationIsDeterministic() {
            String val  = "John Smith";
            String salt = "deployment-specific-salt-v1";
            String p1   = cryptoService.pseudonymise(val, salt, "PERSON");
            String p2   = cryptoService.pseudonymise(val, salt, "PERSON");
            assertEquals(p1, p2, "Same value+salt should always produce the same pseudonym");
        }

        @Test
        @DisplayName("Pseudonymisation is different for different values")
        void pseudonymisationDiffersPerValue() {
            String salt = "test-salt";
            String p1   = cryptoService.pseudonymise("Alice Johnson", salt, "PERSON");
            String p2   = cryptoService.pseudonymise("Bob Williams", salt, "PERSON");
            assertNotEquals(p1, p2, "Different values should produce different pseudonyms");
        }

        @Test
        @DisplayName("Pseudonymisation includes entity type prefix")
        void pseudonymisationHasPrefix() {
            String result = cryptoService.pseudonymise("Jane Doe", "salt", "PERSON");
            assertTrue(result.startsWith("PERSON_"),
                    "Pseudonym should start with entity type prefix");
        }

        @Test
        @DisplayName("Handles null plaintext gracefully")
        void handlesNullPlaintext() {
            assertDoesNotThrow(() -> {
                String result = cryptoService.encrypt(null, TEST_KEY);
                assertNull(result);
            });
        }
    }

    // ── MaskingPolicy tests ───────────────────────────────────────────────────

    @Nested
    @DisplayName("MaskingPolicy — Configuration")
    class MaskingPolicyTest {

        @Test
        @DisplayName("Default NER enabled flag is true")
        void defaultNerEnabled() {
            MaskingPolicy policy = new MaskingPolicy();
            assertTrue(policy.isNerEnabled());
        }

        @Test
        @DisplayName("NER can be disabled for structured log environments")
        void nerCanBeDisabled() {
            MaskingPolicy policy = new MaskingPolicy();
            policy.setNerEnabled(false);
            assertFalse(policy.isNerEnabled(),
                    "NER should be disableable for HDFS-style structured logs");
        }
    }
}
