package com.company.pii.security;

import org.apache.commons.codec.digest.HmacAlgorithms;
import org.apache.commons.codec.digest.HmacUtils;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

import javax.crypto.Cipher;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.util.Base64;

/**
 * Cryptographic operations for the masking engine.
 *
 * ENCRYPTION: AES-256-GCM (authenticated encryption with associated data).
 *   - Replaces the original AES/ECB/PKCS5Padding (ECB mode is not secure:
 *     identical plaintext blocks produce identical ciphertext blocks).
 *   - GCM provides both confidentiality and integrity (authentication tag).
 *   - Random 96-bit IV per encryption operation, prepended to ciphertext.
 *
 * KEY DERIVATION: SHA-256 hash of the supplied key material -> 32 bytes.
 *   - Replaces the original SHA-1 truncated to 16 bytes (AES-128).
 *   - Produces AES-256 as claimed in the manuscript (Section 4.7, Table 2).
 *
 * PSEUDONYMISATION: HMAC-SHA256 with a deployment-specific salt.
 *   - Deterministic: same entity value + salt -> same pseudonym.
 *   - Preserves referential consistency for entities appearing multiple times.
 *
 * Aligned with Section 4.5.3 and Section 6 (STRIDE) of the manuscript.
 */
@Component
public class CryptoService {

    private static final Logger log = LoggerFactory.getLogger(CryptoService.class);

    private static final String AES_GCM_ALGORITHM = "AES/GCM/NoPadding";
    private static final int    GCM_IV_LENGTH_BYTES = 12;   // 96-bit IV
    private static final int    GCM_TAG_LENGTH_BITS  = 128;  // 128-bit auth tag
    private static final int    AES_KEY_LENGTH_BITS   = 256;  // AES-256

    private final SecureRandom secureRandom = new SecureRandom();

    @Value("${masking.default-key:change-me-in-production-32chars!!}")
    private String defaultKey;

    // ── Encryption ───────────────────────────────────────────────────────────

    /**
     * Encrypts plaintext using AES-256-GCM.
     * Output format: Base64(IV || ciphertext || GCM_tag)
     * IV is randomly generated per call; prepended so decrypt can recover it.
     *
     * @param plaintext text to encrypt
     * @param keyMaterial raw key material (will be SHA-256 hashed to 32 bytes)
     * @return Base64-encoded encrypted value, or null on error
     */
    public String encrypt(String plaintext, String keyMaterial) {
        if (plaintext == null || plaintext.isBlank()) return plaintext;
        try {
            SecretKeySpec secretKey = deriveKey(keyMaterial != null ? keyMaterial : defaultKey);
            byte[] iv = new byte[GCM_IV_LENGTH_BYTES];
            secureRandom.nextBytes(iv);

            Cipher cipher = Cipher.getInstance(AES_GCM_ALGORITHM);
            cipher.init(Cipher.ENCRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));

            byte[] ciphertext = cipher.doFinal(plaintext.getBytes(StandardCharsets.UTF_8));

            // Prepend IV to ciphertext
            byte[] ivAndCiphertext = new byte[iv.length + ciphertext.length];
            System.arraycopy(iv, 0, ivAndCiphertext, 0, iv.length);
            System.arraycopy(ciphertext, 0, ivAndCiphertext, iv.length, ciphertext.length);

            return Base64.getEncoder().encodeToString(ivAndCiphertext);
        } catch (Exception ex) {
            log.error("Encryption failed: {}", ex.getMessage());
            return null;
        }
    }

    /**
     * Decrypts a value produced by {@link #encrypt}.
     *
     * @param cipherBase64  Base64-encoded (IV || ciphertext || GCM_tag)
     * @param keyMaterial   same key material used for encryption
     * @return decrypted plaintext, or null on error / authentication failure
     */
    public String decrypt(String cipherBase64, String keyMaterial) {
        if (cipherBase64 == null || cipherBase64.isBlank()) return cipherBase64;
        try {
            SecretKeySpec secretKey = deriveKey(keyMaterial != null ? keyMaterial : defaultKey);
            byte[] ivAndCiphertext = Base64.getDecoder().decode(cipherBase64);

            // Extract IV
            byte[] iv         = new byte[GCM_IV_LENGTH_BYTES];
            byte[] ciphertext = new byte[ivAndCiphertext.length - GCM_IV_LENGTH_BYTES];
            System.arraycopy(ivAndCiphertext, 0, iv, 0, iv.length);
            System.arraycopy(ivAndCiphertext, iv.length, ciphertext, 0, ciphertext.length);

            Cipher cipher = Cipher.getInstance(AES_GCM_ALGORITHM);
            cipher.init(Cipher.DECRYPT_MODE, secretKey, new GCMParameterSpec(GCM_TAG_LENGTH_BITS, iv));

            byte[] plaintext = cipher.doFinal(ciphertext);
            return new String(plaintext, StandardCharsets.UTF_8);
        } catch (Exception ex) {
            log.error("Decryption failed (possible key mismatch or tampered data): {}", ex.getMessage());
            return null;
        }
    }

    // ── Pseudonymisation ─────────────────────────────────────────────────────

    /**
     * Generates a deterministic HMAC-SHA256 pseudonym for the given value.
     * Same value + same salt always produces the same pseudonym, preserving
     * referential consistency across a log session.
     *
     * @param value  the original PII value to pseudonymise
     * @param salt   deployment-specific salt (from masking-policy.yml)
     * @param prefix entity-type prefix for readability (e.g. "EMAIL", "PERSON")
     * @return       pseudonym in format PREFIX_<12-char-hex>
     */
    public String pseudonymise(String value, String salt, String prefix) {
        if (value == null) return null;
        byte[] hmac = new HmacUtils(HmacAlgorithms.HMAC_SHA_256, salt)
                .hmac(value.getBytes(StandardCharsets.UTF_8));
        String hex = bytesToHex(hmac).substring(0, 12).toUpperCase();
        return prefix + "_" + hex;
    }

    // ── Key derivation ────────────────────────────────────────────────────────

    /**
     * Derives a 256-bit AES key from raw key material using SHA-256.
     * Replaces the original SHA-1 + 16-byte truncation (AES-128) to match
     * the AES-256 claim in the manuscript.
     */
    private SecretKeySpec deriveKey(String keyMaterial) throws Exception {
        java.security.MessageDigest sha = java.security.MessageDigest.getInstance("SHA-256");
        byte[] keyBytes = sha.digest(keyMaterial.getBytes(StandardCharsets.UTF_8));
        return new SecretKeySpec(keyBytes, "AES"); // 32 bytes = AES-256
    }

    private String bytesToHex(byte[] bytes) {
        StringBuilder sb = new StringBuilder();
        for (byte b : bytes) sb.append(String.format("%02x", b));
        return sb.toString();
    }
}
