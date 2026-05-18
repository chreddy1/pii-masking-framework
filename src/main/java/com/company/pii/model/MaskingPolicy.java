package com.company.pii.model;

import java.util.List;
import java.util.Map;

/**
 * Represents the masking policy loaded from masking-policy.yml.
 * Controls which fields are high-risk per content type and which
 * masking strategy applies per entity type.
 *
 * Aligned with Section 4.4 (Content-Type Routing) of the manuscript.
 */
public class MaskingPolicy {

    /**
     * Fields considered high-risk per content type.
     * Key: content type (json, xml, plaintext)
     * Value: list of field names to restrict NER inference to
     */
    private Map<String, List<String>> highRiskFields;

    /**
     * Masking strategy per entity type.
     * Key: entity type (EMAIL, SSN, PHONE, PERSON, ORG, etc.)
     * Value: strategy (SUBSTITUTION, PSEUDONYMISATION, ENCRYPTION)
     */
    private Map<String, MaskingStrategy> strategyByEntityType;

    /**
     * Whether the NER stage is enabled. Set to false for structured
     * log formats (e.g. HDFS-style) to improve throughput at minor
     * F1 cost (see Section 7.10, Table 8 of manuscript).
     */
    private boolean nerEnabled = true;

    /**
     * Deployment-specific salt for HMAC-SHA256 pseudonymisation.
     * Ensures referential consistency: same entity -> same pseudonym.
     */
    private String pseudonymisationSalt = "default-salt-replace-in-production";

    // ── Getters and setters ──────────────────────────────────────────────────

    public Map<String, List<String>> getHighRiskFields() { return highRiskFields; }
    public void setHighRiskFields(Map<String, List<String>> highRiskFields) {
        this.highRiskFields = highRiskFields;
    }

    public Map<String, MaskingStrategy> getStrategyByEntityType() { return strategyByEntityType; }
    public void setStrategyByEntityType(Map<String, MaskingStrategy> strategyByEntityType) {
        this.strategyByEntityType = strategyByEntityType;
    }

    public boolean isNerEnabled() { return nerEnabled; }
    public void setNerEnabled(boolean nerEnabled) { this.nerEnabled = nerEnabled; }

    public String getPseudonymisationSalt() { return pseudonymisationSalt; }
    public void setPseudonymisationSalt(String pseudonymisationSalt) {
        this.pseudonymisationSalt = pseudonymisationSalt;
    }

    public enum MaskingStrategy {
        /** Replace with type-tagged placeholder: [REDACTED-EMAIL], [REDACTED-NAME] etc. */
        SUBSTITUTION,
        /** HMAC-SHA256 deterministic pseudonym - preserves referential consistency */
        PSEUDONYMISATION,
        /** AES-256-GCM encryption with externally supplied key */
        ENCRYPTION
    }
}
