package com.company.pii.model;

/**
 * Represents a detected PII entity span within a log message.
 * Returned by both the RuleEngine and NERDetector stages.
 * Processed in reverse offset order by the MaskEngine (Algorithm 1, manuscript).
 */
public class DetectedEntity {

    public enum EntityType {
        EMAIL, PHONE, SSN, CREDIT_CARD, IP_ADDRESS, DATE_OF_BIRTH,
        PERSON, ORGANISATION, LOCATION, DATE, FINANCIAL, UNKNOWN
    }

    /** Detected text value */
    private final String value;

    /** Character offset where entity starts in message */
    private final int startOffset;

    /** Character offset where entity ends (exclusive) */
    private final int endOffset;

    /** Entity type classification */
    private final EntityType entityType;

    /** Detection stage: RULE or NER */
    private final String detectedBy;

    /** Confidence score (0.0-1.0); always 1.0 for rule-based detections */
    private final double confidence;

    public DetectedEntity(String value, int startOffset, int endOffset,
                          EntityType entityType, String detectedBy, double confidence) {
        this.value       = value;
        this.startOffset = startOffset;
        this.endOffset   = endOffset;
        this.entityType  = entityType;
        this.detectedBy  = detectedBy;
        this.confidence  = confidence;
    }

    public String getValue()        { return value; }
    public int getStartOffset()     { return startOffset; }
    public int getEndOffset()       { return endOffset; }
    public EntityType getEntityType() { return entityType; }
    public String getDetectedBy()   { return detectedBy; }
    public double getConfidence()   { return confidence; }

    @Override
    public String toString() {
        return "DetectedEntity{type=" + entityType
                + ", value='" + value + "'"
                + ", offsets=[" + startOffset + "," + endOffset + "]"
                + ", by=" + detectedBy
                + ", conf=" + String.format("%.2f", confidence) + "}";
    }
}
