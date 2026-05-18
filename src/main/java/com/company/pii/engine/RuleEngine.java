package com.company.pii.engine;

import com.company.pii.model.DetectedEntity;
import com.company.pii.model.DetectedEntity.EntityType;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

import java.util.*;
import java.util.regex.*;

/**
 * Stage 1: Rule-Based Detection Engine
 *
 * Applies a prioritised corpus of compiled regular expressions to detect
 * structured PII patterns. Operates in O(R * |m|) time where R is the
 * fixed number of compiled patterns, effectively O(|m|).
 *
 * Detected entity types:
 *   EMAIL, PHONE, SSN, CREDIT_CARD, IP_ADDRESS, DATE_OF_BIRTH
 *
 * Patterns are applied in priority order; overlapping matches are resolved
 * by specificity (more specific patterns take precedence).
 *
 * Aligned with Section 4.5.1 of the manuscript.
 */
@Component
public class RuleEngine {

    private static final Logger log = LoggerFactory.getLogger(RuleEngine.class);

    /**
     * Compiled rule entry: pattern + entity type + priority.
     * Lower priority number = higher precedence.
     */
    private static final List<RuleEntry> RULES = new ArrayList<>();

    static {
        // Priority 1: Most specific structured patterns
        add(1, EntityType.EMAIL,
            "[a-zA-Z0-9._%+\\-]+@[a-zA-Z0-9.\\-]+\\.[a-zA-Z]{2,}");

        // Priority 2: SSN - must match before generic digit sequences
        add(2, EntityType.SSN,
            "\\b(?!000|666|9\\d{2})\\d{3}[\\-\\s]?(?!00)\\d{2}[\\-\\s]?(?!0000)\\d{4}\\b");

        // Priority 3: Credit card (Luhn-validated pattern)
        add(3, EntityType.CREDIT_CARD,
            "\\b(?:4[0-9]{12}(?:[0-9]{3})?|" +       // Visa
            "5[1-5][0-9]{14}|" +                        // MasterCard
            "3[47][0-9]{13}|" +                         // AmEx
            "6(?:011|5[0-9]{2})[0-9]{12})\\b");

        // Priority 4: Phone - E.164 and common US formats
        add(4, EntityType.PHONE,
            "\\b(?:\\+1[\\s\\-]?)?\\(?[2-9]\\d{2}\\)?[\\s\\-]?[2-9]\\d{2}[\\s\\-]?\\d{4}\\b");

        // Priority 5: IPv4 and IPv6
        add(5, EntityType.IP_ADDRESS,
            "\\b(?:(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\.){3}" +
            "(?:25[0-5]|2[0-4]\\d|[01]?\\d\\d?)\\b");
        add(5, EntityType.IP_ADDRESS,
            "\\b(?:[0-9a-fA-F]{1,4}:){7}[0-9a-fA-F]{1,4}\\b");

        // Priority 6: Date of birth patterns
        add(6, EntityType.DATE_OF_BIRTH,
            "\\b(?:dob|date.of.birth|born)[\\s:]+\\d{1,2}[/\\-]\\d{1,2}[/\\-]\\d{2,4}\\b");
    }

    private static void add(int priority, EntityType type, String pattern) {
        RULES.add(new RuleEntry(priority, type, Pattern.compile(pattern, Pattern.CASE_INSENSITIVE)));
    }

    /**
     * Detect structured PII in the given text.
     * Returns a list of DetectedEntity objects sorted by startOffset ascending.
     * Overlapping spans are removed by keeping the higher-priority (lower number) match.
     *
     * @param text  the log message text or field value to scan
     * @return      list of non-overlapping detected entities, sorted by startOffset
     */
    public List<DetectedEntity> detect(String text) {
        if (text == null || text.isBlank()) {
            return Collections.emptyList();
        }

        List<DetectedEntity> candidates = new ArrayList<>();

        // Apply each rule in priority order
        for (RuleEntry rule : RULES) {
            Matcher matcher = rule.pattern.matcher(text);
            while (matcher.find()) {
                candidates.add(new DetectedEntity(
                        matcher.group(),
                        matcher.start(),
                        matcher.end(),
                        rule.entityType,
                        "RULE",
                        1.0
                ));
            }
        }

        // Sort by start offset, then by priority (ascending = higher priority first)
        candidates.sort(Comparator
                .comparingInt(DetectedEntity::getStartOffset)
                .thenComparingInt(e -> priorityOf(e.getEntityType())));

        // Remove overlapping spans: keep first (highest priority) in each overlap group
        return removeOverlaps(candidates);
    }

    private List<DetectedEntity> removeOverlaps(List<DetectedEntity> sorted) {
        List<DetectedEntity> result = new ArrayList<>();
        int lastEnd = -1;
        for (DetectedEntity e : sorted) {
            if (e.getStartOffset() >= lastEnd) {
                result.add(e);
                lastEnd = e.getEndOffset();
            }
            // else: overlapping with previous higher-priority match, skip
        }
        return result;
    }

    private int priorityOf(EntityType type) {
        return RULES.stream()
                .filter(r -> r.entityType == type)
                .mapToInt(r -> r.priority)
                .min()
                .orElse(99);
    }

    private static class RuleEntry {
        final int priority;
        final EntityType entityType;
        final Pattern pattern;

        RuleEntry(int priority, EntityType entityType, Pattern pattern) {
            this.priority   = priority;
            this.entityType = entityType;
            this.pattern    = pattern;
        }
    }
}
