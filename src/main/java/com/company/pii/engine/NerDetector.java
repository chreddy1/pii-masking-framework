package com.company.pii.engine;

import com.company.pii.model.DetectedEntity;
import com.company.pii.model.DetectedEntity.EntityType;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;
import org.springframework.web.reactive.function.client.WebClient;

import java.time.Duration;
import java.util.*;

/**
 * Stage 2: NER-Based Detection
 *
 * Calls the spaCy NER microservice (en_core_web_trf / RoBERTa-base,
 * fine-tuned on OntoNotes 5.0) for contextual entity classification.
 * Only tokens NOT identified by Stage 1 (RuleEngine) are submitted
 * to this stage, reducing unnecessary inference overhead.
 *
 * PII-bearing entity types from OntoNotes treated as sensitive:
 *   PERSON, ORG, GPE, LOC, DATE, TIME, MONEY, CARDINAL
 *
 * Context suppression: PERSON entities adjacent to programming keywords
 * (module, class, method, handler, service) are discarded to reduce
 * false positives observed during integration testing (Section 6.8).
 *
 * Aligned with Section 4.5.2 of the manuscript.
 *
 * NOTE: Requires the spaCy NER service to be running.
 * Start it with: python3 ner_service/ner_server.py
 * Configure endpoint in application.yml: ner.service.url
 */
@Component
public class NerDetector {

    private static final Logger log = LoggerFactory.getLogger(NerDetector.class);

    private static final Set<String> PII_BEARING_TYPES = Set.of(
            "PERSON", "ORG", "GPE", "LOC", "DATE", "TIME", "MONEY", "CARDINAL"
    );

    /**
     * Programming keywords that suppress adjacent PERSON detections
     * (false-positive reduction from integration testing observation).
     */
    private static final Set<String> PROGRAMMING_KEYWORDS = Set.of(
            "module", "class", "method", "handler", "service", "interface",
            "component", "bean", "repository", "controller", "factory"
    );

    private final WebClient webClient;
    private final ObjectMapper objectMapper;

    @Value("${ner.service.url:http://localhost:5000}")
    private String nerServiceUrl;

    @Value("${ner.service.timeout.ms:5000}")
    private int nerTimeoutMs;

    @Value("${ner.service.enabled:true}")
    private boolean nerEnabled;

    public NerDetector(WebClient.Builder webClientBuilder, ObjectMapper objectMapper) {
        this.webClient    = webClientBuilder.build();
        this.objectMapper = objectMapper;
    }

    /**
     * Detect contextual PII entities in text using the spaCy NER model.
     * Only call this with text AFTER rule-engine matches have been removed.
     *
     * @param text      text with rule-detected spans already excluded
     * @param fullText  original full message (for context-suppression lookups)
     * @return          list of detected entities from NER model
     */
    public List<DetectedEntity> detect(String text, String fullText) {
        if (!nerEnabled || text == null || text.isBlank()) {
            return Collections.emptyList();
        }

        try {
            // Call spaCy NER service
            String response = webClient.post()
                    .uri(nerServiceUrl + "/ner")
                    .bodyValue(Map.of("text", text))
                    .retrieve()
                    .bodyToMono(String.class)
                    .timeout(Duration.ofMillis(nerTimeoutMs))
                    .block();

            if (response == null) {
                log.warn("NER service returned null response for text length {}", text.length());
                return Collections.emptyList();
            }

            List<Map<String, Object>> nerResults = objectMapper.readValue(
                    response, new TypeReference<>() {}
            );

            List<DetectedEntity> entities = new ArrayList<>();
            for (Map<String, Object> entity : nerResults) {
                String label      = (String) entity.get("label");
                String value      = (String) entity.get("text");
                int    start      = (int) entity.get("start");
                int    end        = (int) entity.get("end");
                double confidence = entity.containsKey("score")
                        ? ((Number) entity.get("score")).doubleValue() : 0.8;

                if (!PII_BEARING_TYPES.contains(label)) {
                    continue; // not a PII-bearing entity type
                }

                EntityType type = mapLabel(label);

                // Context suppression: discard PERSON adjacent to programming keyword
                if (type == EntityType.PERSON && isAdjacentToProgrammingKeyword(value, fullText)) {
                    log.debug("Suppressed PERSON entity '{}' adjacent to programming keyword", value);
                    continue;
                }

                entities.add(new DetectedEntity(value, start, end, type, "NER", confidence));
            }

            return entities;

        } catch (Exception ex) {
            // NER service unavailable: log warning and continue with rule-only results.
            // This degrades to rule-only detection rather than failing the masking pipeline.
            log.warn("NER service call failed ({}): {}", nerServiceUrl, ex.getMessage());
            return Collections.emptyList();
        }
    }

    private EntityType mapLabel(String label) {
        return switch (label) {
            case "PERSON"   -> EntityType.PERSON;
            case "ORG"      -> EntityType.ORGANISATION;
            case "GPE",
                 "LOC"      -> EntityType.LOCATION;
            case "MONEY",
                 "CARDINAL" -> EntityType.FINANCIAL;
            default         -> EntityType.UNKNOWN;
        };
    }

    private boolean isAdjacentToProgrammingKeyword(String entityValue, String fullText) {
        if (fullText == null) return false;
        int idx = fullText.toLowerCase().indexOf(entityValue.toLowerCase());
        if (idx < 0) return false;

        // Check 30 characters before and after the entity
        int contextStart = Math.max(0, idx - 30);
        int contextEnd   = Math.min(fullText.length(), idx + entityValue.length() + 30);
        String context   = fullText.substring(contextStart, contextEnd).toLowerCase();

        return PROGRAMMING_KEYWORDS.stream().anyMatch(context::contains);
    }
}
