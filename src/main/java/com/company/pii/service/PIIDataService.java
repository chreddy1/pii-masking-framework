package com.company.pii.service;

import com.company.pii.engine.NerDetector;
import com.company.pii.engine.RuleEngine;
import com.company.pii.model.DetectedEntity;
import com.company.pii.model.DetectedEntity.EntityType;
import com.company.pii.model.MaskingPolicy;
import com.company.pii.model.MaskingPolicy.MaskingStrategy;
import com.company.pii.security.CryptoService;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Service;
import org.w3c.dom.*;
import org.xml.sax.InputSource;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;
import javax.xml.transform.Transformer;
import javax.xml.transform.TransformerFactory;
import javax.xml.transform.dom.DOMSource;
import javax.xml.transform.stream.StreamResult;
import java.io.StringReader;
import java.io.StringWriter;
import java.util.*;
import java.util.stream.Collectors;

/**
 * Core PII masking service implementing Algorithm 1 from the manuscript.
 *
 * Algorithm 1: Hybrid PII Detection and Masking
 *   Input:  message m, content type c, private key k
 *   Output: masked message m'
 *
 *   1: tokens <- parse(m, c)                         // O(|m|)
 *   2: S_rule <- RuleEngine.detect(tokens)            // O(|m|)
 *   3: remaining <- tokens \ S_rule                   // O(|m|)
 *   4: S_ai   <- NERDetector.detect(remaining)        // O(|m|*d^2)
 *   5: S      <- S_rule UNION S_ai                    // O(|S|)
 *   6: m'     <- m
 *   7: for each e IN S (reverse offset order) do      // preserves offsets
 *   8:     m' <- applyMask(m', e, k, strategy(e.type))
 *   9: end for
 *  10: return m'
 *
 * NOTE: Entities are processed in REVERSE offset order (step 7) so that
 * applying a substitution at one position does not invalidate the character
 * offsets of subsequent entities in the same message.
 *
 * Upgraded from the original PIIDataService:
 *   - AES/ECB replaced with AES-256-GCM (Section 4.7, STRIDE Table 2)
 *   - SHA-1/AES-128 key derivation replaced with SHA-256/AES-256
 *   - Added SUBSTITUTION and PSEUDONYMISATION masking strategies
 *   - Added rule engine (Stage 1) and NER integration (Stage 2)
 *   - Jackson 1.x (org.codehaus) replaced with Jackson 2.x (com.fasterxml)
 *   - Removed hardcoded key material
 *
 * Aligned with Sections 4.5, 4.6 of the manuscript.
 */
@Service
public class PIIDataService {

    private static final Logger log = LoggerFactory.getLogger(PIIDataService.class);

    private final RuleEngine    ruleEngine;
    private final NerDetector   nerDetector;
    private final CryptoService cryptoService;
    private final ObjectMapper  objectMapper;
    private final MaskingPolicy policy;

    @Autowired
    public PIIDataService(RuleEngine ruleEngine,
                          NerDetector nerDetector,
                          CryptoService cryptoService,
                          ObjectMapper objectMapper,
                          MaskingPolicy policy) {
        this.ruleEngine    = ruleEngine;
        this.nerDetector   = nerDetector;
        this.cryptoService = cryptoService;
        this.objectMapper  = objectMapper;
        this.policy        = policy;
    }

    // ── Plain-text masking (Algorithm 1) ────────────────────────────────────

    /**
     * Mask all PII in a plain-text log message.
     * Implements Algorithm 1 directly.
     */
    public String maskPlainText(String text, String encryptionKey) {
        if (text == null || text.isBlank()) return text;

        // Step 2: Stage 1 - rule-based detection
        List<DetectedEntity> ruleEntities = ruleEngine.detect(text);

        // Step 3: Build remaining text (text minus rule-detected spans)
        String remaining = removeDetectedSpans(text, ruleEntities);

        // Step 4: Stage 2 - NER detection on remaining text
        List<DetectedEntity> nerEntities = policy.isNerEnabled()
                ? nerDetector.detect(remaining, text)
                : Collections.emptyList();

        // Step 5: Union of both sets
        List<DetectedEntity> allEntities = new ArrayList<>();
        allEntities.addAll(ruleEntities);
        allEntities.addAll(nerEntities);

        if (allEntities.isEmpty()) return text;

        // Step 7: Process in REVERSE offset order to preserve offsets
        allEntities.sort(Comparator.comparingInt(DetectedEntity::getStartOffset).reversed());

        // Steps 7-9: Apply masking strategy per entity type
        StringBuilder masked = new StringBuilder(text);
        for (DetectedEntity entity : allEntities) {
            if (entity.getStartOffset() >= 0 && entity.getEndOffset() <= masked.length()) {
                String maskedValue = applyStrategy(entity, encryptionKey);
                masked.replace(entity.getStartOffset(), entity.getEndOffset(), maskedValue);
            }
        }

        log.debug("Masked {} entities in plain-text message ({} rule, {} NER)",
                allEntities.size(), ruleEntities.size(), nerEntities.size());

        return masked.toString();
    }

    // ── JSON masking ─────────────────────────────────────────────────────────

    /**
     * Mask PII in JSON log messages.
     * Field-aware: only fields listed in policy.highRiskFields[json] are
     * submitted to NER inference, reducing unnecessary overhead.
     *
     * Replaces the original encryptJSONFields using Jackson 2.x.
     */
    public String maskJSON(String jsonString,
                           List<String> fieldsToMask,
                           String encryptionKey) {
        if (jsonString == null || jsonString.isBlank()) return jsonString;
        try {
            Map<String, Object> map = objectMapper.readValue(
                    jsonString, new TypeReference<>() {});
            maskJsonMap(map, fieldsToMask, encryptionKey);
            return objectMapper.writeValueAsString(map);
        } catch (Exception ex) {
            log.error("JSON masking failed: {}", ex.getMessage());
            return jsonString;
        }
    }

    /** Decrypt fields previously masked with ENCRYPTION strategy */
    public String decryptJSON(String jsonString,
                              List<String> fieldsToDecrypt,
                              String encryptionKey) {
        if (jsonString == null || jsonString.isBlank()) return jsonString;
        try {
            Map<String, Object> map = objectMapper.readValue(
                    jsonString, new TypeReference<>() {});
            decryptJsonMap(map, fieldsToDecrypt, encryptionKey);
            return objectMapper.writeValueAsString(map);
        } catch (Exception ex) {
            log.error("JSON decryption failed: {}", ex.getMessage());
            return jsonString;
        }
    }

    // ── XML masking ─────────────────────────────────────────────────────────

    /**
     * Mask PII in XML log messages (elements and attributes).
     * Preserved from original implementation but upgraded to AES-256-GCM.
     */
    public String maskXML(String xmlString,
                          List<String> elementsToMask,
                          String encryptionKey) {
        try {
            Document document = toXmlDocument(xmlString);
            maskXmlElements(document.getDocumentElement(), elementsToMask, encryptionKey);
            maskXmlAttributes(document.getDocumentElement(), elementsToMask, encryptionKey);
            return toXmlString(document);
        } catch (Exception ex) {
            log.error("XML masking failed: {}", ex.getMessage());
            return xmlString;
        }
    }

    public String decryptXML(String xmlString,
                              List<String> elementsToDecrypt,
                              String encryptionKey) {
        try {
            Document document = toXmlDocument(xmlString);
            decryptXmlElements(document.getDocumentElement(), elementsToDecrypt, encryptionKey);
            return toXmlString(document);
        } catch (Exception ex) {
            log.error("XML decryption failed: {}", ex.getMessage());
            return xmlString;
        }
    }

    // ── Direct encrypt/decrypt (text) ────────────────────────────────────────

    public String encrypt(String value, String key) {
        return cryptoService.encrypt(value, key);
    }

    public String decrypt(String value, String key) {
        return cryptoService.decrypt(value, key);
    }

    // ── Private helpers ──────────────────────────────────────────────────────

    private String applyStrategy(DetectedEntity entity, String encryptionKey) {
        MaskingStrategy strategy = policy.getStrategyByEntityType() != null
                ? policy.getStrategyByEntityType().getOrDefault(
                        entity.getEntityType().name(), MaskingStrategy.SUBSTITUTION)
                : MaskingStrategy.SUBSTITUTION;

        return switch (strategy) {
            case SUBSTITUTION     -> "[REDACTED-" + entity.getEntityType().name() + "]";
            case PSEUDONYMISATION -> cryptoService.pseudonymise(
                    entity.getValue(),
                    policy.getPseudonymisationSalt(),
                    entity.getEntityType().name());
            case ENCRYPTION       -> cryptoService.encrypt(entity.getValue(), encryptionKey);
        };
    }

    private String removeDetectedSpans(String text, List<DetectedEntity> entities) {
        if (entities.isEmpty()) return text;
        StringBuilder sb = new StringBuilder(text);
        // Process in reverse to preserve offsets
        entities.stream()
                .sorted(Comparator.comparingInt(DetectedEntity::getStartOffset).reversed())
                .forEach(e -> {
                    if (e.getEndOffset() <= sb.length()) {
                        sb.replace(e.getStartOffset(), e.getEndOffset(),
                                " ".repeat(e.getEndOffset() - e.getStartOffset()));
                    }
                });
        return sb.toString();
    }

    @SuppressWarnings("unchecked")
    private void maskJsonMap(Map<String, Object> map, List<String> fields, String key) {
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            Object value = entry.getValue();
            if (value instanceof Map) {
                maskJsonMap((Map<String, Object>) value, fields, key);
            } else if (value instanceof List) {
                for (Object item : (List<?>) value) {
                    if (item instanceof Map) {
                        maskJsonMap((Map<String, Object>) item, fields, key);
                    }
                }
            } else if (fields.contains(entry.getKey()) && value != null) {
                map.put(entry.getKey(), maskPlainText(value.toString(), key));
            }
        }
    }

    @SuppressWarnings("unchecked")
    private void decryptJsonMap(Map<String, Object> map, List<String> fields, String key) {
        for (Map.Entry<String, Object> entry : map.entrySet()) {
            Object value = entry.getValue();
            if (value instanceof Map) {
                decryptJsonMap((Map<String, Object>) value, fields, key);
            } else if (value instanceof List) {
                for (Object item : (List<?>) value) {
                    if (item instanceof Map) decryptJsonMap((Map<String, Object>) item, fields, key);
                }
            } else if (fields.contains(entry.getKey()) && value != null) {
                map.put(entry.getKey(), cryptoService.decrypt(value.toString(), key));
            }
        }
    }

    private void maskXmlElements(Node node, List<String> elements, String key) {
        NodeList children = node.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child.getNodeType() == Node.ELEMENT_NODE) {
                Element el = (Element) child;
                Node attr = el.getAttributes().getLength() > 0 ? el.getAttributes().item(0) : null;
                String matchKey = attr != null
                        ? el.getNodeName() + "||" + attr.getNodeName() + "||" + el.getAttribute(attr.getNodeName())
                        : el.getNodeName();
                if (elements.contains(matchKey) && child.getTextContent() != null) {
                    child.setTextContent(maskPlainText(child.getTextContent(), key));
                }
                maskXmlElements(child, elements, key);
            } else if (child.getNodeType() == Node.TEXT_NODE) {
                String parentName = child.getParentNode().getNodeName();
                if (elements.contains(parentName) && child.getTextContent() != null) {
                    child.setTextContent(maskPlainText(child.getTextContent(), key));
                }
            }
        }
    }

    private void decryptXmlElements(Node node, List<String> elements, String key) {
        NodeList children = node.getChildNodes();
        for (int i = 0; i < children.getLength(); i++) {
            Node child = children.item(i);
            if (child.getNodeType() == Node.ELEMENT_NODE) {
                Element el = (Element) child;
                Node attr = el.getAttributes().getLength() > 0 ? el.getAttributes().item(0) : null;
                String matchKey = attr != null
                        ? el.getNodeName() + "||" + attr.getNodeName() + "||" + el.getAttribute(attr.getNodeName())
                        : el.getNodeName();
                if (elements.contains(matchKey) && child.getTextContent() != null) {
                    child.setTextContent(cryptoService.decrypt(child.getTextContent(), key));
                }
                decryptXmlElements(child, elements, key);
            } else if (child.getNodeType() == Node.TEXT_NODE) {
                String parentName = child.getParentNode().getNodeName();
                if (elements.contains(parentName) && child.getTextContent() != null) {
                    child.setTextContent(cryptoService.decrypt(child.getTextContent(), key));
                }
            }
        }
    }

    private void maskXmlAttributes(Node node, List<String> elements, String key) {
        NodeList children = node.getChildNodes();
        for (int j = 0; j < children.getLength(); j++) {
            Node child = children.item(j);
            if (child.getNodeType() == Node.ELEMENT_NODE) {
                Element el = (Element) child;
                Node attr = el.getAttributes().getLength() > 0 ? el.getAttributes().item(0) : null;
                if (attr != null && elements.contains(el.getNodeName() + "||" + attr.getNodeName())) {
                    el.setAttribute(attr.getNodeName(),
                            cryptoService.encrypt(el.getAttribute(attr.getNodeName()), key));
                }
                maskXmlAttributes(child, elements, key);
            }
        }
        if (node.hasAttributes()) {
            for (int j = 0; j < node.getAttributes().getLength(); j++) {
                Node attr = node.getAttributes().item(j);
                if (attr != null && elements.contains(node.getNodeName() + "||" + attr.getNodeName())) {
                    attr.setNodeValue(cryptoService.encrypt(node.getAttributes().item(j).getNodeValue(), key));
                }
            }
        }
    }

    private Document toXmlDocument(String xmlString) throws Exception {
        DocumentBuilderFactory factory = DocumentBuilderFactory.newInstance();
        // Prevent XXE attacks
        factory.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
        factory.setFeature("http://xml.org/sax/features/external-general-entities", false);
        DocumentBuilder builder = factory.newDocumentBuilder();
        return builder.parse(new InputSource(new StringReader(xmlString)));
    }

    private String toXmlString(Document document) throws Exception {
        TransformerFactory transformerFactory = TransformerFactory.newInstance();
        Transformer transformer = transformerFactory.newTransformer();
        StringWriter writer = new StringWriter();
        transformer.transform(new DOMSource(document), new StreamResult(writer));
        return writer.getBuffer().toString();
    }
}
