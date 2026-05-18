package com.company.pii.controller;

import com.company.pii.model.LogMessage;
import com.company.pii.service.ContentTypeRouter;
import com.company.pii.service.LogForwardingService;
import com.fasterxml.jackson.databind.ObjectMapper;
import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.web.bind.annotation.*;

import java.util.List;
import java.util.Map;

/**
 * REST Transport Channel controller.
 *
 * Accepts log messages via HTTP POST over TLS (configured in application.yml).
 * Two intake modes:
 *
 *   POST /api/v1/mask/async   - Non-blocking: enqueues to JMS, returns 202 immediately.
 *                               Application thread experiences only enqueue latency.
 *                               This is the primary mode described in the manuscript.
 *
 *   POST /api/v1/mask/sync    - Blocking: masks inline and returns result.
 *                               Provided for testing and direct API integration.
 *                               Not the recommended production mode.
 *
 *   POST /api/v1/mask/text    - Convenience: mask a plain-text string directly.
 *   POST /api/v1/mask/json    - Convenience: mask specific fields in a JSON string.
 *   POST /api/v1/mask/xml     - Convenience: mask specific elements in an XML string.
 *   POST /api/v1/decrypt/text - Decrypt a previously encrypted value.
 *
 * All endpoints require the X-Masking-Key header for AES-256-GCM encryption
 * when the ENCRYPTION masking strategy is configured.
 *
 * Aligned with Section 4.3 (Transport Layer) of the manuscript.
 */
@RestController
@RequestMapping("/api/v1")
public class PIIDataController {

    private static final Logger log = LoggerFactory.getLogger(PIIDataController.class);

    private final ContentTypeRouter  router;
    private final LogForwardingService forwardingService;
    private final JmsTemplate        jmsTemplate;
    private final ObjectMapper       objectMapper;

    @Value("${jms.masking.queue:pii.masking.inbound}")
    private String maskingQueue;

    @Value("${masking.encryption-key:}")
    private String defaultEncryptionKey;

    @Autowired
    public PIIDataController(ContentTypeRouter router,
                             LogForwardingService forwardingService,
                             JmsTemplate jmsTemplate,
                             ObjectMapper objectMapper) {
        this.router            = router;
        this.forwardingService = forwardingService;
        this.jmsTemplate       = jmsTemplate;
        this.objectMapper      = objectMapper;
    }

    // ── Primary endpoint: async (non-blocking) ───────────────────────────────

    /**
     * Asynchronous intake: enqueues the log message to JMS and returns
     * HTTP 202 Accepted immediately. The application thread is released
     * after enqueue (E[S_enq] ~2-5ms).
     *
     * This is the primary production mode described in the manuscript.
     */
    @PostMapping(
        value    = "/mask/async",
        consumes = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<Map<String, String>> maskAsync(
            @RequestBody @Valid LogMessageRequest request,
            @RequestHeader(value = "X-Masking-Key", required = false) String keyHeader) {
        try {
            LogMessage msg = new LogMessage(
                    request.content(),
                    request.contentType(),
                    request.sourceApplication()
            );
            String json = objectMapper.writeValueAsString(msg);
            jmsTemplate.convertAndSend(maskingQueue, json);

            log.debug("Enqueued message to {} from source={}",
                    maskingQueue, request.sourceApplication());

            return ResponseEntity.accepted()
                    .body(Map.of(
                            "status",       "queued",
                            "queue",        maskingQueue,
                            "correlationId", msg.getCorrelationId() != null
                                            ? msg.getCorrelationId() : "none"
                    ));
        } catch (Exception ex) {
            log.error("Async enqueue failed: {}", ex.getMessage());
            return ResponseEntity.internalServerError()
                    .body(Map.of("status", "error", "message", ex.getMessage()));
        }
    }

    // ── Synchronous endpoint (for testing) ───────────────────────────────────

    /**
     * Synchronous masking: masks inline and returns the masked content.
     * Useful for testing and direct API integration scenarios.
     * Not recommended for high-throughput production use.
     */
    @PostMapping(
        value    = "/mask/sync",
        consumes = MediaType.APPLICATION_JSON_VALUE
    )
    public ResponseEntity<Map<String, String>> maskSync(
            @RequestBody @Valid LogMessageRequest request,
            @RequestHeader(value = "X-Masking-Key", required = false) String keyHeader) {
        try {
            String key = resolveKey(keyHeader);
            LogMessage msg = new LogMessage(
                    request.content(),
                    request.contentType(),
                    request.sourceApplication()
            );
            String maskedContent = router.route(msg, key);
            return ResponseEntity.ok(Map.of(
                    "status",  "masked",
                    "content", maskedContent
            ));
        } catch (Exception ex) {
            log.error("Sync masking failed: {}", ex.getMessage());
            return ResponseEntity.internalServerError()
                    .body(Map.of("status", "error", "message", ex.getMessage()));
        }
    }

    // ── Convenience endpoints ─────────────────────────────────────────────────

    @PostMapping("/mask/text")
    public ResponseEntity<Map<String, String>> maskText(
            @RequestBody @Valid TextRequest request,
            @RequestHeader(value = "X-Masking-Key", required = false) String keyHeader) {
        LogMessage msg = new LogMessage(request.text(), "text/plain", "api");
        String masked = router.route(msg, resolveKey(keyHeader));
        return ResponseEntity.ok(Map.of("masked", masked));
    }

    @PostMapping("/mask/json")
    public ResponseEntity<Map<String, String>> maskJson(
            @RequestBody @Valid JsonMaskRequest request,
            @RequestHeader(value = "X-Masking-Key", required = false) String keyHeader) {
        LogMessage msg = new LogMessage(request.json(), "application/json", "api");
        String masked = router.route(msg, resolveKey(keyHeader));
        return ResponseEntity.ok(Map.of("masked", masked));
    }

    @PostMapping("/mask/xml")
    public ResponseEntity<Map<String, String>> maskXml(
            @RequestBody @Valid XmlMaskRequest request,
            @RequestHeader(value = "X-Masking-Key", required = false) String keyHeader) {
        LogMessage msg = new LogMessage(request.xml(), "application/xml", "api");
        String masked = router.route(msg, resolveKey(keyHeader));
        return ResponseEntity.ok(Map.of("masked", masked));
    }

    @PostMapping("/decrypt/text")
    public ResponseEntity<Map<String, String>> decryptText(
            @RequestBody @Valid TextRequest request,
            @RequestHeader(value = "X-Masking-Key", required = false) String keyHeader) {
        LogMessage msg = new LogMessage(request.text(), "text/plain", "api");
        String decrypted = router.route(msg, resolveKey(keyHeader));
        return ResponseEntity.ok(Map.of("decrypted", decrypted));
    }

    // ── Health check ──────────────────────────────────────────────────────────

    @GetMapping("/health")
    public ResponseEntity<Map<String, String>> health() {
        return ResponseEntity.ok(Map.of(
                "status",  "UP",
                "service", "PII-MASKING-FRAMEWORK",
                "version", "1.0.0"
        ));
    }

    // ── Request records ───────────────────────────────────────────────────────

    private String resolveKey(String headerKey) {
        return (headerKey != null && !headerKey.isBlank()) ? headerKey : defaultEncryptionKey;
    }

    public record LogMessageRequest(
            @NotBlank String content,
            @NotBlank String contentType,
                      String sourceApplication
    ) {}

    public record TextRequest(
            @NotBlank String text
    ) {}

    public record JsonMaskRequest(
            @NotBlank String json
    ) {}

    public record XmlMaskRequest(
            @NotBlank String xml
    ) {}
}
