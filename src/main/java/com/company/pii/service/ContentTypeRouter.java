package com.company.pii.service;

import com.company.pii.model.LogMessage;
import com.company.pii.model.MaskingPolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.stereotype.Component;

import java.util.List;

/**
 * Content-Type Router
 *
 * Routes incoming log messages to the appropriate parsing strategy
 * based on the content-type header, as described in Section 4.4.
 *
 * JSON and XML messages: field-aware parsers limit NER inference
 * to high-risk fields only (email, name, ssn, address, phone),
 * reducing unnecessary computational overhead.
 *
 * Plain-text messages: processed in full.
 *
 * The field-risk mapping is externalised to masking-policy.yml,
 * permitting updates without service redeployment.
 */
@Component
public class ContentTypeRouter {

    private static final Logger log = LoggerFactory.getLogger(ContentTypeRouter.class);

    private final PIIDataService piiDataService;
    private final MaskingPolicy  maskingPolicy;

    @Autowired
    public ContentTypeRouter(PIIDataService piiDataService, MaskingPolicy maskingPolicy) {
        this.piiDataService = piiDataService;
        this.maskingPolicy  = maskingPolicy;
    }

    /**
     * Route and mask a log message based on its content type.
     *
     * @param message       the log message to mask
     * @param encryptionKey the encryption key (may be null; falls back to default)
     * @return              the masked message content
     */
    public String route(LogMessage message, String encryptionKey) {
        String contentType = message.getContentType();
        String content     = message.getContent();

        if (contentType == null) {
            log.warn("No content-type in message from {}; defaulting to plain-text",
                    message.getSourceApplication());
            return piiDataService.maskPlainText(content, encryptionKey);
        }

        if (contentType.contains("json")) {
            List<String> highRiskFields = getHighRiskFields("json");
            log.debug("Routing JSON message to field-aware parser, {} high-risk fields",
                    highRiskFields.size());
            return piiDataService.maskJSON(content, highRiskFields, encryptionKey);
        }

        if (contentType.contains("xml")) {
            List<String> highRiskFields = getHighRiskFields("xml");
            log.debug("Routing XML message to field-aware parser, {} high-risk fields",
                    highRiskFields.size());
            return piiDataService.maskXML(content, highRiskFields, encryptionKey);
        }

        // Default: plain-text (processes full message)
        log.debug("Routing plain-text message, full content processed");
        return piiDataService.maskPlainText(content, encryptionKey);
    }

    private List<String> getHighRiskFields(String contentType) {
        if (maskingPolicy.getHighRiskFields() != null
                && maskingPolicy.getHighRiskFields().containsKey(contentType)) {
            return maskingPolicy.getHighRiskFields().get(contentType);
        }
        // Default high-risk fields if policy not configured
        return List.of("email", "name", "ssn", "phone", "address",
                       "firstName", "lastName", "accountNumber",
                       "socialSecurityNumber", "creditCard");
    }
}
