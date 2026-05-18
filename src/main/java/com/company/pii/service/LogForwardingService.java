package com.company.pii.service;

import com.company.pii.model.LogMessage;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Service;
import org.springframework.web.reactive.function.client.WebClient;

import java.time.Duration;

/**
 * Forwards masked log messages to the downstream logging platform
 * (e.g. Splunk, Elasticsearch, Datadog).
 *
 * Only masked content is forwarded — unmasked PII never reaches
 * the centralised log store (Section 4.1, Logging Platform Tier).
 */
@Service
public class LogForwardingService {

    private static final Logger log = LoggerFactory.getLogger(LogForwardingService.class);

    private final WebClient    webClient;
    private final ObjectMapper objectMapper;

    @Value("${logging.platform.url:http://localhost:9200}")
    private String platformUrl;

    @Value("${logging.platform.enabled:false}")
    private boolean forwardingEnabled;

    public LogForwardingService(WebClient.Builder builder, ObjectMapper objectMapper) {
        this.webClient    = builder.build();
        this.objectMapper = objectMapper;
    }

    public void forward(LogMessage maskedMessage) {
        if (!forwardingEnabled) {
            log.debug("Forwarding disabled — masked content ({}chars) not sent",
                    maskedMessage.getContent() != null ? maskedMessage.getContent().length() : 0);
            return;
        }
        try {
            String payload = objectMapper.writeValueAsString(maskedMessage);
            webClient.post()
                    .uri(platformUrl + "/logs")
                    .bodyValue(payload)
                    .retrieve()
                    .toBodilessEntity()
                    .timeout(Duration.ofSeconds(5))
                    .block();
            log.debug("Forwarded masked log from source={}", maskedMessage.getSourceApplication());
        } catch (Exception ex) {
            log.error("Forwarding failed: {}", ex.getMessage());
        }
    }
}
