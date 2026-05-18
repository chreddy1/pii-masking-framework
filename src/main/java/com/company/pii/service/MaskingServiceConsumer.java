package com.company.pii.service;

import com.company.pii.model.LogMessage;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.jms.annotation.JmsListener;
import org.springframework.stereotype.Component;

/**
 * JMS Message Consumer - Masking Service (Transport Tier -> Masking Tier)
 *
 * Dequeues log messages from the JMS queue and applies the hybrid PII
 * detection and masking pipeline. This is the core of the asynchronous
 * decoupling described in the manuscript: application threads only
 * experience enqueue latency (E[S_enq] ~2-5ms), not masking latency.
 *
 * The consumer:
 *   1. Deserialises the LogMessage from JSON
 *   2. Routes to ContentTypeRouter (Section 4.4)
 *   3. Applies hybrid masking pipeline (Section 4.5, Algorithm 1)
 *   4. Forwards masked content to the logging platform
 *
 * Aligned with Sections 4.3, 4.4, 4.5 of the manuscript.
 */
@Component
public class MaskingServiceConsumer {

    private static final Logger log = LoggerFactory.getLogger(MaskingServiceConsumer.class);

    private final ContentTypeRouter  router;
    private final LogForwardingService forwardingService;
    private final ObjectMapper       objectMapper;

    @Value("${masking.encryption-key:}")
    private String encryptionKey;

    @Autowired
    public MaskingServiceConsumer(ContentTypeRouter router,
                                  LogForwardingService forwardingService,
                                  ObjectMapper objectMapper) {
        this.router            = router;
        this.forwardingService = forwardingService;
        this.objectMapper      = objectMapper;
    }

    /**
     * Process a log message from the JMS queue.
     *
     * Spring's JMS listener runs this method on the broker consumer thread,
     * not the application thread that enqueued the message - this is the
     * key architectural separation described in the manuscript.
     */
    @JmsListener(
        destination  = "${jms.masking.queue:pii.masking.inbound}",
        concurrency  = "${jms.masking.concurrency:1-4}"
    )
    public void processLogMessage(String messageJson) {
        long startMs = System.currentTimeMillis();
        LogMessage logMessage = null;

        try {
            // Deserialise
            logMessage = objectMapper.readValue(messageJson, LogMessage.class);
            log.debug("Dequeued message from source={}, contentType={}",
                    logMessage.getSourceApplication(), logMessage.getContentType());

            // Route and mask
            String maskedContent = router.route(logMessage, encryptionKey);
            logMessage.setContent(maskedContent);

            // Forward masked log to logging platform
            forwardingService.forward(logMessage);

            log.debug("Masking completed in {}ms for source={}",
                    System.currentTimeMillis() - startMs,
                    logMessage.getSourceApplication());

        } catch (Exception ex) {
            log.error("Failed to process log message: {}", ex.getMessage(), ex);
            // Message will be redelivered by ActiveMQ (at-least-once semantics)
            // after the configured redelivery delay
        }
    }
}
