package com.company.pii.model;

import java.io.Serializable;
import java.time.Instant;

/**
 * Represents a log message in the transport tier.
 * Carries content-type metadata so the masking service can
 * route to the correct parser (Section 4.4 of manuscript).
 */
public class LogMessage implements Serializable {

    private static final long serialVersionUID = 1L;

    /** Raw log message content */
    private String content;

    /**
     * Content type: application/json, application/xml, text/plain
     * Used by ContentTypeRouter to select parsing strategy.
     */
    private String contentType;

    /** Originating application identifier */
    private String sourceApplication;

    /** ISO-8601 timestamp from the originating log event */
    private Instant timestamp;

    /** Correlation ID for tracing masked vs unmasked pairs in testing */
    private String correlationId;

    public LogMessage() {}

    public LogMessage(String content, String contentType, String sourceApplication) {
        this.content          = content;
        this.contentType      = contentType;
        this.sourceApplication = sourceApplication;
        this.timestamp        = Instant.now();
    }

    public String getContent()           { return content; }
    public void setContent(String c)     { this.content = c; }

    public String getContentType()       { return contentType; }
    public void setContentType(String t) { this.contentType = t; }

    public String getSourceApplication()          { return sourceApplication; }
    public void setSourceApplication(String app)  { this.sourceApplication = app; }

    public Instant getTimestamp()              { return timestamp; }
    public void setTimestamp(Instant ts)       { this.timestamp = ts; }

    public String getCorrelationId()           { return correlationId; }
    public void setCorrelationId(String id)    { this.correlationId = id; }

    @Override
    public String toString() {
        return "LogMessage{source=" + sourceApplication
                + ", contentType=" + contentType
                + ", ts=" + timestamp + "}";
    }
}
