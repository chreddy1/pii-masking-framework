# PII-MASKING-FRAMEWORK

**Asynchronous Near-Real-Time PII Detection and Masking for Distributed Logging Systems**

[![Java](https://img.shields.io/badge/Java-17-blue)](https://openjdk.org/projects/jdk/17/)
[![Spring Boot](https://img.shields.io/badge/Spring%20Boot-3.1.6-green)](https://spring.io/projects/spring-boot)
[![ActiveMQ](https://img.shields.io/badge/ActiveMQ-5.18.3-orange)](https://activemq.apache.org/)
[![License](https://img.shields.io/badge/License-Apache%202.0-blue)](LICENSE)

This repository contains the reference implementation of the framework described in:

> Somireddy, R. (2025). *An Asynchronous Framework for Near-Real-Time Personally Identifiable Information Detection and Masking in Distributed Logging Systems*. Submitted to Discover Computing, Springer Nature.

---

## Architecture Overview

The framework decouples PII masking from application execution through a four-tier architecture:

```
Application Tier   →   Transport Tier   →   Masking Tier   →   Logging Platform
(Logback/Log4j2        (JMS Queue /          (Rule Engine        (Splunk /
 Appender)              REST Endpoint)         + NER Model)        Elasticsearch)
                                                                    [masked only]
```

Application threads experience only enqueue latency (E[S_enq] ≈ 2–5 ms) rather than the full masking latency (E[S_mask] ≈ 8–30 ms).

---

## Hybrid Detection Pipeline

Stage 1 — Rule Engine (O(n)):
- Email addresses (RFC 5321)
- Phone numbers (E.164 + US formats)
- Social Security Numbers
- Credit card numbers (Luhn-validated)
- IP addresses (IPv4/IPv6)
- Date-of-birth patterns

Stage 2 — NER Detector (O(n·d²)):
- RoBERTa-base via spaCy en_core_web_trf
- Entity types: PERSON, ORG, GPE, LOC, DATE, TIME, MONEY, CARDINAL
- Context suppression: PERSON entities adjacent to programming keywords discarded
- Only tokens not matched by Stage 1 submitted to NER (reduces inference overhead)

---

## Quick Start

### Prerequisites

- Java 17+
- Maven 3.8+
- Apache ActiveMQ 5.18.3
- Python 3.9+ (for NER service)
- spaCy with en_core_web_trf model

### 1. Start ActiveMQ

```bash
# Download and start ActiveMQ
activemq start
# Admin console: http://localhost:8161 (admin/admin)
```

### 2. Start the NER microservice

```bash
cd ner_service
pip install flask spacy
python -m spacy download en_core_web_trf
python ner_server.py
# Listening on http://localhost:5000
```

Verify:
```bash
curl http://localhost:5000/health
```

### 3. Build and run the masking service

```bash
mvn clean package -DskipTests
java -jar target/pii-masking-framework-1.0.0.jar
```

Or with environment variables:
```bash
ACTIVEMQ_BROKER_URL=tcp://localhost:61616 \
MASKING_ENCRYPTION_KEY=your-secure-32-char-key-here!! \
NER_SERVICE_URL=http://localhost:5000 \
java -jar target/pii-masking-framework-1.0.0.jar
```

### 4. Test the API

**Async (recommended — non-blocking):**
```bash
curl -X POST http://localhost:8080/api/v1/mask/async \
  -H "Content-Type: application/json" \
  -H "X-Masking-Key: your-encryption-key" \
  -d '{
    "content": "{\"email\":\"john.doe@example.com\",\"message\":\"User login successful\"}",
    "contentType": "application/json",
    "sourceApplication": "user-service"
  }'
# Returns 202 Accepted immediately
```

**Synchronous (for testing):**
```bash
curl -X POST http://localhost:8080/api/v1/mask/sync \
  -H "Content-Type: application/json" \
  -d '{
    "content": "Error for user john@example.com, SSN 123-45-6789",
    "contentType": "text/plain",
    "sourceApplication": "payment-service"
  }'
# Returns masked content inline
```

**Plain text convenience:**
```bash
curl -X POST http://localhost:8080/api/v1/mask/text \
  -H "Content-Type: application/json" \
  -d '{"text": "Contact alice@company.com at 555-867-5309"}'
# Returns: {"masked":"Contact [REDACTED-EMAIL] at [REDACTED-PHONE]"}
```

---

## Integrating into Your Application

Add the PiiMaskingJmsAppender to your `logback.xml`:

```xml
<appender name="PII_ASYNC" class="com.company.pii.appender.PiiMaskingJmsAppender">
  <brokerUrl>tcp://masking-broker:61616</brokerUrl>
  <queueName>pii.masking.inbound</queueName>
  <contentType>application/json</contentType>
  <timeToLive>300000</timeToLive>
  <highWaterMark>10000</highWaterMark>
  <backOffInitialInterval>100</backOffInitialInterval>
  <backOffMultiplier>2.0</backOffMultiplier>
  <sourceApplication>your-app-name</sourceApplication>
</appender>

<root level="INFO">
  <appender-ref ref="PII_ASYNC" />
</root>
```

No application code changes required — only appender configuration.

---

## Configuration Reference

### application.yml key settings

| Property | Default | Description |
|---|---|---|
| `jms.masking.queue` | `pii.masking.inbound` | JMS queue name |
| `jms.masking.ttl-ms` | `300000` | Message TTL (5 min) — limits PII exposure window |
| `jms.masking.concurrency` | `1-4` | JMS consumer concurrency (horizontal scaling) |
| `masking.encryption-key` | — | **Must override in production** via env variable |
| `ner.service.url` | `http://localhost:5000` | spaCy NER microservice URL |
| `ner.service.enabled` | `true` | Set `false` for structured logs (HDFS-style) |
| `logging.platform.enabled` | `false` | Enable forwarding to Splunk/Elastic etc. |

### masking-policy.yml

Controls field-risk mapping and masking strategy per entity type.
Edit and redeploy to update without code changes.

### Disabling NER for structured logs

For highly structured log formats (e.g. HDFS infrastructure logs), set:
```yaml
ner:
  service:
    enabled: false
```
This improves throughput by ~18% at a cost of ~0.02 F1 points.
See Section 7.10 of the manuscript for the stage-selection analysis.

---

## Security Controls

| Control | Implementation |
|---|---|
| Encryption in transit | TLS 1.3 (configure SSL in application.yml) |
| Encryption at rest | AES-256 (ActiveMQ broker configuration) |
| Message encryption | AES-256-GCM with random 96-bit IV per message |
| Key derivation | SHA-256 → 32-byte AES-256 key (not AES-128) |
| Pseudonymisation | HMAC-SHA256 with deployment-specific salt |
| Queue TTL | 300 seconds (limits PII exposure window) |
| Access control | ActiveMQ RBAC (configure in activemq.xml) |
| XXE prevention | DocumentBuilderFactory with XXE features disabled |

---

## Running Tests

```bash
mvn test
```

The test suite validates:
- RuleEngine: precision and recall per entity type (email, SSN, phone, credit card, IP, multi-entity)
- CryptoService: AES-256-GCM round-trip, non-deterministic IV, wrong-key failure
- CryptoService: HMAC-SHA256 pseudonymisation determinism
- MaskingPolicy: NER toggle for structured log environments

---

## Project Structure

```
PII-MASKING-FRAMEWORK/
├── pom.xml
├── README.md
├── ner_service/
│   └── ner_server.py              # spaCy NER microservice (Python/Flask)
└── src/
    ├── main/
    │   ├── java/com/company/pii/
    │   │   ├── PiiMaskingApplication.java      # Spring Boot entry point
    │   │   ├── appender/
    │   │   │   └── PiiMaskingJmsAppender.java  # Logback JMS appender
    │   │   ├── config/
    │   │   │   └── AppConfig.java              # JMS, policy, WebClient beans
    │   │   ├── controller/
    │   │   │   └── PIIDataController.java      # REST API endpoints
    │   │   ├── engine/
    │   │   │   ├── RuleEngine.java             # Stage 1: regex detection
    │   │   │   └── NerDetector.java            # Stage 2: NER detection
    │   │   ├── model/
    │   │   │   ├── DetectedEntity.java         # Entity span model
    │   │   │   ├── LogMessage.java             # Transport message model
    │   │   │   └── MaskingPolicy.java          # Policy configuration model
    │   │   ├── security/
    │   │   │   └── CryptoService.java          # AES-256-GCM, HMAC-SHA256
    │   │   └── service/
    │   │       ├── ContentTypeRouter.java      # JSON/XML/plaintext router
    │   │       ├── LogForwardingService.java   # Forwards masked logs downstream
    │   │       ├── MaskingServiceConsumer.java # JMS consumer / Algorithm 1
    │   │       └── PIIDataService.java         # Core masking service
    │   └── resources/
    │       ├── application.yml                 # Application configuration
    │       ├── logback-spring.xml              # Example appender configuration
    │       └── masking-policy.yml              # Externalised masking policy
    └── test/
        └── java/com/company/pii/
            └── PiiMaskingFrameworkTest.java    # Unit tests
```

---

## Differences from Original PIIDataService

The original `PIIDataService` provided as the starting point had several issues
that have been corrected in this implementation:

| Issue | Original | This Implementation |
|---|---|---|
| Encryption mode | AES/ECB/PKCS5Padding (insecure: identical blocks → identical ciphertext) | AES-256-GCM (authenticated encryption, random IV) |
| Key size | SHA-1 + 16-byte truncation = AES-128 | SHA-256 = AES-256 as claimed in manuscript |
| Jackson version | org.codehaus.jackson 1.x (EOL) | com.fasterxml.jackson 2.x |
| Detection | Encryption only, no PII detection | Rule engine + NER hybrid pipeline |
| Transport | None | JMS + REST with back-pressure |
| Architecture | Inline/synchronous | Asynchronous, decoupled |
| XXE | Not protected | DocumentBuilderFactory XXE disabled |

---

## Citing This Work

If you use this framework in your research, please cite:

```
Somireddy, R. (2025). An Asynchronous Framework for Near-Real-Time Personally
Identifiable Information Detection and Masking in Distributed Logging Systems.
Submitted to Discover Computing, Springer Nature.
```

---

## License

Apache License 2.0 — see [LICENSE](LICENSE) for details.

---

## Contact

Ravikanth Somireddy  
Senior Distributed Systems Engineer, TEKsystems  
somireddy.ravikanth@gmail.com  
ORCID: 0009-0008-1971-3760
