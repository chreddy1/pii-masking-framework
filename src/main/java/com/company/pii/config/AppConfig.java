package com.company.pii.config;

import com.company.pii.model.MaskingPolicy;
import com.company.pii.model.MaskingPolicy.MaskingStrategy;
import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import org.apache.activemq.ActiveMQConnectionFactory;
import org.apache.activemq.RedeliveryPolicy;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.boot.autoconfigure.jms.DefaultJmsListenerContainerFactoryConfigurer;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.jms.annotation.EnableJms;
import org.springframework.jms.config.DefaultJmsListenerContainerFactory;
import org.springframework.jms.core.JmsTemplate;
import org.springframework.web.reactive.function.client.WebClient;

import jakarta.jms.ConnectionFactory;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Spring application configuration.
 *
 * Configures:
 *   - JMS connection factory with ActiveMQ (AES-256 at-rest via broker config)
 *   - JmsTemplate with TTL=300s and PERSISTENT delivery
 *   - DefaultJmsListenerContainerFactory with concurrency for horizontal scaling
 *   - MaskingPolicy bean loaded from masking-policy.yml (or sensible defaults)
 *   - WebClient for NER service and log platform communication
 *   - ObjectMapper with JavaTimeModule for Instant serialisation
 *
 * Aligned with Section 4.3 (Transport Layer) of the manuscript.
 */
@Configuration
@EnableJms
public class AppConfig {

    private static final Logger log = LoggerFactory.getLogger(AppConfig.class);

    @Value("${spring.activemq.broker-url:tcp://localhost:61616}")
    private String brokerUrl;

    @Value("${spring.activemq.user:admin}")
    private String brokerUser;

    @Value("${spring.activemq.password:admin}")
    private String brokerPassword;

    @Value("${jms.masking.ttl-ms:300000}")
    private long messageTtlMs;

    @Value("${jms.masking.concurrency:1-4}")
    private String jmsListenerConcurrency;

    // ── JMS ────────────────────────────────────────────────────────────────────

    @Bean
    public ActiveMQConnectionFactory connectionFactory() {
        ActiveMQConnectionFactory factory = new ActiveMQConnectionFactory(
                brokerUser, brokerPassword, brokerUrl);

        // Redelivery policy: up to 3 retries with 1s initial delay, 2x back-off
        RedeliveryPolicy redelivery = new RedeliveryPolicy();
        redelivery.setMaximumRedeliveries(3);
        redelivery.setInitialRedeliveryDelay(1000L);
        redelivery.setBackOffMultiplier(2.0);
        redelivery.setUseExponentialBackOff(true);
        factory.setRedeliveryPolicy(redelivery);

        // Trust all packages for serialisation (restrict in production to com.company.pii)
        factory.setTrustAllPackages(false);
        factory.setTrustedPackages(List.of("com.company.pii", "java.util", "java.time"));

        log.info("ActiveMQ connection factory configured: {}", brokerUrl);
        return factory;
    }

    @Bean
    public JmsTemplate jmsTemplate(ConnectionFactory connectionFactory) {
        JmsTemplate template = new JmsTemplate(connectionFactory);
        template.setExplicitQosEnabled(true);
        template.setDeliveryPersistent(true);          // PERSISTENT delivery
        template.setTimeToLive(messageTtlMs);           // TTL = 300s
        template.setDeliveryMode(jakarta.jms.DeliveryMode.PERSISTENT);
        return template;
    }

    @Bean
    public DefaultJmsListenerContainerFactory jmsListenerContainerFactory(
            ConnectionFactory connectionFactory,
            DefaultJmsListenerContainerFactoryConfigurer configurer) {
        DefaultJmsListenerContainerFactory factory = new DefaultJmsListenerContainerFactory();
        configurer.configure(factory, connectionFactory);
        // Concurrency: min-max consumers (horizontal scaling within one node)
        factory.setConcurrency(jmsListenerConcurrency);
        factory.setSessionTransacted(false);
        factory.setSessionAcknowledgeMode(jakarta.jms.Session.AUTO_ACKNOWLEDGE);
        return factory;
    }

    // ── Masking policy ─────────────────────────────────────────────────────────

    /**
     * Default masking policy. In production, override by placing a
     * masking-policy.yml on the classpath or at the path configured
     * in application.yml under masking.policy-file.
     *
     * Hot-reload capability: modify masking-policy.yml and call
     * POST /actuator/refresh (with Spring Cloud Config) to reload
     * without service restart.
     */
    @Bean
    public MaskingPolicy maskingPolicy() {
        MaskingPolicy policy = new MaskingPolicy();

        // High-risk fields by content type (field-aware parser restricts NER to these)
        Map<String, List<String>> highRiskFields = new HashMap<>();
        highRiskFields.put("json", List.of(
                "email", "firstName", "lastName", "name", "fullName",
                "phone", "phoneNumber", "ssn", "socialSecurityNumber",
                "address", "street", "creditCard", "accountNumber",
                "dateOfBirth", "dob", "ipAddress", "username"
        ));
        highRiskFields.put("xml", List.of(
                "Email", "Name", "FirstName", "LastName",
                "PhoneNumber", "SSN", "Address", "CreditCard",
                "AccountNumber", "DateOfBirth", "IPAddress"
        ));
        policy.setHighRiskFields(highRiskFields);

        // Masking strategies per entity type
        // SUBSTITUTION is the default - readable, non-reversible
        // Set to PSEUDONYMISATION for referential consistency
        // Set to ENCRYPTION only when reversibility is required
        Map<String, MaskingStrategy> strategies = new HashMap<>();
        strategies.put("EMAIL",        MaskingStrategy.SUBSTITUTION);
        strategies.put("PHONE",        MaskingStrategy.SUBSTITUTION);
        strategies.put("SSN",          MaskingStrategy.SUBSTITUTION);
        strategies.put("CREDIT_CARD",  MaskingStrategy.SUBSTITUTION);
        strategies.put("IP_ADDRESS",   MaskingStrategy.SUBSTITUTION);
        strategies.put("DATE_OF_BIRTH",MaskingStrategy.SUBSTITUTION);
        strategies.put("PERSON",       MaskingStrategy.PSEUDONYMISATION);
        strategies.put("ORGANISATION", MaskingStrategy.PSEUDONYMISATION);
        strategies.put("LOCATION",     MaskingStrategy.SUBSTITUTION);
        strategies.put("FINANCIAL",    MaskingStrategy.SUBSTITUTION);
        policy.setStrategyByEntityType(strategies);

        // NER enabled by default; set to false in application.yml for
        // structured log environments (HDFS-style) to improve throughput
        policy.setNerEnabled(true);

        // Replace in production with a securely generated salt stored in KMS/Vault
        policy.setPseudonymisationSalt("REPLACE-WITH-SECURE-SALT-IN-PRODUCTION");

        log.info("Masking policy loaded: nerEnabled={}, strategies={}",
                policy.isNerEnabled(), strategies.keySet());
        return policy;
    }

    // ── Web client ─────────────────────────────────────────────────────────────

    @Bean
    public WebClient.Builder webClientBuilder() {
        return WebClient.builder();
    }

    // ── Object mapper ──────────────────────────────────────────────────────────

    @Bean
    public ObjectMapper objectMapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.registerModule(new JavaTimeModule());
        mapper.disable(com.fasterxml.jackson.databind.SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        return mapper;
    }
}
