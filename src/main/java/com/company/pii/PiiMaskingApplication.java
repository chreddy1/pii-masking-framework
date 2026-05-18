package com.company.pii;

import org.springframework.boot.SpringApplication;
import org.springframework.boot.autoconfigure.SpringBootApplication;
import org.springframework.jms.annotation.EnableJms;
import org.springframework.scheduling.annotation.EnableAsync;

/**
 * PII Masking Framework - Main Application
 *
 * Implements the asynchronous PII detection and masking framework described in:
 * "An Asynchronous Framework for Near-Real-Time PII Detection and Masking
 *  in Distributed Logging Systems" - Ravikanth Somireddy
 *
 * Architecture:
 *   Application Tier  -> JMS Queue / REST Endpoint (Transport Tier)
 *                     -> PII Masking Service (Masking Tier)
 *                     -> Logging Platform (Logging Tier)
 */
@SpringBootApplication
@EnableJms
@EnableAsync
public class PiiMaskingApplication {

    public static void main(String[] args) {
        SpringApplication.run(PiiMaskingApplication.class, args);
    }
}
