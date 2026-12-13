package com.gove.citizenportal;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class LoggerService {

    private static final Logger logger = LoggerFactory.getLogger(LoggerService.class);

    // FLAW 6 (REMEDIATED): Masks National ID, redacts income, and strips CRLF log injection characters
    public void logTaxSubmission(String nationalId, String declaredIncome, String status) {
        String maskedId = maskNationalId(nationalId);
        String safeStatus = sanitizeLog(status);
        logger.info("Tax filing processed | MaskedNationalID={} | Income=[REDACTED] | Status={}",
                maskedId, safeStatus);
    }

    public void logSecurityEvent(String event, String details) {
        logger.warn("SECURITY_EVENT | Type={} | Details={}", sanitizeLog(event), sanitizeLog(details));
    }

    private String maskNationalId(String id) {
        if (id == null || id.length() < 4) {
            return "****";
        }
        String clean = sanitizeLog(id);
        return "*".repeat(clean.length() - 4) + clean.substring(clean.length() - 4);
    }

    private String sanitizeLog(String input) {
        if (input == null) return "";
        return input.replaceAll("[\\r\\n\\t]", "_");
    }
}