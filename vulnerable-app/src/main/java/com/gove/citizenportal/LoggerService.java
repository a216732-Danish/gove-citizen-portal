package com.gove.citizenportal;

import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Service;

@Service
public class LoggerService {

    private static final Logger logger = LoggerFactory.getLogger(LoggerService.class);

    // FLAW 6 (VULNERABLE): Raw PII and unsanitized input written directly to logs/app.log
    public void logTaxSubmission(String nationalId, String declaredIncome, String status) {
        logger.info("Tax filing processed | NationalID={} | Income={} | Status={}",
                nationalId, declaredIncome, status);
    }
}