package com.gove.citizenportal;

import java.io.StringReader;
import java.util.Map;

import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;

@RestController
public class TaxXmlController {

    @Autowired
    private LoggerService loggerService;

    @PostMapping("/api/citizen/tax/xmlupload")
    public ResponseEntity<?> uploadTaxXml(@RequestBody String xmlPayload) {
        try {
            // FLAW 1 (VULNERABLE): Default parser allows external DTDs and XXE file disclosure
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            DocumentBuilder db = dbf.newDocumentBuilder();
            Document doc = db.parse(new InputSource(new StringReader(xmlPayload)));

            String citizenName = doc.getElementsByTagName("name").item(0).getTextContent();
            String nationalId = doc.getElementsByTagName("nationalId").getLength() > 0
                    ? doc.getElementsByTagName("nationalId").item(0).getTextContent() : "UNKNOWN";
            String income = doc.getElementsByTagName("income").getLength() > 0
                    ? doc.getElementsByTagName("income").item(0).getTextContent() : "0";

            // FLAW 6 (VULNERABLE): Writes plaintext National ID & income to logs/app.log
            loggerService.logTaxSubmission(nationalId, income, "Tax XML Processed");

            return ResponseEntity.ok(Map.of(
                    "status", "Tax XML Processed",
                    "extractedName", citizenName
            ));
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of(
                    "error", e.getMessage() != null ? e.getMessage() : "XML parsing error"
            ));
        }
    }
}