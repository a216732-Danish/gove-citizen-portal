package com.gove.citizenportal;

import java.io.StringReader;
import java.util.Map;

import javax.xml.XMLConstants;
import javax.xml.parsers.DocumentBuilder;
import javax.xml.parsers.DocumentBuilderFactory;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RestController;
import org.w3c.dom.Document;
import org.xml.sax.InputSource;
import org.xml.sax.SAXParseException;

@RestController
public class TaxXmlController {

    @Autowired
    private LoggerService loggerService;

    @PostMapping("/api/citizen/tax/xmlupload")
    public ResponseEntity<?> uploadTaxXml(@RequestBody String xmlPayload) {
        try {
            // FLAW 1 (REMEDIATED): Disallow DOCTYPE declarations and external entities
            DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();
            dbf.setFeature("http://apache.org/xml/features/disallow-doctype-decl", true);
            dbf.setFeature("http://xml.org/sax/features/external-general-entities", false);
            dbf.setFeature("http://xml.org/sax/features/external-parameter-entities", false);
            dbf.setFeature("http://apache.org/xml/features/nonvalidating/load-external-dtd", false);
            dbf.setXIncludeAware(false);
            dbf.setExpandEntityReferences(false);
            dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_DTD, "");
            dbf.setAttribute(XMLConstants.ACCESS_EXTERNAL_SCHEMA, "");

            DocumentBuilder db = dbf.newDocumentBuilder();
            Document doc = db.parse(new InputSource(new StringReader(xmlPayload)));

            String citizenName = doc.getElementsByTagName("name").item(0).getTextContent();
            String nationalId = doc.getElementsByTagName("nationalId").getLength() > 0
                    ? doc.getElementsByTagName("nationalId").item(0).getTextContent() : "UNKNOWN";
            String income = doc.getElementsByTagName("income").getLength() > 0
                    ? doc.getElementsByTagName("income").item(0).getTextContent() : "0";

            // FLAW 6 (REMEDIATED): Calls LoggerService which masks National ID & redacts income
            loggerService.logTaxSubmission(nationalId, income, "Tax XML Processed");

            return ResponseEntity.ok(Map.of(
                    "status", "Tax XML Processed",
                    "extractedName", citizenName
            ));
        } catch (SAXParseException e) {
            if (e.getMessage() != null && e.getMessage().contains("DOCTYPE")) {
                loggerService.logSecurityEvent("XXE_ATTEMPT_BLOCKED", "DOCTYPE declaration rejected");
                return ResponseEntity.badRequest().body(Map.of("error", "Blocked: DOCTYPE / XXE not allowed"));
            }
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid XML syntax"));
        } catch (Exception e) {
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid XML payload"));
        }
    }
}