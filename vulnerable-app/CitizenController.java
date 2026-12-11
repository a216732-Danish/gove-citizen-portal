package com.gove.citizenportal;

import java.sql.Connection;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

@RestController
public class CitizenController {

    @Autowired
    private DataSource dataSource;

    // FLAW 5: Plaintext HTTP login endpoint (no TLS enforcement)
    @PostMapping("/login")
    public ResponseEntity<Object> login(@RequestParam String nationalId,
                                        @RequestParam String password) {
        return ResponseEntity.ok(Map.of(
            "message", "Authenticated over plaintext HTTP",
            "nationalId", nationalId
        ));
    }

    // FLAW 3: Blind SQL Injection (dynamic string concatenation + suppressed errors)
    @PostMapping("/verify/citizen-status")
    public ResponseEntity<Object> verifyCitizenStatus(@RequestParam String nationalId) {
        String sql = "SELECT status FROM citizens WHERE national_id = '" + nationalId + "'";
        try (Connection conn = dataSource.getConnection();
             Statement stmt = conn.createStatement();
             ResultSet rs = stmt.executeQuery(sql)) {

            if (rs.next()) {
                return ResponseEntity.ok(Map.of("status", rs.getString("status")));
            }
        } catch (SQLException e) {
            // Errors suppressed to simulate Blind SQLi behavior
        }
        return ResponseEntity.ok(Map.of("status", "UNVERIFIED"));
    }
}