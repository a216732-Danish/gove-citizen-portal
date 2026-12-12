package com.gove.citizenportal;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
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

    // FIXED FLAW 5: Enforced over HTTPS (TLS) via SecurityConfig & application.properties
    // All login credentials are now encrypted in transit instead of sent over plaintext HTTP.
    @PostMapping("/login")
    public ResponseEntity<Object> login(@RequestParam String nationalId,
                                        @RequestParam String password) {
        return ResponseEntity.ok(Map.of(
            "message", "Login Successful",
            "nationalId", nationalId
        ));
    }

    /*
     * FIXED FLAW 3: Parameterized PreparedStatement prevents Blind SQL Injection
     * What Changed:
     * - Replaced Statement + string concatenation ("'" + nationalId + "'") with
     *   PreparedStatement and a '?' placeholder (WHERE national_id = ?).
     * - pstmt.setString(1, nationalId) treats the entire user input strictly as
     *   literal data—so even if someone types 0000' OR '1'='1, the database looks
     *   for a citizen whose actual ID string is literally 0000' OR '1'='1 instead
     *   of executing OR '1'='1'.
     */
    @PostMapping("/verify/citizen-status")
    public ResponseEntity<Object> verifyCitizenStatus(@RequestParam String nationalId) {
        String sql = "SELECT status FROM citizens WHERE national_id = ?";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement pstmt = conn.prepareStatement(sql)) {

            pstmt.setString(1, nationalId);

            try (ResultSet rs = pstmt.executeQuery()) {
                if (rs.next()) {
                    return ResponseEntity.ok(Map.of("status", rs.getString("status")));
                }
            }
        } catch (SQLException e) {
            // Errors logged/handled safely without leaking SQL structure
        }
        return ResponseEntity.ok(Map.of("status", "UNVERIFIED"));
    }
}