package com.gove.citizenportal;

import java.io.IOException;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.Map;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.core.io.Resource;
import org.springframework.core.io.UrlResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpSession;

@RestController
public class CitizenController {

    @Autowired
    private DataSource dataSource;

    // FLAW 5 (VULNERABLE): Plaintext HTTP login endpoint (no TLS enforcement)
    // Stores nationalId & role in HttpSession so Flaw 4 privilege escalation can be demonstrated
    @PostMapping("/login")
    public ResponseEntity<Object> login(@RequestParam String nationalId,
                                        @RequestParam String password,
                                        HttpSession session) {
        String sql = "SELECT national_id, role FROM citizens WHERE national_id = ? AND password = ?";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, nationalId);
            ps.setString(2, password);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String role = rs.getString("role");
                    session.setAttribute("nationalId", nationalId);
                    session.setAttribute("role", role);
                    return ResponseEntity.ok(Map.of(
                            "message", "Login Successful",
                            "nationalId", nationalId,
                            "role", role
                    ));
                }
            }
        } catch (SQLException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Database error"));
        }
        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Invalid credentials"));
    }

    // FLAW 3 (VULNERABLE): Blind SQL Injection (dynamic string concatenation + suppressed errors)
    @PostMapping("/verify/citizenstatus")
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

    // FLAW 2 (VULNERABLE): User path concatenated directly with no canonicalization
    @GetMapping("/download/document")
    public ResponseEntity<Resource> downloadDocument(@RequestParam("path") String requestedFile) throws IOException {
        Path file = Paths.get("documents/" + requestedFile);
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(new UrlResource(file.toUri()));
    }
}