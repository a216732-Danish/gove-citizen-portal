package com.gove.citizenportal;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.util.Map;
import java.util.regex.Pattern;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.ApplicationRunner;
import org.springframework.context.annotation.Bean;
import org.springframework.core.io.Resource;
import org.springframework.core.io.UrlResource;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpSession;

@RestController
public class CitizenController {

    private static final Path BASE_DOC_DIR = Paths.get("documents").toAbsolutePath().normalize();
    private static final Pattern SAFE_FILENAME = Pattern.compile("^[a-zA-Z0-9_-]+\\.(pdf|png|jpg)$");
    private static final Pattern VALID_NATIONAL_ID = Pattern.compile("^\\d{12,13}$");

    @Autowired
    private DataSource dataSource;

    @Autowired
    private PasswordEncoder passwordEncoder;

    @Autowired
    private LoggerService loggerService;

    // Runs AFTER schema.sql and data.sql finish so BCrypt hashes are never overwritten
    @Bean
    public ApplicationRunner seedSecureUsers() {
        return args -> {
            try (Connection conn = dataSource.getConnection();
                 PreparedStatement ps = conn.prepareStatement(
                         "MERGE INTO citizens (national_id, full_name, status, password, role) KEY(national_id) VALUES (?, ?, ?, ?, ?)")) {
                ps.setString(1, "990101105555");
                ps.setString(2, "Ahmad bin Razak");
                ps.setString(3, "VERIFIED");
                ps.setString(4, passwordEncoder.encode("password123"));
                ps.setString(5, "CITIZEN");
                ps.executeUpdate();

                ps.setString(1, "880512146678");
                ps.setString(2, "Siti Aminah");
                ps.setString(3, "VERIFIED");
                ps.setString(4, passwordEncoder.encode("admin2026"));
                ps.setString(5, "ADMIN");
                ps.executeUpdate();
            }
        };
    }

    // FLAW 5 & FLAW 4 (REMEDIATED): Over HTTPS (8443), verifies BCrypt password, rotates session ID, sets ROLE
    @PostMapping("/login")
    public ResponseEntity<Object> login(@RequestParam String nationalId,
                                        @RequestParam String password,
                                        HttpServletRequest request) {
        if (nationalId == null || !VALID_NATIONAL_ID.matcher(nationalId).matches()) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Invalid credentials"));
        }

        String sql = "SELECT password, role FROM citizens WHERE national_id = ?";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, nationalId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    String storedHash = rs.getString("password");
                    String role = rs.getString("role");
                    if (storedHash != null && passwordEncoder.matches(password, storedHash)) {
                        request.getSession(true);
                        request.changeSessionId(); // Prevents session fixation
                        HttpSession session = request.getSession();
                        session.setAttribute("NID", nationalId);
                        session.setAttribute("ROLE", role);
                        return ResponseEntity.ok(Map.of(
                                "message", "Login Successful",
                                "nationalId", nationalId,
                                "role", role
                        ));
                    }
                }
            }
        } catch (SQLException e) {
            loggerService.logSecurityEvent("LOGIN_DB_ERROR", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Authentication error"));
        }

        return ResponseEntity.status(HttpStatus.UNAUTHORIZED).body(Map.of("error", "Invalid credentials"));
    }

    // FLAW 3 (REMEDIATED): Input format whitelist + Parameterized PreparedStatement + server-side error logging
    @PostMapping("/verify/citizenstatus")
    public ResponseEntity<Object> verifyCitizenStatus(@RequestParam String nationalId) {
        if (nationalId == null || !VALID_NATIONAL_ID.matcher(nationalId).matches()) {
            return ResponseEntity.ok(Map.of("status", "UNVERIFIED"));
        }

        String sql = "SELECT status FROM citizens WHERE national_id = ?";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, nationalId);
            try (ResultSet rs = ps.executeQuery()) {
                if (rs.next()) {
                    return ResponseEntity.ok(Map.of("status", rs.getString("status")));
                }
            }
        } catch (SQLException e) {
            loggerService.logSecurityEvent("SQL_VERIFY_ERROR", e.getMessage());
        }
        return ResponseEntity.ok(Map.of("status", "UNVERIFIED"));
    }

    // FLAW 2 (REMEDIATED): Strict filename whitelist + path canonicalization + base directory containment
    @GetMapping("/download/document")
    public ResponseEntity<Resource> downloadDocument(@RequestParam("path") String requestedFile) throws IOException {
        if (requestedFile == null || !SAFE_FILENAME.matcher(requestedFile).matches()) {
            loggerService.logSecurityEvent("PATH_TRAVERSAL_BLOCKED", "Rejected filename: " + requestedFile);
            return ResponseEntity.badRequest().build();
        }

        Path resolvedPath = BASE_DOC_DIR.resolve(requestedFile).normalize();
        if (!resolvedPath.startsWith(BASE_DOC_DIR)) {
            loggerService.logSecurityEvent("PATH_TRAVERSAL_ESCAPE_BLOCKED", "Escaped base dir: " + requestedFile);
            return ResponseEntity.status(HttpStatus.FORBIDDEN).build();
        }

        if (!Files.exists(resolvedPath, LinkOption.NOFOLLOW_LINKS) || !Files.isRegularFile(resolvedPath)) {
            return ResponseEntity.notFound().build();
        }

        Resource resource = new UrlResource(resolvedPath.toUri());
        return ResponseEntity.ok()
                .contentType(MediaType.APPLICATION_OCTET_STREAM)
                .body(resource);
    }
}