package com.gove.citizenportal;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Map;
import java.util.Set;

import javax.sql.DataSource;

import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

import jakarta.servlet.http.HttpSession;

@RestController
public class AdminRoleController {

    private static final Set<String> ALLOWED_ROLES = Set.of("CITIZEN", "ADMIN");

    @Autowired
    private DataSource dataSource;

    @Autowired
    private LoggerService loggerService;

    // FLAW 4 (REMEDIATED): Complete Mediation — re-verifies server-side session ROLE == ADMIN
    @PostMapping("/admin/dashboard/users/role-update")
    public ResponseEntity<Object> updateUserRole(@RequestParam String targetNationalId,
                                                 @RequestParam String newRole,
                                                 HttpSession session) {
        String currentUserId = (String) session.getAttribute("NID");
        String currentRole = (String) session.getAttribute("ROLE");

        if (currentUserId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Authentication required"));
        }

        if (!"ADMIN".equals(currentRole)) {
            loggerService.logSecurityEvent("PRIVILEGE_ESCALATION_BLOCKED",
                    "ActorID=" + currentUserId + " Role=" + currentRole + " Target=" + targetNationalId);
            return ResponseEntity.status(HttpStatus.FORBIDDEN)
                    .body(Map.of("error", "Access Denied: ADMIN privileges required"));
        }

        if (!ALLOWED_ROLES.contains(newRole)) {
            return ResponseEntity.badRequest().body(Map.of("error", "Invalid role"));
        }

        String sql = "UPDATE citizens SET role = ? WHERE national_id = ?";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, newRole);
            ps.setString(2, targetNationalId);
            int updated = ps.executeUpdate();
            if (updated > 0) {
                loggerService.logSecurityEvent("ADMIN_ROLE_UPDATED",
                        "AdminID=" + currentUserId + " TargetID=" + targetNationalId + " NewRole=" + newRole);
                return ResponseEntity.ok(Map.of(
                        "message", "Role updated securely by ADMIN",
                        "updatedBy", currentUserId,
                        "targetNationalId", targetNationalId,
                        "newRole", newRole
                ));
            }
        } catch (SQLException e) {
            loggerService.logSecurityEvent("ROLE_UPDATE_DB_ERROR", e.getMessage());
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Update failed"));
        }
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Citizen not found"));
    }
}