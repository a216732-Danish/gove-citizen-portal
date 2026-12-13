package com.gove.citizenportal;

import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.SQLException;
import java.util.Map;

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

    @Autowired
    private DataSource dataSource;

    // FLAW 4 (VULNERABLE): Checks that user is logged in, but FAILS to re-verify session role == ADMIN
    @PostMapping("/admin/dashboard/users/role-update")
    public ResponseEntity<Object> updateUserRole(@RequestParam String targetNationalId,
                                                 @RequestParam String newRole,
                                                 HttpSession session) {
        String currentUserId = (String) session.getAttribute("nationalId");
        if (currentUserId == null) {
            return ResponseEntity.status(HttpStatus.UNAUTHORIZED)
                    .body(Map.of("error", "Not logged in — login as a CITIZEN first"));
        }

        String sql = "UPDATE citizens SET role = ? WHERE national_id = ?";
        try (Connection conn = dataSource.getConnection();
             PreparedStatement ps = conn.prepareStatement(sql)) {
            ps.setString(1, newRole);
            ps.setString(2, targetNationalId);
            int updated = ps.executeUpdate();
            if (updated > 0) {
                session.setAttribute("role", newRole);
                return ResponseEntity.ok(Map.of(
                        "message", "Role updated (Privilege Escalation Succeeded!)",
                        "updatedBy", currentUserId,
                        "targetNationalId", targetNationalId,
                        "newRole", newRole
                ));
            }
        } catch (SQLException e) {
            return ResponseEntity.status(HttpStatus.INTERNAL_SERVER_ERROR).body(Map.of("error", "Update failed"));
        }
        return ResponseEntity.status(HttpStatus.NOT_FOUND).body(Map.of("error", "Citizen not found"));
    }
}