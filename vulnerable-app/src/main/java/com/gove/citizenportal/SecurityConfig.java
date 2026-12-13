package com.gove.citizenportal;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            // FLAW 5 (VULNERABLE): Plaintext HTTP allowed, no HTTPS redirect or HSTS
            .csrf(csrf -> csrf.disable())
            .headers(headers -> headers.frameOptions(frame -> frame.disable()))
            .authorizeHttpRequests(auth -> auth
                .requestMatchers(
                    "/",
                    "/index.html",
                    "/login",
                    "/verify/citizenstatus",
                    "/api/citizen/tax/xmlupload",
                    "/download/document",
                    "/admin/dashboard/users/role-update",
                    "/h2-console/**"
                ).permitAll()
                .anyRequest().permitAll()
            );

        return http.build();
    }
}