package com.gove.citizenportal;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.web.SecurityFilterChain;

@Configuration
@EnableWebSecurity
public class SecurityConfig {

    /*
     * FIXED FLAW 5: Enforce Encrypted HTTPS & HSTS (Spring Security 7+)
     * What Changed:
     * - Replaced unencrypted HTTP access with .redirectToHttps(Customizer.withDefaults()),
     *   which is the Spring Security 7 replacement for the removed requiresChannel() API.
     * - Added HTTP Strict Transport Security (HSTS) headers so browsers enforce HTTPS
     *   for 1 year (31536000 seconds) and block plaintext HTTP downgrade attacks.
     */
    @Bean
    public SecurityFilterChain securityFilterChain(HttpSecurity http) throws Exception {
        http
            .csrf(csrf -> csrf.disable())
            .redirectToHttps(Customizer.withDefaults())
            .headers(headers -> headers
                .httpStrictTransportSecurity(hsts -> hsts
                    .includeSubDomains(true)
                    .maxAgeInSeconds(31536000)
                )
            )
            .authorizeHttpRequests(auth -> auth
                .anyRequest().permitAll()
            );
        return http.build();
    }
}