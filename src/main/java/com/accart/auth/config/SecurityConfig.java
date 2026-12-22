package com.accart.auth.config;

import com.accart.auth.security.SecurityErrors;
import com.accart.auth.security.SessionAuthentication;
import jakarta.servlet.DispatcherType;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.server.ServerHttpResponse;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.util.matcher.OrRequestMatcher;
import org.springframework.util.Assert;
import org.springframework.web.cors.CorsConfiguration;
import org.springframework.web.cors.DefaultCorsProcessor;
import org.springframework.web.filter.CorsFilter;

import java.io.IOException;
import java.net.URI;
import java.util.List;

import static org.springframework.http.HttpMethod.GET;
import static org.springframework.http.HttpMethod.POST;
import static org.springframework.security.web.servlet.util.matcher.PathPatternRequestMatcher.pathPattern;

@Configuration(proxyBeanMethods = false)
class SecurityConfig {
    private static final String AUTH = "/api/v1/auth/";

    @Bean
    PasswordEncoder passwordEncoder(@Value("${accart.auth.password.bcrypt-strength}") int strength) {
        return new BCryptPasswordEncoder(strength);
    }

    @Bean
    SecurityFilterChain api(HttpSecurity http, SessionAuthentication sessions, SecurityErrors errors,
                            @Value("${accart.auth.cors.allowed-origins}") List<String> origins) {
        return http
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .requestCache(AbstractHttpConfigurer::disable)
                .logout(AbstractHttpConfigurer::disable)
                .csrf(AbstractHttpConfigurer::disable)
                .addFilter(corsFilter(origins, errors))
                .authorizeHttpRequests(auth -> auth
                        .dispatcherTypeMatchers(DispatcherType.ERROR).permitAll()
                        .requestMatchers(GET, "/actuator/health").permitAll()
                        .requestMatchers(POST, AUTH + "register", AUTH + "login", AUTH + "refresh", AUTH + "logout",
                                AUTH + "verify-email", AUTH + "resend-verification", AUTH + "password/forgot",
                                AUTH + "password/reset").permitAll()
                        .requestMatchers(GET, AUTH + "me").hasRole("USER")
                        .requestMatchers(POST, AUTH + "password/change").hasRole("USER")
                        .requestMatchers(GET, AUTH + "admin/stats").hasRole("ADMIN")
                        .anyRequest().denyAll())
                .exceptionHandling(handler -> handler.authenticationEntryPoint(errors).accessDeniedHandler(errors))
                .oauth2ResourceServer(oauth -> oauth
                        .authenticationEntryPoint(errors)
                        .accessDeniedHandler(errors)
                        .jwt(jwt -> jwt.jwtAuthenticationConverter(sessions::authenticate)))
                .build();
    }

    CorsFilter corsFilter(List<String> origins, SecurityErrors errors) {
        Assert.notEmpty(origins, "At least one allowed origin is required");
        for (String origin : origins) {
            URI uri = URI.create(origin);
            Assert.isTrue(uri.getHost() != null && ("https".equals(uri.getScheme()) || "http".equals(uri.getScheme()))
                            && uri.getUserInfo() == null && uri.getPath().isEmpty()
                            && uri.getQuery() == null && uri.getFragment() == null,
                    "CORS origins must be explicit HTTP(S) origins without paths");
        }
        var config = new CorsConfiguration();
        config.setAllowedOrigins(origins);
        config.setAllowedMethods(List.of("GET", "POST"));
        config.setAllowedHeaders(List.of(HttpHeaders.AUTHORIZATION, HttpHeaders.CONTENT_TYPE));
        config.setExposedHeaders(List.of(HttpHeaders.RETRY_AFTER));
        config.setAllowCredentials(true);
        var filter = new CorsFilter(request -> config);
        var cookieEndpoints = new OrRequestMatcher(pathPattern(POST, AUTH + "refresh"), pathPattern(POST, AUTH + "logout"));
        filter.setCorsProcessor(new DefaultCorsProcessor() {
            @Override
            public boolean processRequest(CorsConfiguration policy, HttpServletRequest request,
                                          HttpServletResponse response) throws IOException {
                // Browser cookies are ambient credentials. Require a trusted Origin even on same-origin requests.
                if ((cookieEndpoints.matches(request) && config.checkOrigin(request.getHeader(HttpHeaders.ORIGIN)) == null)
                        || !super.processRequest(policy, request, response)) {
                    errors.forbidden(request, response);
                    return false;
                }
                return true;
            }

            @Override
            protected void rejectRequest(ServerHttpResponse response) {
                // Leave the body to the API error writer.
                response.setStatusCode(HttpStatus.FORBIDDEN);
            }
        });
        return filter;
    }
}
