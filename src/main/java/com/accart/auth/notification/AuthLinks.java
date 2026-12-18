package com.accart.auth.notification;

import com.accart.auth.config.AuthProperties;
import org.springframework.stereotype.Component;
import org.springframework.web.util.UriComponentsBuilder;

@Component
public class AuthLinks {

    private final String baseUrl;

    public AuthLinks(AuthProperties properties) {
        String url = properties.frontend().baseUrl().trim();
        this.baseUrl = url.endsWith("/") ? url.substring(0, url.length() - 1) : url;
    }

    public String verifyEmail(String token) {
        return build("/verify-email", token);
    }

    public String resetPassword(String token) {
        return build("/reset-password", token);
    }

    private String build(String path, String token) {
        // Tokens are Base64url, so they need no escaping.
        return UriComponentsBuilder.fromUriString(baseUrl)
                .path(path)
                .queryParam("token", token)
                .build()
                .toUriString();
    }
}