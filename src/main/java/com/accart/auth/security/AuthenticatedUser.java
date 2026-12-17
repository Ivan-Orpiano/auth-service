package com.accart.auth.security;

import com.accart.auth.security.jwt.JwtClaims;
import org.springframework.security.oauth2.jwt.Jwt;

import java.util.UUID;

public record AuthenticatedUser(UUID userId, UUID sessionId) {

    public static AuthenticatedUser from(Jwt jwt) {
        return new AuthenticatedUser(
                UUID.fromString(jwt.getSubject()),
                UUID.fromString(jwt.getClaimAsString(JwtClaims.SESSION_ID)));
    }
}