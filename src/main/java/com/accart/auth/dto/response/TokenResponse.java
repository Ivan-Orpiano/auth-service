package com.accart.auth.dto.response;

import java.time.Instant;

public record TokenResponse(
        String accessToken,
        String tokenType,
        long expiresIn,               // access token lifetime, in seconds
        String refreshToken,
        Instant refreshTokenExpiresAt // mirrors UserSession.expiresAt
) {
    public static TokenResponse bearer(String accessToken, long expiresInSeconds,
                                       String refreshToken, Instant refreshTokenExpiresAt) {
        return new TokenResponse(accessToken, "Bearer", expiresInSeconds,
                refreshToken, refreshTokenExpiresAt);
    }

    @Override
    public String toString() {
        return "TokenResponse[REDACTED]";
    }
}