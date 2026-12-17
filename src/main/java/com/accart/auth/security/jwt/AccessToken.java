package com.accart.auth.security.jwt;

public record AccessToken(String value, long expiresInSeconds) {

    @Override
    public String toString() {
        return "AccessToken[REDACTED]";
    }
}