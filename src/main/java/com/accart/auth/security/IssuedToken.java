package com.accart.auth.security;

public record IssuedToken(String value, byte[] hash) {

    @Override
    public String toString() {
        return "IssuedToken[REDACTED]";
    }
}