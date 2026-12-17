package com.accart.auth.service;

public record ClientContext(String ipAddress, String userAgent) {

    public static ClientContext unknown() {
        return new ClientContext(null, null);
    }
}