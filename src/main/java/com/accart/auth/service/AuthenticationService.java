package com.accart.auth.service;

import com.accart.auth.dto.request.LoginRequest;
import com.accart.auth.dto.response.TokenResponse;
import com.accart.auth.dto.response.UserResponse;

import java.util.UUID;

public interface AuthenticationService {
    record Client(String ip, String userAgent) {}

    record Grant(TokenResponse access, String refreshToken, long refreshSeconds) {
        @Override
        public String toString() { return "Grant[redacted]"; }
    }

    Grant login(LoginRequest request, Client client);
    Grant refresh(String token, Client client);
    void logout(String token);
    UserResponse me(UUID userId);
    long userCount();
}
