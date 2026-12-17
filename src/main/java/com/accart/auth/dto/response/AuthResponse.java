package com.accart.auth.dto.response;

public record AuthResponse(
        TokenResponse tokens,
        UserResponse user
) {
}