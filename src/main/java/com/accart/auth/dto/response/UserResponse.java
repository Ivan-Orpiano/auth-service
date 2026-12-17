package com.accart.auth.dto.response;

import java.time.Instant;
import java.util.UUID;

public record UserResponse(
        UUID id,
        String email,
        boolean emailVerified,
        String fullName,
        String phone,
        String avatarUrl,
        String locale,
        String timezone,
        Instant lastLoginAt,
        Instant createdAt
) {
}