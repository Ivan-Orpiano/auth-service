package com.accart.auth.dto.response;

import java.time.Instant;
import java.util.List;

public record UserResponse(String email, String fullName, boolean emailVerified, List<String> roles,
                           Instant lastLoginAt) {}
