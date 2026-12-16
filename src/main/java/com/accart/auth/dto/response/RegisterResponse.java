package com.accart.auth.dto.response;

public record RegisterResponse(
        UserResponse user,
        String message
){}