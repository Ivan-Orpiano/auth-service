package com.accart.auth.dto.request;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record VerifyEmailRequest(
        @NotBlank @Size(max = 512) String token
) {
    @Override
    public String toString() {
        return "VerifyEmailRequest[REDACTED]";
    }
}