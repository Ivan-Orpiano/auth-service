package com.accart.auth.dto.request;

import com.accart.auth.validation.StrongPassword;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ResetPasswordRequest(
        @NotBlank @Size(max = 512) String token,
        @NotBlank @StrongPassword String newPassword
) {
    @Override
    public String toString() {
        return "ResetPasswordRequest[REDACTED]";
    }
}