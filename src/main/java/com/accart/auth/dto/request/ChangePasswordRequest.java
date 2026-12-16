package com.accart.auth.dto.request;

import com.accart.auth.validation.StrongPassword;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ChangePasswordRequest(
        @NotBlank @Size(max = 128) String currentPassword,
        @NotBlank @StrongPassword String newPassword
) {
    @Override
    public String toString() {
        return "ChangePasswordRequest[REDACTED]";
    }
}