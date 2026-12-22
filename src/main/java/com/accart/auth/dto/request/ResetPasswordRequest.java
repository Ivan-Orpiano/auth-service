package com.accart.auth.dto.request;

import com.accart.auth.validation.Password;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record ResetPasswordRequest(
        @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{43}") String token,
        @Password String newPassword) {
    @Override
    public String toString() { return "ResetPasswordRequest[redacted]"; }
}
