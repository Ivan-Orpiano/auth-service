package com.accart.auth.dto.request;

import com.accart.auth.validation.Password;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;

public record VerifyEmailRequest(
        @NotBlank @Pattern(regexp = "[A-Za-z0-9_-]{43}") String token,
        @Password(existing = true, message = "Invalid password length") String password) {
    @Override
    public String toString() { return "VerifyEmailRequest[redacted]"; }
}
