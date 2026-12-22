package com.accart.auth.dto.request;

import com.accart.auth.validation.Password;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record LoginRequest(
        @NotBlank @Email @Size(max = 255) String email,
        @Password(existing = true, message = "Invalid password length") String password) {
    public LoginRequest {
        email = Emails.normalize(email);
    }

    @Override
    public String toString() { return "LoginRequest[redacted]"; }
}
