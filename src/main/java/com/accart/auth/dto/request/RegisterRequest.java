package com.accart.auth.dto.request;

import com.accart.auth.validation.Password;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record RegisterRequest(
        @NotBlank @Email @Size(max = 255) String email,
        @Password String password,
        @NotBlank @Size(max = 160) String fullName,
        @Pattern(regexp = "[+][1-9][0-9]{1,14}") String phone) {
    public RegisterRequest {
        email = Emails.normalize(email);
    }

    @Override
    public String toString() { return "RegisterRequest[redacted]"; }
}
