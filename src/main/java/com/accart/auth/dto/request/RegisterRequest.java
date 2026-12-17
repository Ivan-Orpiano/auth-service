package com.accart.auth.dto.request;

import com.accart.auth.util.EmailNormalizer;
import com.accart.auth.validation.StrongPassword;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record RegisterRequest(
        @NotBlank @Size(max = 160) String fullName,
        @NotBlank @Email @Size(max = 255) String email,
        @NotBlank @StrongPassword String password,
        @Pattern(regexp = "^\\+[1-9]\\d{1,14}$",
                message = "Phone must be in E.164 format, e.g. +639171234567") String phone
) {
    public RegisterRequest {
        fullName = fullName == null ? null : fullName.trim();
        email = EmailNormalizer.normalize(email);
        phone = (phone == null || phone.isBlank()) ? null : phone.trim();
    }

    @Override
    public String toString() {
        return "RegisterRequest[REDACTED]";
    }
}