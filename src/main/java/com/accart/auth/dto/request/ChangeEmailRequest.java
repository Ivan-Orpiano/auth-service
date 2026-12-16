package com.accart.auth.dto.request;

import com.accart.auth.util.EmailNormalizer;
import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record ChangeEmailRequest(
        @NotBlank @Email @Size(max = 255) String newEmail,
        @NotBlank @Size(max = 128) String currentPassword
) {
    public ChangeEmailRequest {
        newEmail = EmailNormalizer.normalize(newEmail);
    }

    @Override
    public String toString() {
        return "ChangeEmailRequest[REDACTED]";
    }
}