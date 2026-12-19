package com.accart.auth.dto.request;

import jakarta.validation.constraints.Email;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Size;

public record EmailRequest(
        @NotBlank @Email @Size(max = 255) String email) {
    public EmailRequest {
        email = Emails.normalize(email);
    }

    @Override
    public String toString() { return "EmailRequest[redacted]"; }
}
