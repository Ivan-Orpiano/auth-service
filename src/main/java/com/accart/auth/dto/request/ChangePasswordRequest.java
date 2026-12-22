package com.accart.auth.dto.request;

import com.accart.auth.validation.Password;

public record ChangePasswordRequest(
        @Password(existing = true, message = "Invalid password length") String currentPassword,
        @Password String newPassword) {
    @Override
    public String toString() { return "ChangePasswordRequest[redacted]"; }
}
