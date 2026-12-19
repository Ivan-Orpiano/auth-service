package com.accart.auth.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import java.nio.charset.StandardCharsets;
import java.util.Locale;
import java.util.Set;

public class PasswordValidator implements ConstraintValidator<Password, String> {
    private static final Set<String> COMMON = Set.of("password", "password1", "password123", "12345678",
            "123456789", "1234567890", "qwerty123", "iloveyou", "letmein123", "admin123", "qwertyuiop");
    private boolean existing;

    @Override
    public void initialize(Password constraint) {
        existing = constraint.existing();
    }

    @Override
    public boolean isValid(String value, ConstraintValidatorContext context) {
        if (value == null || value.isBlank() || value.length() > 72
                || value.getBytes(StandardCharsets.UTF_8).length > 72 || value.indexOf('\0') >= 0) {
            return false;
        }
        return existing || (value.codePointCount(0, value.length()) >= 8
                && !COMMON.contains(value.toLowerCase(Locale.ROOT)));
    }
}
