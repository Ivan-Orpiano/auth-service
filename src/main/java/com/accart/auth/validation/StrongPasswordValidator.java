package com.accart.auth.validation;

import jakarta.validation.ConstraintValidator;
import jakarta.validation.ConstraintValidatorContext;

import java.nio.charset.StandardCharsets;

public class StrongPasswordValidator implements ConstraintValidator<StrongPassword, String> {

    public static final int MIN_LENGTH = 8;
    public static final int MAX_BYTES = 72; // BCrypt input limit

    @Override
    public boolean isValid(String value, ConstraintValidatorContext context) {
        if (value == null) {
            return true; // presence is @NotBlank's job
        }
        if (value.length() < MIN_LENGTH
                || value.getBytes(StandardCharsets.UTF_8).length > MAX_BYTES) {
            return false;
        }
        boolean hasLetter = false;
        boolean hasDigit = false;
        for (int i = 0; i < value.length(); ) {
            int cp = value.codePointAt(i);
            hasLetter |= Character.isLetter(cp);
            hasDigit |= Character.isDigit(cp);
            i += Character.charCount(cp);
        }
        return hasLetter && hasDigit;
    }
}