package com.accart.auth.security;

import com.accart.auth.validation.StrongPasswordValidator;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;

import java.nio.charset.StandardCharsets;
import java.util.UUID;

@Service
public class PasswordService {

    private final PasswordEncoder encoder;
    private final String dummyHash;

    public PasswordService(PasswordEncoder encoder) {
        this.encoder = encoder;
        this.dummyHash = encoder.encode(UUID.randomUUID().toString());
    }

    public String hash(String rawPassword) {
        if (exceedsBcryptLimit(rawPassword)) {
            throw new IllegalArgumentException("Password exceeds the BCrypt 72-byte limit");
        }
        return encoder.encode(rawPassword);
    }

    /** Never throws for bad input; a missing hash or oversized password simply fails. */
    public boolean matches(String rawPassword, String storedHash) {
        if (rawPassword == null || exceedsBcryptLimit(rawPassword)
                || storedHash == null || storedHash.isBlank()) {
            encoder.matches("timing-equalizer", dummyHash); // keep response time uniform
            return false;
        }
        return encoder.matches(rawPassword, storedHash);
    }

    public boolean needsRehash(String storedHash) {
        return storedHash != null && !storedHash.isBlank() && encoder.upgradeEncoding(storedHash);
    }

    private static boolean exceedsBcryptLimit(String password) {
        return password.getBytes(StandardCharsets.UTF_8).length > StrongPasswordValidator.MAX_BYTES;
    }
}