package com.accart.auth.notification;

import java.time.Duration;

public record AccountMail(Purpose purpose, String recipient, String token, Duration lifetime) {

    public enum Purpose {
        VERIFICATION, PASSWORD_RESET
    }

    @Override
    public String toString() {
        return purpose.name();
    }
}
