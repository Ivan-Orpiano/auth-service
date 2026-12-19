package com.accart.auth.notification;

public record AccountMail(Purpose purpose, String recipient, String token) {

    public enum Purpose {
        VERIFICATION, PASSWORD_RESET
    }

    @Override
    public String toString() {
        return purpose.name();
    }
}
