package com.accart.auth.notification;

public interface AuthMailSender {

    void sendVerificationEmail(String toEmail, String fullName, String token);

    void sendEmailChangeVerification(String newEmail, String fullName, String token);

    /** Security notice sent to the OLD address after an email change completes. */
    void sendEmailChangedNotification(String oldEmail, String fullName, String newEmail);

    void sendPasswordResetEmail(String toEmail, String fullName, String token);

    void sendPasswordChangedNotification(String toEmail, String fullName);
}