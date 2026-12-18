package com.accart.auth.service;

public final class AuthMessages {

    public static final String REGISTERED =
            "Registration successful. Please check your email to verify your account.";
    public static final String EMAIL_VERIFIED = "Your email address has been verified.";
    public static final String EMAIL_CHANGED = "Your email address has been updated.";
    public static final String VERIFICATION_RESENT =
            "If an account exists for this email and is not yet verified, a new verification email has been sent.";
    public static final String PASSWORD_RESET_REQUESTED =
            "If an account exists for this email, a password reset link has been sent.";
    public static final String PASSWORD_RESET_DONE =
            "Your password has been reset. Please sign in with your new password.";
    public static final String PASSWORD_CHANGED = "Your password has been changed.";
    public static final String EMAIL_CHANGE_REQUESTED =
            "A confirmation link has been sent to the new email address.";
    public static final String SIGNED_OUT = "You have been signed out.";
    public static final String SESSION_REVOKED = "The session has been revoked.";
    public static final String ALL_SESSIONS_REVOKED = "All sessions have been signed out.";

    private AuthMessages() {
    }
}