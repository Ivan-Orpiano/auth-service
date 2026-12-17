package com.accart.auth.notification;

import lombok.extern.slf4j.Slf4j;
import org.springframework.boot.autoconfigure.condition.ConditionalOnProperty;
import org.springframework.stereotype.Component;

@Slf4j
@Component
@ConditionalOnProperty(prefix = "accart.auth.mail", name = "provider", havingValue = "logging")
public class LoggingAuthMailSender implements AuthMailSender {

    private final AuthLinks links;

    public LoggingAuthMailSender(AuthLinks links) {
        this.links = links;
        log.warn("DEVELOPMENT MAIL SENDER ACTIVE: emails are only written to the log and contain live "
                + "tokens. Never enable accart.auth.mail.provider=logging in production.");
    }

    @Override
    public void sendVerificationEmail(String toEmail, String fullName, String token) {
        log.info("[DEV MAIL] to={} | Verify your email | Hi {}, open: {}",
                clean(toEmail), clean(fullName), links.verifyEmail(token));
    }

    @Override
    public void sendEmailChangeVerification(String newEmail, String fullName, String token) {
        log.info("[DEV MAIL] to={} | Confirm your new email | Hi {}, open: {}",
                clean(newEmail), clean(fullName), links.verifyEmail(token));
    }

    @Override
    public void sendEmailChangedNotification(String oldEmail, String fullName, String newEmail) {
        log.info("[DEV MAIL] to={} | Your email was changed | Hi {}, your account email is now {}",
                clean(oldEmail), clean(fullName), clean(newEmail));
    }

    @Override
    public void sendPasswordResetEmail(String toEmail, String fullName, String token) {
        log.info("[DEV MAIL] to={} | Reset your password | Hi {}, open: {}",
                clean(toEmail), clean(fullName), links.resetPassword(token));
    }

    @Override
    public void sendPasswordChangedNotification(String toEmail, String fullName) {
        log.info("[DEV MAIL] to={} | Your password was changed | Hi {}", clean(toEmail), clean(fullName));
    }

    private static String clean(String value) {
        return value == null ? "" : value.replaceAll("\\p{Cntrl}", " ");
    }
}