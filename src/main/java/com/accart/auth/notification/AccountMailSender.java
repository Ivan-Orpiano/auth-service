package com.accart.auth.notification;

import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.mail.MailException;
import org.springframework.mail.SimpleMailMessage;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.util.Assert;

import java.net.URI;

@Component
@Slf4j
public class AccountMailSender {
    private final JavaMailSender sender;
    private final String from;
    private final String frontend;

    public AccountMailSender(JavaMailSender sender,
                             @Value("${accart.auth.mail.from}") String from,
                             @Value("${accart.auth.frontend.base-url}") URI frontend) {
        Assert.hasText(from, "A mail sender address is required");
        Assert.isTrue(frontend.getHost() != null && frontend.getUserInfo() == null
                        && frontend.getQuery() == null && frontend.getFragment() == null
                        && ("https".equals(frontend.getScheme()) || "http".equals(frontend.getScheme())),
                "The frontend base URL must be an HTTP(S) URL without credentials, query or fragment");
        this.sender = sender;
        this.from = from;
        this.frontend = frontend.toString().replaceAll("/+$", "");
    }

    @Async
    @TransactionalEventListener
    public void send(AccountMail mail) {
        boolean verification = mail.purpose() == AccountMail.Purpose.VERIFICATION;
        String subject = verification ? "Verify your ACCART email" : "Reset your ACCART password";
        String path = verification ? "/verify-email" : "/reset-password";
        SimpleMailMessage message = new SimpleMailMessage();
        message.setFrom(from);
        message.setTo(mail.recipient());
        message.setSubject(subject);
        // The browser keeps the fragment out of HTTP request logs and the Referer header.
        message.setText(subject + " using this one-time link. If you did not request it, ignore this email.\n\n"
                + frontend + path + "#token=" + mail.token());
        try {
            sender.send(message);
        } catch (MailException ex) {
            // The SMTP error can contain credentials, the recipient or the message itself.
            log.error("Failed to deliver {} email ({})", mail.purpose(), ex.getClass().getSimpleName());
        }
    }
}
