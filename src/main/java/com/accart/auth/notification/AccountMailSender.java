package com.accart.auth.notification;

import jakarta.mail.MessagingException;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.mail.MailException;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.MimeMessageHelper;
import org.springframework.scheduling.annotation.Async;
import org.springframework.stereotype.Component;
import org.springframework.transaction.event.TransactionalEventListener;
import org.springframework.util.Assert;
import org.springframework.web.util.HtmlUtils;

import java.io.IOException;
import java.net.URI;
import java.time.Duration;

import static java.nio.charset.StandardCharsets.UTF_8;

@Component
@Slf4j
public class AccountMailSender {
    private final JavaMailSender sender;
    private final String from;
    private final String frontend;
    private final Template verification;
    private final Template reset;

    public AccountMailSender(JavaMailSender sender,
                             @Value("${accart.auth.mail.from}") String from,
                             @Value("${accart.auth.frontend.base-url}") URI frontend) throws IOException {
        Assert.hasText(from, "A mail sender address is required");
        Assert.isTrue(frontend.getHost() != null && frontend.getUserInfo() == null
                        && frontend.getQuery() == null && frontend.getFragment() == null
                        && ("https".equals(frontend.getScheme()) || "http".equals(frontend.getScheme())),
                "The frontend base URL must be an HTTP(S) URL without credentials, query or fragment");
        this.sender = sender;
        this.from = from;
        this.frontend = frontend.toString().replaceAll("/+$", "");
        verification = Template.load("verification-email", "Verify your AcCart email", "/verify-email", "mail.png");
        reset = Template.load("password-reset-email", "Reset your AcCart password", "/reset-password", "lock.png");
    }

    @Async
    @TransactionalEventListener
    public void send(AccountMail mail) {
        Template template = switch (mail.purpose()) {
            case VERIFICATION -> verification;
            case PASSWORD_RESET -> reset;
        };
        // The browser keeps the fragment out of HTTP request logs and the Referer header.
        String link = frontend + template.path() + "#token=" + mail.token();
        String lifetime = formatLifetime(mail.lifetime());
        try {
            var message = sender.createMimeMessage();
            var helper = new MimeMessageHelper(message, MimeMessageHelper.MULTIPART_MODE_RELATED, UTF_8.name());
            helper.setFrom(from);
            helper.setTo(mail.recipient());
            helper.setSubject(template.subject());
            helper.setText(template.text().replace("{{lifetime}}", lifetime).replace("{{link}}", link),
                    template.html().replace("{{lifetime}}", lifetime).replace("{{link}}", HtmlUtils.htmlEscape(link)));
            helper.addInline(template.icon().getFilename(), template.icon(), "image/png");
            sender.send(message);
        } catch (MessagingException | MailException ex) {
            // The SMTP error can contain credentials, the recipient or the message itself.
            log.error("Failed to deliver {} email ({})", mail.purpose(), ex.getClass().getSimpleName());
        }
    }

    private static String formatLifetime(Duration duration) {
        long seconds = duration.toSeconds();
        if (seconds < 1) return "less than a second";
        if (seconds % 3600 == 0) return seconds / 3600 + (seconds == 3600 ? " hour" : " hours");
        if (seconds % 60 == 0) return seconds / 60 + (seconds == 60 ? " minute" : " minutes");
        return seconds + (seconds == 1 ? " second" : " seconds");
    }

    private record Template(String subject, String path, String text, String html, ClassPathResource icon) {
        static Template load(String name, String subject, String path, String icon) throws IOException {
            String directory = "templates/email/";
            String text = new ClassPathResource(directory + name + ".txt").getContentAsString(UTF_8);
            String html = new ClassPathResource(directory + name + ".html").getContentAsString(UTF_8);
            // Keep relative paths for browser previews and embed the icon in outgoing mail.
            html = html.replace("src=\"" + icon + "\"", "src=\"cid:" + icon + "\"");
            return new Template(subject, path, text, html, new ClassPathResource(directory + icon));
        }
    }
}
