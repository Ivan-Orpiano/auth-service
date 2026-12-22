package com.accart.auth.notification;

import jakarta.mail.Multipart;
import jakarta.mail.Part;
import jakarta.mail.internet.MimeMessage;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.CsvSource;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.net.URI;
import java.time.Duration;

import static org.assertj.core.api.Assertions.assertThat;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AccountMailSenderTest {
    @ParameterizedTest
    @CsvSource({
            "VERIFICATION, verify-email, Verify your AcCart email, mail.png, PT24H, 24 hours",
            "PASSWORD_RESET, reset-password, Reset your AcCart password, lock.png, PT15M, 15 minutes"
    })
    void sendsOneTimeLinkInBothFormats(AccountMail.Purpose purpose, String path, String subject,
                                       String icon, Duration lifetime, String expectedLifetime) throws Exception {
        var sender = mock(JavaMailSender.class);
        var factory = new JavaMailSenderImpl();
        MimeMessage message = factory.createMimeMessage();
        when(sender.createMimeMessage()).thenReturn(message);
        var service = new AccountMailSender(sender, "sender@example.test", URI.create("https://shop.example.test/"));
        service.send(new AccountMail(purpose, "customer@example.test", "example-token", lifetime));
        verify(sender).send(message);

        // Read back the encoded email, including the inline image, without contacting SMTP.
        var bytes = new ByteArrayOutputStream();
        message.writeTo(bytes);
        MimeMessage received = factory.createMimeMessage(new ByteArrayInputStream(bytes.toByteArray()));
        assertThat(received.getSubject()).isEqualTo(subject);
        assertThat(received.getFrom()[0].toString()).isEqualTo("sender@example.test");
        assertThat(received.getAllRecipients()[0].toString()).isEqualTo("customer@example.test");
        assertThat(received.isMimeType("multipart/related")).isTrue();
        var related = (Multipart) received.getContent();
        assertThat(related.getBodyPart(0).isMimeType("multipart/alternative")).isTrue();
        var alternatives = (Multipart) related.getBodyPart(0).getContent();
        assertThat(alternatives.getBodyPart(0).isMimeType("text/plain")).isTrue();
        assertThat(alternatives.getBodyPart(1).isMimeType("text/html")).isTrue();

        String url = "https://shop.example.test/" + path + "#token=example-token";
        assertThat((String) alternatives.getBodyPart(0).getContent())
                .contains(url, expectedLifetime).doesNotContain("{{");
        assertThat((String) alternatives.getBodyPart(1).getContent())
                .contains("href=\"" + url + "\"", ">" + url + "</a>", expectedLifetime, "src=\"cid:" + icon + "\"")
                .doesNotContain("{{");
        var image = related.getBodyPart(1);
        assertThat(image.getHeader("Content-ID")).containsExactly("<" + icon + ">");
        assertThat(image.getDisposition()).isEqualTo(Part.INLINE);
        assertThat(image.isMimeType("image/png")).isTrue();
        try (var stream = image.getInputStream()) {
            assertThat(stream.readAllBytes()).startsWith(0x89, 0x50, 0x4e, 0x47);
        }
    }
}
