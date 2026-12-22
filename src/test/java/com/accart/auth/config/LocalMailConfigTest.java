package com.accart.auth.config;

import org.junit.jupiter.api.Test;
import org.springframework.boot.autoconfigure.AutoConfigurations;
import org.springframework.boot.mail.autoconfigure.MailSenderAutoConfiguration;
import org.springframework.boot.test.context.runner.ApplicationContextRunner;
import org.springframework.core.env.StandardEnvironment;
import org.springframework.core.io.ByteArrayResource;
import org.springframework.core.io.support.EncodedResource;
import org.springframework.core.io.support.ResourcePropertySource;
import org.springframework.mail.javamail.JavaMailSenderImpl;

import java.io.IOException;
import java.nio.charset.StandardCharsets;

import static org.assertj.core.api.Assertions.assertThat;

class LocalMailConfigTest {
    @Test
    void onlyMailCredentialsAreLoadedFromTheLocalFile() throws IOException {
        var file = new ByteArrayResource("""
                MAIL_USERNAME=sender@example.test
                MAIL_PASSWORD=test-only
                DB_URL=ignored
                SPRING_PROFILES_ACTIVE=local
                """.getBytes(StandardCharsets.UTF_8));
        var source = new LocalMailConfig.MailCredentials().createPropertySource("mail", new EncodedResource(file));

        assertThat(source.getPropertyNames()).containsExactlyInAnyOrder("MAIL_USERNAME", "MAIL_PASSWORD");
    }

    @Test
    void gmailUsesAuthenticatedStartTlsAndSendsFromTheSignedInAddress() throws IOException {
        var settings = new ResourcePropertySource("classpath:application.properties");
        new ApplicationContextRunner()
                .withInitializer(context -> {
                    var sources = context.getEnvironment().getPropertySources();
                    sources.remove(StandardEnvironment.SYSTEM_ENVIRONMENT_PROPERTY_SOURCE_NAME);
                    sources.addFirst(settings);
                })
                .withPropertyValues("MAIL_USERNAME=sender@example.test", "MAIL_PASSWORD=test-only")
                .withConfiguration(AutoConfigurations.of(MailSenderAutoConfiguration.class))
                .run(context -> {
                    var sender = context.getBean(JavaMailSenderImpl.class);
                    assertThat(sender.getHost()).isEqualTo("smtp.gmail.com");
                    assertThat(sender.getPort()).isEqualTo(587);
                    assertThat(sender.getUsername()).isEqualTo("sender@example.test");
                    assertThat(sender.getPassword()).isEqualTo("test-only");
                    assertThat(context.getEnvironment().getProperty("accart.auth.mail.from"))
                            .isEqualTo(sender.getUsername());
                    assertThat(sender.getJavaMailProperties())
                            .containsEntry("mail.smtp.auth", "true")
                            .containsEntry("mail.smtp.starttls.enable", "true")
                            .containsEntry("mail.smtp.starttls.required", "true")
                            .containsEntry("mail.smtp.ssl.checkserveridentity", "true");
                });
    }
}
