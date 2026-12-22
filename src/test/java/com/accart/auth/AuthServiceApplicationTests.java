package com.accart.auth;

import jakarta.mail.Multipart;
import jakarta.mail.internet.MimeMessage;
import jakarta.servlet.http.Cookie;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.mail.javamail.JavaMailSender;
import org.springframework.mail.javamail.JavaMailSenderImpl;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.ResultActions;
import tools.jackson.databind.ObjectMapper;

import java.security.GeneralSecurityException;
import java.security.KeyPairGenerator;
import java.util.Base64;
import java.util.concurrent.Callable;
import java.util.concurrent.CyclicBarrier;
import java.util.concurrent.Executors;
import java.util.concurrent.TimeUnit;
import java.util.regex.Pattern;

import static org.assertj.core.api.Assertions.assertThat;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.Mockito.clearInvocations;
import static org.mockito.Mockito.timeout;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.*;

@SpringBootTest
@AutoConfigureMockMvc
@ActiveProfiles("test")
class AuthServiceApplicationTests {
    private static final String ROOT = "/api/v1/auth";
    private static final String ORIGIN = "http://localhost:5173";
    private static final Pattern ACCOUNT_LINK = Pattern.compile(
            Pattern.quote(ORIGIN) + "/(?:verify-email|reset-password)#token=([A-Za-z0-9_-]{43})");
    private static final String PASSWORD = "River-train-514!";

    @Autowired MockMvc mvc;
    @Autowired ObjectMapper json;
    @Autowired JdbcTemplate jdbc;
    @MockitoBean JavaMailSender sender;

    @BeforeEach
    void createMessagesInMemory() {
        var factory = new JavaMailSenderImpl();
        when(sender.createMimeMessage()).thenAnswer(invocation -> factory.createMimeMessage());
    }

    @DynamicPropertySource
    static void signingKey(DynamicPropertyRegistry properties) throws GeneralSecurityException {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        String key = Base64.getEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
        properties.add("accart.auth.jwt.private-key", () -> key);
    }

    @Test
    void publicHealthAndProtectedIdentity() throws Exception {
        mvc.perform(get("/actuator/health")).andExpect(status().isOk());
        mvc.perform(get(ROOT + "/me")).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("UNAUTHORIZED"));
    }

    @Test
    void registerVerifyLoginRotateAndLogout() throws Exception {
        String email = "ana@example.test";
        register(" ANA@example.test ");
        register(email);
        assertThat(jdbc.queryForObject("select count(*) from users where email = ?", Long.class, email)).isOne();
        assertThat(jdbc.queryForObject("select password_hash from users where email = ?", String.class, email))
                .startsWith("$2").doesNotContain(PASSWORD);
        credentials(email, PASSWORD).andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.error").value("INVALID_CREDENTIALS"));
        String token = mailToken();
        postJson("/verify-email", """
                {"token":"%s","password":"Wrong-password-18!"}
                """.formatted(token)).andExpect(status().isBadRequest());
        credentials(email, PASSWORD).andExpect(status().isUnauthorized());
        verifyLink(token).andExpect(status().isNoContent());
        verifyLink(token).andExpect(status().isBadRequest());

        Grant first = login(email, PASSWORD);
        me(first).andExpect(status().isOk()).andExpect(jsonPath("$.email").value(email))
                .andExpect(jsonPath("$.passwordHash").doesNotExist()).andExpect(jsonPath("$.id").doesNotExist());
        mvc.perform(get(ROOT + "/admin/stats").header("Authorization", first.bearer()))
                .andExpect(status().isForbidden());
        mvc.perform(post(ROOT + "/refresh").cookie(first.cookie())).andExpect(status().isForbidden());
        Grant second = grant(useCookie("/refresh", first));
        assertThat(second.cookie().getValue()).isNotEqualTo(first.cookie().getValue());
        me(first).andExpect(status().isUnauthorized());
        me(second).andExpect(status().isOk());
        useCookie("/logout", second).andExpect(status().isNoContent()).andExpect(cookie().maxAge("accart_rt", 0));
        useCookie("/logout", second).andExpect(status().isNoContent());
        me(second).andExpect(status().isUnauthorized());
        useCookie("/refresh", second).andExpect(status().isUnauthorized());
    }

    @Test
    void replayRevokesOnlyTheCompromisedLogin() throws Exception {
        String email = "replay@example.test";
        Grant first = signup(email);
        Grant other = login(email, PASSWORD);
        Grant rotated = grant(useCookie("/refresh", first));
        useCookie("/refresh", first).andExpect(status().isUnauthorized());
        me(rotated).andExpect(status().isUnauthorized());
        useCookie("/refresh", rotated).andExpect(status().isUnauthorized());
        me(other).andExpect(status().isOk());
    }

    @Test
    void concurrentRefreshAllowsOneRotationThenRevokesTheFamily() throws Exception {
        Grant first = signup("race@example.test");
        var barrier = new CyclicBarrier(2);
        Callable<ResultActions> refresh = () -> {
            barrier.await(5, TimeUnit.SECONDS);
            return useCookie("/refresh", first);
        };
        try (var pool = Executors.newFixedThreadPool(2)) {
            var left = pool.submit(refresh);
            var right = pool.submit(refresh);
            var a = left.get(15, TimeUnit.SECONDS);
            var b = right.get(15, TimeUnit.SECONDS);
            boolean aWon = a.andReturn().getResponse().getStatus() == 200;
            (aWon ? b : a).andExpect(status().isUnauthorized());
            me(grant(aWon ? a : b)).andExpect(status().isUnauthorized());
        }
    }

    @Test
    void expiredLinksAndSessionsAreUnusable() throws Exception {
        String email = "expired@example.test";
        register(email);
        String expired = mailToken();
        jdbc.update("""
                update email_verification_tokens set expires_at = '2020-01-01 00:00:00'
                where user_id = (select id from users where email = ?)
                """, email);
        verifyLink(expired).andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("INVALID_TOKEN"));
        postJson("/resend-verification", "{\"email\":\"" + email + "\"}").andExpect(status().isAccepted());
        verifyLink(mailToken()).andExpect(status().isNoContent());
        Grant first = login(email, PASSWORD);
        jdbc.update("""
                update user_sessions set expires_at = '2020-01-01 00:00:00'
                where user_id = (select id from users where email = ?)
                """, email);
        me(first).andExpect(status().isUnauthorized());
        useCookie("/refresh", first).andExpect(status().isUnauthorized());
    }

    @Test
    void changingPrivilegesInvalidatesOldClaims() throws Exception {
        String email = "admin@example.test";
        Grant first = signup(email);
        jdbc.update("update users set is_superuser = true where email = ?", email);
        me(first).andExpect(status().isUnauthorized());
        Grant admin = login(email, PASSWORD);
        mvc.perform(get(ROOT + "/admin/stats").header("Authorization", admin.bearer()))
                .andExpect(status().isOk()).andExpect(jsonPath("$.users").isNumber());
        jdbc.update("update users set is_active = false where email = ?", email);
        me(admin).andExpect(status().isUnauthorized());
        useCookie("/refresh", admin).andExpect(status().isUnauthorized());
        credentials(email, PASSWORD).andExpect(status().isUnauthorized());
    }

    @Test
    void mailboxOwnerCanRecoverAnUnrecognizedRegistration() throws Exception {
        String email = "recovery@example.test";
        register(email);
        String verification = mailToken();
        postJson("/password/forgot", "{\"email\":\"" + email + "\"}").andExpect(status().isAccepted());
        postJson("/password/reset", """
                {"token":"%s","newPassword":"Thunder-snow-263!"}
                """.formatted(mailToken())).andExpect(status().isNoContent());
        verifyLink(verification).andExpect(status().isBadRequest());
        credentials(email, PASSWORD).andExpect(status().isUnauthorized());
        login(email, "Thunder-snow-263!");
    }

    @Test
    void resetAndChangeInvalidateAllSessions() throws Exception {
        String email = "reset@example.test";
        Grant first = signup(email);
        Grant other = login(email, PASSWORD);
        postJson("/password/forgot", "{\"email\":\"unknown@example.test\"}").andExpect(status().isAccepted());
        postJson("/password/forgot", "{\"email\":\"" + email + "\"}").andExpect(status().isAccepted());
        String reset = "{\"token\":\"" + mailToken() + "\",\"newPassword\":\"Forest-walk-2026!\"}";
        postJson("/password/reset", reset).andExpect(status().isNoContent());
        postJson("/password/reset", reset).andExpect(status().isBadRequest());
        me(first).andExpect(status().isUnauthorized());
        useCookie("/refresh", other).andExpect(status().isUnauthorized());
        credentials(email, PASSWORD).andExpect(status().isUnauthorized());
        Grant renewed = login(email, "Forest-walk-2026!");
        mvc.perform(post(ROOT + "/password/change").header("Authorization", renewed.bearer())
                        .contentType("application/json").content("""
                        {"currentPassword":"Forest-walk-2026!","newPassword":"Sunrise-405!"}
                        """))
                .andExpect(status().isNoContent());
        me(renewed).andExpect(status().isUnauthorized());
        useCookie("/refresh", renewed).andExpect(status().isUnauthorized());
        login(email, "Sunrise-405!");
    }

    @Test
    void validationDoesNotEchoRejectedSecrets() throws Exception {
        String longPassword = "\u00e9".repeat(37);
        var response = postJson("/register", "{\"email\":\"invalid\",\"password\":\"" + longPassword + "\"}")
                .andExpect(status().isBadRequest()).andExpect(jsonPath("$.error").value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.details[?(@.field == 'password')]").isNotEmpty())
                .andExpect(jsonPath("$.trace").doesNotExist()).andReturn().getResponse();
        assertThat(response.getContentAsString()).doesNotContain(longPassword);
        postJson("/login", "{").andExpect(status().isBadRequest());
        postJson("/register", """
                {"email":"x@example.test","fullName":"X","password":"River-train-514!","superuser":true}
                """).andExpect(status().isBadRequest());
        mvc.perform(post(ROOT + "/refresh").header("Origin", ORIGIN)).andExpect(status().isUnauthorized());
        mvc.perform(get(ROOT + "/me").header("Authorization", "Bearer invalid")).andExpect(status().isUnauthorized());
    }

    @Test
    void missingAccountsHaveGenericFailuresAndAnAttemptLimit() throws Exception {
        for (int i = 0; i < 5; i++) {
            credentials("missing@example.test", PASSWORD).andExpect(status().isUnauthorized())
                    .andExpect(jsonPath("$.message").value("Invalid email or password"));
        }
        credentials(" MISSING@example.test ", PASSWORD).andExpect(status().isTooManyRequests())
                .andExpect(header().exists("Retry-After"));
    }

    private ResultActions postJson(String path, String body) throws Exception {
        return mvc.perform(post(ROOT + path).contentType("application/json").content(body));
    }

    private void register(String email) throws Exception {
        postJson("/register", """
                {"email":"%s","password":"%s","fullName":"Ana","phone":"+639171234567"}
                """.formatted(email, PASSWORD)).andExpect(status().isAccepted()).andExpect(content().string(""));
    }

    private String mailToken() throws Exception {
        var mail = ArgumentCaptor.forClass(MimeMessage.class);
        verify(sender, timeout(5000)).send(mail.capture());
        clearInvocations(sender);

        var related = (Multipart) mail.getValue().getContent();
        var alternatives = (Multipart) related.getBodyPart(0).getContent();
        var link = ACCOUNT_LINK.matcher((String) alternatives.getBodyPart(0).getContent());
        assertThat(link.find()).as("plain-text account link").isTrue();
        assertThat((String) alternatives.getBodyPart(1).getContent()).contains("href=\"" + link.group() + "\"");
        return link.group(1);
    }

    private ResultActions verifyLink(String token) throws Exception {
        return postJson("/verify-email", """
                {"token":"%s","password":"%s"}
                """.formatted(token, PASSWORD));
    }

    private Grant signup(String email) throws Exception {
        register(email);
        verifyLink(mailToken()).andExpect(status().isNoContent());
        return login(email, PASSWORD);
    }

    private ResultActions credentials(String email, String password) throws Exception {
        return postJson("/login", """
                {"email":"%s","password":"%s"}
                """.formatted(email, password));
    }

    private Grant login(String email, String password) throws Exception {
        return grant(credentials(email, password));
    }

    private record Grant(String bearer, Cookie cookie) {}

    private Grant grant(ResultActions actions) throws Exception {
        var response = actions.andExpect(status().isOk()).andExpect(jsonPath("$.tokenType").value("Bearer"))
                .andExpect(jsonPath("$.expiresIn").value(900)).andExpect(jsonPath("$.refreshToken").doesNotExist())
                .andExpect(cookie().httpOnly("accart_rt", true)).andExpect(cookie().secure("accart_rt", true))
                .andExpect(header().string("Set-Cookie", containsString("SameSite=Strict")))
                .andExpect(header().string("Cache-Control", containsString("no-store")))
                .andReturn().getResponse();
        return new Grant("Bearer " + json.readTree(response.getContentAsString()).get("accessToken").asString(),
                response.getCookie("accart_rt"));
    }

    private ResultActions me(Grant grant) throws Exception {
        return mvc.perform(get(ROOT + "/me").header("Authorization", grant.bearer()));
    }

    private ResultActions useCookie(String path, Grant grant) throws Exception {
        return mvc.perform(post(ROOT + path).header("Origin", ORIGIN).cookie(grant.cookie()));
    }
}
