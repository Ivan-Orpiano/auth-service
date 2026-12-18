package com.accart.auth.controller;

import com.accart.auth.config.AuthConfig;
import com.accart.auth.config.JwtConfig;
import com.accart.auth.config.SecurityConfig;
import com.accart.auth.config.WebConfig;
import com.accart.auth.dto.request.ChangePasswordRequest;
import com.accart.auth.dto.response.AuthResponse;
import com.accart.auth.dto.response.MessageResponse;
import com.accart.auth.dto.response.RegisterResponse;
import com.accart.auth.dto.response.TokenResponse;
import com.accart.auth.dto.response.UserResponse;
import com.accart.auth.entity.User;
import com.accart.auth.exception.InvalidCredentialsException;
import com.accart.auth.security.AuthenticatedUser;
import com.accart.auth.security.jwt.AccessTokenService;
import com.accart.auth.security.jwt.JwtAccessTokenService;
import com.accart.auth.security.web.RestAccessDeniedHandler;
import com.accart.auth.security.web.RestAuthenticationEntryPoint;
import com.accart.auth.security.web.SecurityErrorWriter;
import com.accart.auth.service.AccountService;
import com.accart.auth.service.AuthMessages;
import com.accart.auth.service.AuthenticationService;
import com.accart.auth.service.ClientContext;
import com.accart.auth.service.EmailVerificationService;
import com.accart.auth.service.PasswordResetService;
import com.accart.auth.service.RegistrationService;
import com.accart.auth.service.SessionService;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.http.HttpHeaders;
import org.springframework.http.MediaType;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.mockito.MockitoBean;
import org.springframework.test.web.servlet.MockMvc;

import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.delete;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(controllers = {AuthController.class, UserController.class})
@Import({SecurityConfig.class, JwtConfig.class, AuthConfig.class, WebConfig.class, JwtAccessTokenService.class,
        RestAuthenticationEntryPoint.class, RestAccessDeniedHandler.class, SecurityErrorWriter.class})
class AuthControllersTest {

    private static final TokenResponse TOKENS =
            TokenResponse.bearer("access", 900, "refresh", Instant.parse("2027-01-01T00:00:00Z"));

    @DynamicPropertySource
    static void jwtSecret(DynamicPropertyRegistry registry) {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 7);
        registry.add("accart.auth.jwt.secret", () -> Base64.getEncoder().encodeToString(key));
    }

    @Autowired
    private MockMvc mockMvc;
    @Autowired
    private AccessTokenService accessTokenService;

    @MockitoBean
    private RegistrationService registrationService;
    @MockitoBean
    private EmailVerificationService emailVerificationService;
    @MockitoBean
    private AuthenticationService authenticationService;
    @MockitoBean
    private PasswordResetService passwordResetService;
    @MockitoBean
    private AccountService accountService;
    @MockitoBean
    private SessionService sessionService;

    // ---- public endpoints ----

    @Test
    void registerReturns201() throws Exception {
        when(registrationService.register(any())).thenReturn(new RegisterResponse(null, AuthMessages.REGISTERED));

        mockMvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\"Ana Cruz\",\"email\":\"ana@example.com\",\"password\":\"Correct1Horse\"}"))
                .andExpect(status().isCreated())
                .andExpect(jsonPath("$.message").value(AuthMessages.REGISTERED));
    }

    @Test
    void invalidRegistrationIsRejectedBeforeReachingTheService() throws Exception {
        mockMvc.perform(post("/api/auth/register").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"fullName\":\"\",\"email\":\"nope\",\"password\":\"weakpw\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
                .andExpect(content().string(not(containsString("weakpw"))));

        verifyNoInteractions(registrationService);
    }

    @Test
    void loginPassesTheClientContextAndReturnsTokens() throws Exception {
        when(authenticationService.login(any(), any())).thenReturn(new AuthResponse(TOKENS, null));

        mockMvc.perform(post("/api/auth/login")
                        .with(request -> {
                            request.setRemoteAddr("203.0.113.7");
                            return request;
                        })
                        .header(HttpHeaders.USER_AGENT, "JUnit/5")
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"ana@example.com\",\"password\":\"Correct1Horse\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.tokens.accessToken").value("access"))
                .andExpect(jsonPath("$.tokens.tokenType").value("Bearer"));

        verify(authenticationService).login(any(), eq(new ClientContext("203.0.113.7", "JUnit/5")));
    }

    @Test
    void domainExceptionsBecomeTheSharedErrorShape() throws Exception {
        when(authenticationService.login(any(), any())).thenThrow(new InvalidCredentialsException());

        mockMvc.perform(post("/api/auth/login").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"email\":\"ana@example.com\",\"password\":\"Wrong1Horse\"}"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("INVALID_CREDENTIALS"));
    }

    @Test
    void logoutNeedsOnlyTheRefreshToken() throws Exception {
        when(authenticationService.logout(any())).thenReturn(new MessageResponse(AuthMessages.SIGNED_OUT));

        mockMvc.perform(post("/api/auth/logout").contentType(MediaType.APPLICATION_JSON)
                        .content("{\"refreshToken\":\"raw\"}"))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.message").value(AuthMessages.SIGNED_OUT));
    }

    // ---- protected endpoints ----

    @Test
    void protectedEndpointsRejectRequestsWithoutAToken() throws Exception {
        mockMvc.perform(get("/api/users/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
        mockMvc.perform(post("/api/auth/logout-all"))
                .andExpect(status().isUnauthorized());
        verifyNoInteractions(accountService, authenticationService);
    }

    @Test
    void meUsesTheIdentityFromTheAccessToken() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        when(accountService.getCurrentUser(any())).thenReturn(profile(userId));

        mockMvc.perform(get("/api/users/me").header(HttpHeaders.AUTHORIZATION, bearer(userId, sessionId)))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$.id").value(userId.toString()))
                .andExpect(jsonPath("$.email").value("ana@example.com"));

        verify(accountService).getCurrentUser(new AuthenticatedUser(userId, sessionId));
    }

    @Test
    void changePasswordIsValidatedAndGetsThePrincipal() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        when(accountService.changePassword(any(), any())).thenReturn(new MessageResponse(AuthMessages.PASSWORD_CHANGED));
        String auth = bearer(userId, sessionId);

        mockMvc.perform(post("/api/users/me/change-password").header(HttpHeaders.AUTHORIZATION, auth)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"Correct1Horse\",\"newPassword\":\"weakpw\"}"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"));

        mockMvc.perform(post("/api/users/me/change-password").header(HttpHeaders.AUTHORIZATION, auth)
                        .contentType(MediaType.APPLICATION_JSON)
                        .content("{\"currentPassword\":\"Correct1Horse\",\"newPassword\":\"Brand9NewPass\"}"))
                .andExpect(status().isOk());

        verify(accountService).changePassword(new AuthenticatedUser(userId, sessionId),
                new ChangePasswordRequest("Correct1Horse", "Brand9NewPass"));
    }

    @Test
    void logoutAllAndSessionEndpointsReceiveThePrincipal() throws Exception {
        UUID userId = UUID.randomUUID();
        UUID sessionId = UUID.randomUUID();
        UUID target = UUID.randomUUID();
        AuthenticatedUser principal = new AuthenticatedUser(userId, sessionId);
        when(authenticationService.logoutAll(any())).thenReturn(new MessageResponse(AuthMessages.ALL_SESSIONS_REVOKED));
        when(sessionService.listActiveSessions(any())).thenReturn(List.of());
        when(sessionService.revokeSession(any(), any())).thenReturn(new MessageResponse(AuthMessages.SESSION_REVOKED));
        String auth = bearer(userId, sessionId);

        mockMvc.perform(post("/api/auth/logout-all").header(HttpHeaders.AUTHORIZATION, auth))
                .andExpect(status().isOk());
        mockMvc.perform(get("/api/users/me/sessions").header(HttpHeaders.AUTHORIZATION, auth))
                .andExpect(status().isOk())
                .andExpect(jsonPath("$").isArray());
        mockMvc.perform(delete("/api/users/me/sessions/" + target).header(HttpHeaders.AUTHORIZATION, auth))
                .andExpect(status().isOk());

        verify(authenticationService).logoutAll(principal);
        verify(sessionService).listActiveSessions(principal);
        verify(sessionService).revokeSession(principal, target);
    }

    @Test
    void aSessionIdThatIsNotAUuidIsABadRequest() throws Exception {
        mockMvc.perform(delete("/api/users/me/sessions/not-a-uuid")
                        .header(HttpHeaders.AUTHORIZATION, bearer(UUID.randomUUID(), UUID.randomUUID())))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("BAD_REQUEST"));
        verifyNoInteractions(sessionService);
    }

    // ---- helpers ----

    private String bearer(UUID userId, UUID sessionId) {
        User user = new User();
        user.setId(userId);
        return "Bearer " + accessTokenService.issue(user, sessionId).value();
    }

    private static UserResponse profile(UUID id) {
        return new UserResponse(id, "ana@example.com", true, "Ana Cruz", null, null,
                "en-PH", "Asia/Manila", null, Instant.parse("2026-12-01T00:00:00Z"));
    }
}