package com.accart.auth.service;

import com.accart.auth.dto.request.LoginRequest;
import com.accart.auth.dto.request.RefreshTokenRequest;
import com.accart.auth.dto.response.AuthResponse;
import com.accart.auth.dto.response.TokenResponse;
import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.exception.AccountDisabledException;
import com.accart.auth.exception.EmailNotVerifiedException;
import com.accart.auth.exception.InvalidCredentialsException;
import com.accart.auth.exception.InvalidRefreshTokenException;
import com.accart.auth.mapper.UserMapper;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.OpaqueTokenGenerator;
import com.accart.auth.security.PasswordService;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import java.time.Clock;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class AuthenticationServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");
    private static final String PASSWORD = "Correct1Horse";
    private static final ClientContext CONTEXT = new ClientContext("203.0.113.5", "JUnit");
    private static final TokenResponse TOKENS = TokenResponse.bearer("access", 900, "refresh", NOW.plusSeconds(60));

    private final UserRepository userRepository = mock(UserRepository.class);
    private final UserSessionRepository sessionRepository = mock(UserSessionRepository.class);
    private final PasswordService passwordService = new PasswordService(new BCryptPasswordEncoder(4));
    private final AuthTokenIssuer tokenIssuer = mock(AuthTokenIssuer.class);
    private final AuthenticationService service = new AuthenticationService(
            userRepository, sessionRepository, passwordService, new OpaqueTokenGenerator(),
            tokenIssuer, mock(SessionService.class), new UserMapper(), Clock.fixed(NOW, ZoneOffset.UTC));

    // ---- login ----

    @Test
    void loginSucceedsAndRecordsLastLogin() {
        User user = user(true, true);
        when(userRepository.findByEmail("ana@example.com")).thenReturn(Optional.of(user));
        when(tokenIssuer.issue(user, CONTEXT)).thenReturn(TOKENS);

        AuthResponse response = service.login(new LoginRequest("ana@example.com", PASSWORD), CONTEXT);

        assertThat(response.tokens()).isSameAs(TOKENS);
        assertThat(response.user().email()).isEqualTo("ana@example.com");
        assertThat(user.getLastLoginAt()).isEqualTo(NOW);
    }

    @Test
    void unknownEmailAndWrongPasswordLookIdentical() {
        when(userRepository.findByEmail("nobody@example.com")).thenReturn(Optional.empty());
        when(userRepository.findByEmail("ana@example.com")).thenReturn(Optional.of(user(true, true)));

        assertThatThrownBy(() -> service.login(new LoginRequest("nobody@example.com", PASSWORD), CONTEXT))
                .isInstanceOf(InvalidCredentialsException.class);
        assertThatThrownBy(() -> service.login(new LoginRequest("ana@example.com", "Wrong1Horse"), CONTEXT))
                .isInstanceOf(InvalidCredentialsException.class);
        verify(tokenIssuer, never()).issue(any(), any());
    }

    @Test
    void disabledAndUnverifiedAreOnlyRevealedAfterTheCorrectPassword() {
        when(userRepository.findByEmail("ana@example.com")).thenReturn(Optional.of(user(false, true)));
        assertThatThrownBy(() -> service.login(new LoginRequest("ana@example.com", "Wrong1Horse"), CONTEXT))
                .isInstanceOf(InvalidCredentialsException.class);
        assertThatThrownBy(() -> service.login(new LoginRequest("ana@example.com", PASSWORD), CONTEXT))
                .isInstanceOf(AccountDisabledException.class);

        when(userRepository.findByEmail("ana@example.com")).thenReturn(Optional.of(user(true, false)));
        assertThatThrownBy(() -> service.login(new LoginRequest("ana@example.com", PASSWORD), CONTEXT))
                .isInstanceOf(EmailNotVerifiedException.class);
    }

    // ---- refresh ----

    @Test
    void refreshRotatesTheSession() {
        User user = user(true, true);
        UserSession session = session(user, NOW.plusSeconds(3600), null);
        when(sessionRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(session));
        when(sessionRepository.revokeIfActive(session.getId(), NOW)).thenReturn(1);
        when(tokenIssuer.issue(user, CONTEXT)).thenReturn(TOKENS);

        assertThat(service.refresh(new RefreshTokenRequest("raw"), CONTEXT)).isSameAs(TOKENS);
    }

    @Test
    void unknownOrExpiredRefreshTokenIsRejected() {
        when(sessionRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.refresh(new RefreshTokenRequest("raw"), CONTEXT))
                .isInstanceOf(InvalidRefreshTokenException.class);

        UserSession expired = session(user(true, true), NOW.minusSeconds(1), null);
        when(sessionRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(expired));
        assertThatThrownBy(() -> service.refresh(new RefreshTokenRequest("raw"), CONTEXT))
                .isInstanceOf(InvalidRefreshTokenException.class);
        verify(sessionRepository, never()).revokeIfActive(any(), any());
    }

    @Test
    void reusingAnOldRevokedTokenRevokesEverySessionOfThatUser() {
        User user = user(true, true);
        UserSession stolen = session(user, NOW.plusSeconds(3600), NOW.minusSeconds(300));
        when(sessionRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(stolen));

        assertThatThrownBy(() -> service.refresh(new RefreshTokenRequest("raw"), CONTEXT))
                .isInstanceOf(InvalidRefreshTokenException.class);
        verify(sessionRepository).revokeAllByUserId(user.getId(), NOW);
    }

    @Test
    void aTokenRevokedSecondsAgoIsTreatedAsAConcurrentRefresh() {
        UserSession justRotated = session(user(true, true), NOW.plusSeconds(3600), NOW.minusSeconds(2));
        when(sessionRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(justRotated));

        assertThatThrownBy(() -> service.refresh(new RefreshTokenRequest("raw"), CONTEXT))
                .isInstanceOf(InvalidRefreshTokenException.class);
        verify(sessionRepository, never()).revokeAllByUserId(any(), any());
    }

    @Test
    void losingTheRotationRaceIsRejected() {
        UserSession session = session(user(true, true), NOW.plusSeconds(3600), null);
        when(sessionRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(session));
        when(sessionRepository.revokeIfActive(session.getId(), NOW)).thenReturn(0);

        assertThatThrownBy(() -> service.refresh(new RefreshTokenRequest("raw"), CONTEXT))
                .isInstanceOf(InvalidRefreshTokenException.class);
        verify(tokenIssuer, never()).issue(any(), any());
    }

    // ---- logout ----

    @Test
    void logoutAlwaysSucceedsEvenForUnknownTokens() {
        when(sessionRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.empty());

        assertThat(service.logout(new RefreshTokenRequest("raw")).message()).isEqualTo(AuthMessages.SIGNED_OUT);
    }

    // ---- helpers ----

    private User user(boolean active, boolean verified) {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail("ana@example.com");
        user.setFullName("Ana Cruz");
        user.setPasswordHash(passwordService.hash(PASSWORD));
        user.setActive(active);
        user.setEmailVerified(verified);
        return user;
    }

    private static UserSession session(User user, Instant expiresAt, Instant revokedAt) {
        UserSession session = new UserSession();
        session.setId(UUID.randomUUID());
        session.setUser(user);
        session.setExpiresAt(expiresAt);
        session.setRevokedAt(revokedAt);
        return session;
    }
}