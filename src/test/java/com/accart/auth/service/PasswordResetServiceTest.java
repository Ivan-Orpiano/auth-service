package com.accart.auth.service;

import com.accart.auth.dto.request.ForgotPasswordRequest;
import com.accart.auth.dto.request.ResetPasswordRequest;
import com.accart.auth.entity.PasswordResetToken;
import com.accart.auth.entity.User;
import com.accart.auth.exception.InvalidTokenException;
import com.accart.auth.notification.AuthMailSender;
import com.accart.auth.repository.PasswordResetTokenRepository;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.IssuedToken;
import com.accart.auth.security.OpaqueTokenGenerator;
import com.accart.auth.security.PasswordService;
import com.accart.auth.util.AfterCommitExecutor;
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

class PasswordResetServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");

    private final UserRepository userRepository = mock(UserRepository.class);
    private final PasswordResetTokenRepository resetRepository = mock(PasswordResetTokenRepository.class);
    private final UserSessionRepository sessionRepository = mock(UserSessionRepository.class);
    private final OneTimeTokenIssuer tokenIssuer = mock(OneTimeTokenIssuer.class);
    private final AuthMailSender mailSender = mock(AuthMailSender.class);
    private final PasswordService passwordService = new PasswordService(new BCryptPasswordEncoder(4));
    private final PasswordResetService service = new PasswordResetService(
            userRepository, resetRepository, sessionRepository, tokenIssuer, new OpaqueTokenGenerator(),
            passwordService, mailSender, new AfterCommitExecutor(), Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void forgotPasswordGivesTheSameAnswerWhetherOrNotTheAccountExists() {
        User user = user(true);
        when(userRepository.findByEmail("ghost@example.com")).thenReturn(Optional.empty());
        when(userRepository.findByEmail("ana@example.com")).thenReturn(Optional.of(user));
        when(tokenIssuer.isPasswordResetCoolingDown(user.getId())).thenReturn(false);
        when(tokenIssuer.issuePasswordResetToken(user)).thenReturn(new IssuedToken("reset-token", new byte[32]));

        var unknown = service.requestReset(new ForgotPasswordRequest("ghost@example.com"));
        var known = service.requestReset(new ForgotPasswordRequest("ana@example.com"));

        assertThat(unknown).isEqualTo(known);
        verify(mailSender).sendPasswordResetEmail("ana@example.com", "Ana Cruz", "reset-token");
    }

    @Test
    void forgotPasswordIsSilentlySkippedDuringTheCooldown() {
        User user = user(true);
        when(userRepository.findByEmail("ana@example.com")).thenReturn(Optional.of(user));
        when(tokenIssuer.isPasswordResetCoolingDown(user.getId())).thenReturn(true);

        service.requestReset(new ForgotPasswordRequest("ana@example.com"));

        verify(mailSender, never()).sendPasswordResetEmail(any(), any(), any());
    }

    @Test
    void resetSetsTheNewPasswordAndRevokesEverySession() {
        User user = user(true);
        PasswordResetToken token = token(user);
        when(resetRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(token));
        when(resetRepository.consumeIfUsable(token.getId(), NOW)).thenReturn(1);

        service.reset(new ResetPasswordRequest("raw", "Brand9NewPass"));

        assertThat(passwordService.matches("Brand9NewPass", user.getPasswordHash())).isTrue();
        assertThat(user.isEmailVerified()).isTrue();
        verify(sessionRepository).revokeAllByUserId(user.getId(), NOW);
        verify(resetRepository).invalidatePendingTokens(user.getId(), NOW);
        verify(mailSender).sendPasswordChangedNotification("ana@example.com", "Ana Cruz");
    }

    @Test
    void invalidUsedOrDisabledAccountTokensAreAllRejected() {
        when(resetRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.reset(new ResetPasswordRequest("raw", "Brand9NewPass")))
                .isInstanceOf(InvalidTokenException.class);

        PasswordResetToken used = token(user(true));
        when(resetRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(used));
        when(resetRepository.consumeIfUsable(used.getId(), NOW)).thenReturn(0);
        assertThatThrownBy(() -> service.reset(new ResetPasswordRequest("raw", "Brand9NewPass")))
                .isInstanceOf(InvalidTokenException.class);

        PasswordResetToken disabled = token(user(false));
        when(resetRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(disabled));
        when(resetRepository.consumeIfUsable(disabled.getId(), NOW)).thenReturn(1);
        assertThatThrownBy(() -> service.reset(new ResetPasswordRequest("raw", "Brand9NewPass")))
                .isInstanceOf(InvalidTokenException.class);
        verify(sessionRepository, never()).revokeAllByUserId(any(), any());
    }

    private User user(boolean active) {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail("ana@example.com");
        user.setFullName("Ana Cruz");
        user.setPasswordHash(passwordService.hash("Old1Password"));
        user.setActive(active);
        return user;
    }

    private static PasswordResetToken token(User user) {
        PasswordResetToken token = new PasswordResetToken();
        token.setId(UUID.randomUUID());
        token.setUser(user);
        return token;
    }
}