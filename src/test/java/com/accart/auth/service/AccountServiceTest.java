package com.accart.auth.service;

import com.accart.auth.dto.request.ChangeEmailRequest;
import com.accart.auth.dto.request.ChangePasswordRequest;
import com.accart.auth.entity.User;
import com.accart.auth.exception.EmailAlreadyRegisteredException;
import com.accart.auth.exception.InvalidCurrentPasswordException;
import com.accart.auth.exception.PasswordUnchangedException;
import com.accart.auth.mapper.UserMapper;
import com.accart.auth.notification.AuthMailSender;
import com.accart.auth.repository.PasswordResetTokenRepository;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.AuthenticatedUser;
import com.accart.auth.security.IssuedToken;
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

class AccountServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");
    private static final String PASSWORD = "Correct1Horse";

    private final UserRepository userRepository = mock(UserRepository.class);
    private final UserSessionRepository sessionRepository = mock(UserSessionRepository.class);
    private final PasswordResetTokenRepository resetRepository = mock(PasswordResetTokenRepository.class);
    private final OneTimeTokenIssuer tokenIssuer = mock(OneTimeTokenIssuer.class);
    private final AuthMailSender mailSender = mock(AuthMailSender.class);
    private final PasswordService passwordService = new PasswordService(new BCryptPasswordEncoder(4));
    private final AccountService service = new AccountService(
            userRepository, sessionRepository, resetRepository, passwordService, tokenIssuer,
            mock(SessionService.class), mailSender, new AfterCommitExecutor(), new UserMapper(),
            Clock.fixed(NOW, ZoneOffset.UTC));

    private final User user = user();
    private final AuthenticatedUser principal = new AuthenticatedUser(user.getId(), UUID.randomUUID());

    AccountServiceTest() {
        when(userRepository.findById(user.getId())).thenReturn(Optional.of(user));
    }

    @Test
    void changePasswordKeepsTheCurrentSessionAndRevokesTheRest() {
        service.changePassword(principal, new ChangePasswordRequest(PASSWORD, "Brand9NewPass"));

        assertThat(passwordService.matches("Brand9NewPass", user.getPasswordHash())).isTrue();
        verify(sessionRepository).revokeAllByUserIdExcept(user.getId(), principal.sessionId(), NOW);
        verify(resetRepository).invalidatePendingTokens(user.getId(), NOW);
        verify(mailSender).sendPasswordChangedNotification("ana@example.com", "Ana Cruz");
    }

    @Test
    void changePasswordRejectsAWrongCurrentPasswordAndAnUnchangedOne() {
        assertThatThrownBy(() -> service.changePassword(principal, new ChangePasswordRequest("Wrong1Horse", "Brand9NewPass")))
                .isInstanceOf(InvalidCurrentPasswordException.class);
        assertThatThrownBy(() -> service.changePassword(principal, new ChangePasswordRequest(PASSWORD, PASSWORD)))
                .isInstanceOf(PasswordUnchangedException.class);
        verify(sessionRepository, never()).revokeAllByUserIdExcept(any(), any(), any());
    }

    @Test
    void emailChangeSendsTheLinkToTheNewAddressOnly() {
        when(userRepository.existsByEmail("new@example.com")).thenReturn(false);
        when(tokenIssuer.isVerificationCoolingDown(user.getId())).thenReturn(false);
        when(tokenIssuer.issueEmailChangeToken(user, "new@example.com"))
                .thenReturn(new IssuedToken("change-token", new byte[32]));

        service.requestEmailChange(principal, new ChangeEmailRequest("New@Example.com", PASSWORD));

        verify(mailSender).sendEmailChangeVerification("new@example.com", "Ana Cruz", "change-token");
        assertThat(user.getEmail()).isEqualTo("ana@example.com"); // unchanged until the link is confirmed
    }

    @Test
    void emailChangeNeedsThePasswordAndAFreeAddress() {
        assertThatThrownBy(() -> service.requestEmailChange(principal, new ChangeEmailRequest("new@example.com", "Wrong1Horse")))
                .isInstanceOf(InvalidCurrentPasswordException.class);

        when(userRepository.existsByEmail("taken@example.com")).thenReturn(true);
        assertThatThrownBy(() -> service.requestEmailChange(principal, new ChangeEmailRequest("taken@example.com", PASSWORD)))
                .isInstanceOf(EmailAlreadyRegisteredException.class);
    }

    private User user() {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail("ana@example.com");
        user.setFullName("Ana Cruz");
        user.setPasswordHash(passwordService.hash(PASSWORD));
        return user;
    }
}