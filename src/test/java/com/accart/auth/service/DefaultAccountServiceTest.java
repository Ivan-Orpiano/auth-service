package com.accart.auth.service;

import com.accart.auth.dto.request.ChangePasswordRequest;
import com.accart.auth.dto.request.RegisterRequest;
import com.accart.auth.dto.request.ResetPasswordRequest;
import com.accart.auth.entity.EmailVerificationToken;
import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.exception.AuthException;
import com.accart.auth.notification.AccountMail;
import com.accart.auth.repository.EmailVerificationTokenRepository;
import com.accart.auth.repository.PasswordResetTokenRepository;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.OpaqueTokens;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.verifyNoInteractions;
import static org.mockito.Mockito.when;

class DefaultAccountServiceTest {
    private final UserRepository users = mock(UserRepository.class);
    private final UserSessionRepository sessions = mock(UserSessionRepository.class);
    private final PasswordEncoder passwords = mock(PasswordEncoder.class);
    private final EmailVerificationTokenRepository verifications = mock(EmailVerificationTokenRepository.class);
    private final PasswordResetTokenRepository resets = mock(PasswordResetTokenRepository.class);
    private final ApplicationEventPublisher events = mock(ApplicationEventPublisher.class);
    private final AccountLinks links = new AccountLinks(users, verifications, resets, events,
            Duration.ofHours(1), Duration.ofMinutes(30), Duration.ofMinutes(1));
    private final AccountService service = new DefaultAccountService(users, sessions, passwords, links,
            new TransactionTemplate(mock(PlatformTransactionManager.class)));
    private final RegisterRequest signup = new RegisterRequest("ana@example.com", "Autumn-rain-729!", "Ana", null);

    @Test
    void registrationStoresOnlyTheEncodedPasswordAndLinkDigest() {
        when(passwords.encode(signup.password())).thenReturn("encoded");
        service.register(signup);

        var account = ArgumentCaptor.forClass(User.class);
        var token = ArgumentCaptor.forClass(EmailVerificationToken.class);
        var event = ArgumentCaptor.forClass(AccountMail.class);
        verify(users).saveAndFlush(account.capture());
        verify(verifications).save(token.capture());
        verify(events).publishEvent(event.capture());
        assertThat(account.getValue().getPasswordHash()).isEqualTo("encoded");
        assertThat(account.getValue().isEmailVerified()).isFalse();
        assertThat(account.getValue().isSuperuser()).isFalse();
        assertThat(token.getValue().getUser()).isSameAs(account.getValue());
        assertThat(token.getValue().getTokenHash()).containsExactly(OpaqueTokens.hash(event.getValue().token()));
        assertThat(event.getValue().recipient()).isEqualTo(signup.email());
        assertThat(event.getValue().purpose()).isEqualTo(AccountMail.Purpose.VERIFICATION);
        assertThat(event.getValue().toString()).doesNotContain(event.getValue().token());
    }

    @Test
    void duplicateRegistrationPaysHashCostButNeverOverwritesCredentials() {
        when(users.existsByEmail(signup.email())).thenReturn(true);
        service.register(signup);
        verify(passwords).encode(signup.password());
        verify(users, never()).saveAndFlush(any());
        verifyNoInteractions(verifications, events);
    }

    @Test
    void concurrentDuplicateAndUnrelatedDataErrorsAreDistinguishedAfterRollback() {
        when(users.existsByEmail(signup.email())).thenReturn(false, true, false, false);
        when(users.saveAndFlush(any())).thenThrow(new DataIntegrityViolationException("constraint"));
        service.register(signup);
        assertThatThrownBy(() -> service.register(signup)).isInstanceOf(DataIntegrityViolationException.class);
        verifyNoInteractions(events);
    }

    @Test
    void resetRequestsForUnknownOrDisabledAccountsDoNotSendMail() {
        User user = verifiedUser();
        user.setActive(false);
        when(users.findLockedByEmail(signup.email())).thenReturn(Optional.of(user));
        service.forgot(signup.email());
        service.forgot("missing@example.com");
        verifyNoInteractions(resets, events);
    }

    @Test
    void cooldownDoesNotInvalidateThePreviousLink() {
        User user = verifiedUser();
        when(users.findLockedByEmail(signup.email())).thenReturn(Optional.of(user));
        when(resets.existsByUserIdAndCreatedAtAfter(eq(user.getId()), any())).thenReturn(true);
        service.forgot(signup.email());
        verify(resets, never()).invalidateAll(any(), any());
        verifyNoInteractions(events);
    }

    @Test
    void resetLosingARaceToAnotherConsumerCannotChangeCredentials() {
        User user = verifiedUser();
        String raw = OpaqueTokens.generate();
        when(resets.findOwner(OpaqueTokens.hash(raw))).thenReturn(Optional.of(user.getId()));
        when(users.findLockedById(user.getId())).thenReturn(Optional.of(user));
        when(resets.consume(eq(user.getId()), eq(OpaqueTokens.hash(raw)), any())).thenReturn(0);
        assertThatThrownBy(() -> service.reset(new ResetPasswordRequest(raw, signup.password())))
                .isInstanceOf(AuthException.class);
        assertThat(user.getPasswordHash()).isEqualTo("original");
        verifyNoInteractions(sessions, passwords);
    }

    @Test
    void successfulResetInvalidatesEverySessionAndOutstandingReset() {
        User user = verifiedUser();
        String raw = OpaqueTokens.generate();
        when(resets.findOwner(OpaqueTokens.hash(raw))).thenReturn(Optional.of(user.getId()));
        when(users.findLockedById(user.getId())).thenReturn(Optional.of(user));
        when(resets.consume(eq(user.getId()), eq(OpaqueTokens.hash(raw)), any())).thenReturn(1);
        when(passwords.encode(signup.password())).thenReturn("replacement");
        service.reset(new ResetPasswordRequest(raw, signup.password()));
        assertThat(user.getPasswordHash()).isEqualTo("replacement");
        verify(sessions).revokeAll(eq(user.getId()), any());
        verify(resets).invalidateAll(eq(user.getId()), any());
    }

    @Test
    void passwordChangeRechecksTheSessionAfterLockingTheUser() {
        User user = verifiedUser();
        UserSession session = new UserSession();
        session.setId(UUID.randomUUID());
        session.setUser(user);
        session.setExpiresAt(Instant.now().plusSeconds(60));
        session.revoke();
        when(users.findLockedById(user.getId())).thenReturn(Optional.of(user));
        when(sessions.findWithUserById(session.getId())).thenReturn(Optional.of(session));
        var request = new ChangePasswordRequest(signup.password(), "Another-valid-password!");
        assertThatThrownBy(() -> service.change(user.getId(), session.getId(), request))
                .isInstanceOf(AuthException.class);
        verifyNoInteractions(passwords, resets);
    }

    private User verifiedUser() {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail(signup.email());
        user.setEmailVerified(true);
        user.setPasswordHash("original");
        return user;
    }
}
