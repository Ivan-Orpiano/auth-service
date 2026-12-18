package com.accart.auth.service;

import com.accart.auth.dto.request.ResendVerificationRequest;
import com.accart.auth.dto.request.VerifyEmailRequest;
import com.accart.auth.entity.EmailVerificationToken;
import com.accart.auth.entity.User;
import com.accart.auth.exception.EmailAlreadyRegisteredException;
import com.accart.auth.exception.InvalidTokenException;
import com.accart.auth.notification.AuthMailSender;
import com.accart.auth.repository.EmailVerificationTokenRepository;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.security.IssuedToken;
import com.accart.auth.security.OpaqueTokenGenerator;
import com.accart.auth.util.AfterCommitExecutor;
import org.junit.jupiter.api.Test;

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

class EmailVerificationServiceTest {

    private static final Instant NOW = Instant.parse("2026-12-17T10:00:00Z");

    private final UserRepository userRepository = mock(UserRepository.class);
    private final EmailVerificationTokenRepository tokenRepository = mock(EmailVerificationTokenRepository.class);
    private final OneTimeTokenIssuer tokenIssuer = mock(OneTimeTokenIssuer.class);
    private final AuthMailSender mailSender = mock(AuthMailSender.class);
    private final EmailVerificationService service = new EmailVerificationService(
            userRepository, tokenRepository, tokenIssuer, new OpaqueTokenGenerator(), mailSender,
            new AfterCommitExecutor(), Clock.fixed(NOW, ZoneOffset.UTC));

    @Test
    void verifyingASignupTokenMarksTheEmailVerified() {
        User user = user(false);
        EmailVerificationToken token = token(user, null);
        when(tokenRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(token));
        when(tokenRepository.consumeIfUsable(token.getId(), NOW)).thenReturn(1);

        assertThat(service.verify(new VerifyEmailRequest("raw")).message()).isEqualTo(AuthMessages.EMAIL_VERIFIED);
        assertThat(user.isEmailVerified()).isTrue();
    }

    @Test
    void unknownOrAlreadyUsedTokensAreRejectedTheSameWay() {
        when(tokenRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.empty());
        assertThatThrownBy(() -> service.verify(new VerifyEmailRequest("raw"))).isInstanceOf(InvalidTokenException.class);

        EmailVerificationToken used = token(user(false), null);
        when(tokenRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(used));
        when(tokenRepository.consumeIfUsable(used.getId(), NOW)).thenReturn(0);
        assertThatThrownBy(() -> service.verify(new VerifyEmailRequest("raw"))).isInstanceOf(InvalidTokenException.class);
    }

    @Test
    void confirmingAnEmailChangeSwitchesTheAddressAndNotifiesTheOldOne() {
        User user = user(true);
        EmailVerificationToken token = token(user, "new@example.com");
        when(tokenRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(token));
        when(tokenRepository.consumeIfUsable(token.getId(), NOW)).thenReturn(1);
        when(userRepository.existsByEmail("new@example.com")).thenReturn(false);

        service.verify(new VerifyEmailRequest("raw"));

        assertThat(user.getEmail()).isEqualTo("new@example.com");
        verify(mailSender).sendEmailChangedNotification("ana@example.com", "Ana Cruz", "new@example.com");
    }

    @Test
    void anEmailChangeToATakenAddressIsRejected() {
        EmailVerificationToken token = token(user(true), "taken@example.com");
        when(tokenRepository.findByTokenHash(any(byte[].class))).thenReturn(Optional.of(token));
        when(tokenRepository.consumeIfUsable(token.getId(), NOW)).thenReturn(1);
        when(userRepository.existsByEmail("taken@example.com")).thenReturn(true);

        assertThatThrownBy(() -> service.verify(new VerifyEmailRequest("raw")))
                .isInstanceOf(EmailAlreadyRegisteredException.class);
    }

    @Test
    void resendAlwaysGivesTheSameAnswerAndOnlyEmailsEligibleAccounts() {
        when(userRepository.findByEmail("ghost@example.com")).thenReturn(Optional.empty());
        when(userRepository.findByEmail("done@example.com")).thenReturn(Optional.of(user(true)));
        User pending = user(false);
        when(userRepository.findByEmail("ana@example.com")).thenReturn(Optional.of(pending));
        when(tokenIssuer.isVerificationCoolingDown(pending.getId())).thenReturn(false);
        when(tokenIssuer.issueSignupToken(pending)).thenReturn(new IssuedToken("fresh", new byte[32]));

        var unknown = service.resend(new ResendVerificationRequest("ghost@example.com"));
        var verified = service.resend(new ResendVerificationRequest("done@example.com"));
        var eligible = service.resend(new ResendVerificationRequest("ana@example.com"));

        assertThat(unknown).isEqualTo(verified).isEqualTo(eligible);
        verify(mailSender).sendVerificationEmail("ana@example.com", "Ana Cruz", "fresh");
        verify(mailSender, never()).sendVerificationEmail(org.mockito.ArgumentMatchers.eq("done@example.com"), any(), any());
    }

    private static User user(boolean verified) {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmail("ana@example.com");
        user.setFullName("Ana Cruz");
        user.setEmailVerified(verified);
        return user;
    }

    private static EmailVerificationToken token(User user, String newEmail) {
        EmailVerificationToken token = new EmailVerificationToken();
        token.setId(UUID.randomUUID());
        token.setUser(user);
        token.setNewEmail(newEmail);
        return token;
    }
}