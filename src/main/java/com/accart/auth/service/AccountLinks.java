package com.accart.auth.service;

import com.accart.auth.entity.EmailVerificationToken;
import com.accart.auth.entity.PasswordResetToken;
import com.accart.auth.entity.User;
import com.accart.auth.exception.AuthException;
import com.accart.auth.notification.AccountMail;
import com.accart.auth.repository.EmailVerificationTokenRepository;
import com.accart.auth.repository.PasswordResetTokenRepository;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.security.OpaqueTokens;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.ApplicationEventPublisher;
import org.springframework.http.HttpStatus;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static com.accart.auth.notification.AccountMail.Purpose.PASSWORD_RESET;
import static com.accart.auth.notification.AccountMail.Purpose.VERIFICATION;

@Component
class AccountLinks {
    private final UserRepository users;
    private final EmailVerificationTokenRepository verifications;
    private final PasswordResetTokenRepository resets;
    private final ApplicationEventPublisher events;
    private final Duration verificationTtl;
    private final Duration resetTtl;
    private final Duration cooldown;

    AccountLinks(UserRepository users, EmailVerificationTokenRepository verifications,
                 PasswordResetTokenRepository resets, ApplicationEventPublisher events,
                 @Value("${accart.auth.tokens.email-verification-ttl}") Duration verificationTtl,
                 @Value("${accart.auth.tokens.password-reset-ttl}") Duration resetTtl,
                 @Value("${accart.auth.email.resend-cooldown}") Duration cooldown) {
        Assert.isTrue(verificationTtl.isPositive() && resetTtl.isPositive(), "Link lifetimes must be positive");
        Assert.isTrue(!cooldown.isNegative(), "The resend cooldown cannot be negative");
        this.users = users;
        this.verifications = verifications;
        this.resets = resets;
        this.events = events;
        this.verificationTtl = verificationTtl;
        this.resetTtl = resetTtl;
        this.cooldown = cooldown;
    }

    void sendVerification(User user) {
        Instant now = Instant.now();
        if (verifications.existsByUserIdAndNewEmailIsNullAndCreatedAtAfter(user.getId(), now.minus(cooldown))) {
            return;
        }
        verifications.invalidateAll(user.getId(), now);
        String raw = OpaqueTokens.generate();
        EmailVerificationToken token = new EmailVerificationToken();
        token.setUser(user);
        token.setTokenHash(OpaqueTokens.hash(raw));
        token.setExpiresAt(now.plus(verificationTtl));
        verifications.save(token);
        events.publishEvent(new AccountMail(VERIFICATION, user.getEmail(), raw, verificationTtl));
    }

    void sendReset(User user) {
        Instant now = Instant.now();
        if (resets.existsByUserIdAndCreatedAtAfter(user.getId(), now.minus(cooldown))) {
            return;
        }
        resets.invalidateAll(user.getId(), now);
        String raw = OpaqueTokens.generate();
        PasswordResetToken token = new PasswordResetToken();
        token.setUser(user);
        token.setTokenHash(OpaqueTokens.hash(raw));
        token.setExpiresAt(now.plus(resetTtl));
        resets.save(token);
        events.publishEvent(new AccountMail(PASSWORD_RESET, user.getEmail(), raw, resetTtl));
    }

    // Lock the account before updating its tokens, in the same order as resend and password change.
    User consumeVerification(String raw) {
        byte[] hash = OpaqueTokens.hash(raw);
        User user = lockOwner(verifications.findOwner(hash));
        if (user.isEmailVerified() || verifications.consume(user.getId(), hash, Instant.now()) != 1) {
            throw invalidLink();
        }
        return user;
    }

    User consumeReset(String raw) {
        byte[] hash = OpaqueTokens.hash(raw);
        User user = lockOwner(resets.findOwner(hash));
        if (user.getPasswordHash() == null
                || resets.consume(user.getId(), hash, Instant.now()) != 1) {
            throw invalidLink();
        }
        return user;
    }

    void invalidateResets(UUID userId, Instant now) {
        resets.invalidateAll(userId, now);
    }

    private User lockOwner(Optional<UUID> owner) {
        return owner.flatMap(users::findLockedById).filter(User::isActive).orElseThrow(AccountLinks::invalidLink);
    }

    private static AuthException invalidLink() {
        return new AuthException(HttpStatus.BAD_REQUEST, "INVALID_TOKEN", "This link is invalid or has expired.");
    }
}
