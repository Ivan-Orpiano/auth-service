package com.accart.auth.service;

import com.accart.auth.config.AuthProperties;
import com.accart.auth.entity.EmailVerificationToken;
import com.accart.auth.entity.PasswordResetToken;
import com.accart.auth.entity.User;
import com.accart.auth.repository.EmailVerificationTokenRepository;
import com.accart.auth.repository.PasswordResetTokenRepository;
import com.accart.auth.security.IssuedToken;
import com.accart.auth.security.OpaqueTokenGenerator;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Component
public class OneTimeTokenIssuer {

    private final EmailVerificationTokenRepository verificationRepository;
    private final PasswordResetTokenRepository resetRepository;
    private final OpaqueTokenGenerator tokenGenerator;
    private final AuthProperties properties;
    private final Clock clock;

    public OneTimeTokenIssuer(EmailVerificationTokenRepository verificationRepository,
                              PasswordResetTokenRepository resetRepository,
                              OpaqueTokenGenerator tokenGenerator,
                              AuthProperties properties,
                              Clock clock) {
        this.verificationRepository = verificationRepository;
        this.resetRepository = resetRepository;
        this.tokenGenerator = tokenGenerator;
        this.properties = properties;
        this.clock = clock;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public IssuedToken issueSignupToken(User user) {
        Instant now = clock.instant();
        verificationRepository.invalidatePendingSignupTokens(user.getId(), now);
        return saveVerificationToken(user, null, now);
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public IssuedToken issueEmailChangeToken(User user, String newEmail) {
        Instant now = clock.instant();
        verificationRepository.invalidatePendingEmailChangeTokens(user.getId(), now);
        return saveVerificationToken(user, newEmail, now);
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public IssuedToken issuePasswordResetToken(User user) {
        Instant now = clock.instant();
        resetRepository.invalidatePendingTokens(user.getId(), now);

        IssuedToken issued = tokenGenerator.generate();
        PasswordResetToken token = new PasswordResetToken();
        token.setUser(user);
        token.setTokenHash(issued.hash());
        token.setExpiresAt(now.plus(properties.tokens().passwordResetTtl()));
        resetRepository.save(token);
        return issued;
    }

    @Transactional(readOnly = true)
    public boolean isVerificationCoolingDown(UUID userId) {
        return verificationRepository.countByUser_IdAndCreatedAtAfter(userId, coolDownStart()) > 0;
    }

    @Transactional(readOnly = true)
    public boolean isPasswordResetCoolingDown(UUID userId) {
        return resetRepository.countByUser_IdAndCreatedAtAfter(userId, coolDownStart()) > 0;
    }

    public Duration cooldown() {
        return properties.email().resendCooldown();
    }

    private Instant coolDownStart() {
        return clock.instant().minus(cooldown());
    }

    private IssuedToken saveVerificationToken(User user, String newEmail, Instant now) {
        IssuedToken issued = tokenGenerator.generate();
        EmailVerificationToken token = new EmailVerificationToken();
        token.setUser(user);
        token.setNewEmail(newEmail);
        token.setTokenHash(issued.hash());
        token.setExpiresAt(now.plus(properties.tokens().emailVerificationTtl()));
        verificationRepository.save(token);
        return issued;
    }
}