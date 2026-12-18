package com.accart.auth.service;

import com.accart.auth.dto.request.ResendVerificationRequest;
import com.accart.auth.dto.request.VerifyEmailRequest;
import com.accart.auth.dto.response.MessageResponse;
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
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;

@Service
public class EmailVerificationService {

    private final UserRepository userRepository;
    private final EmailVerificationTokenRepository tokenRepository;
    private final OneTimeTokenIssuer tokenIssuer;
    private final OpaqueTokenGenerator tokenGenerator;
    private final AuthMailSender mailSender;
    private final AfterCommitExecutor afterCommit;
    private final Clock clock;

    public EmailVerificationService(UserRepository userRepository,
                                    EmailVerificationTokenRepository tokenRepository,
                                    OneTimeTokenIssuer tokenIssuer,
                                    OpaqueTokenGenerator tokenGenerator,
                                    AuthMailSender mailSender,
                                    AfterCommitExecutor afterCommit,
                                    Clock clock) {
        this.userRepository = userRepository;
        this.tokenRepository = tokenRepository;
        this.tokenIssuer = tokenIssuer;
        this.tokenGenerator = tokenGenerator;
        this.mailSender = mailSender;
        this.afterCommit = afterCommit;
        this.clock = clock;
    }

    @Transactional
    public MessageResponse verify(VerifyEmailRequest request) {
        Instant now = clock.instant();
        EmailVerificationToken token = tokenRepository
                .findByTokenHash(tokenGenerator.hash(request.token()))
                .orElseThrow(InvalidTokenException::new);

        // Atomic single-use gate: only one concurrent caller gets 1 here.
        if (tokenRepository.consumeIfUsable(token.getId(), now) == 0) {
            throw new InvalidTokenException();
        }

        User user = token.getUser();
        if (token.isEmailChange()) {
            return completeEmailChange(user, token.getNewEmail(), now);
        }

        user.setEmailVerified(true);
        tokenRepository.invalidatePendingSignupTokens(user.getId(), now);
        return new MessageResponse(AuthMessages.EMAIL_VERIFIED);
    }

    @Transactional
    public MessageResponse resend(ResendVerificationRequest request) {
        userRepository.findByEmail(request.email())
                .filter(user -> user.isActive() && !user.isEmailVerified())
                .filter(user -> !tokenIssuer.isVerificationCoolingDown(user.getId()))
                .ifPresent(user -> {
                    IssuedToken token = tokenIssuer.issueSignupToken(user);
                    String email = user.getEmail();
                    String fullName = user.getFullName();
                    afterCommit.execute(() -> mailSender.sendVerificationEmail(email, fullName, token.value()));
                });
        return new MessageResponse(AuthMessages.VERIFICATION_RESENT);
    }

    private MessageResponse completeEmailChange(User user, String newEmail, Instant now) {
        String oldEmail = user.getEmail();
        String fullName = user.getFullName();

        if (userRepository.existsByEmail(newEmail)) {
            throw new EmailAlreadyRegisteredException();
        }
        user.setEmail(newEmail);
        user.setEmailVerified(true);
        try {
            userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException raceOnUniqueEmail) {
            throw new EmailAlreadyRegisteredException();
        }

        tokenRepository.invalidatePendingEmailChangeTokens(user.getId(), now);
        afterCommit.execute(() -> mailSender.sendEmailChangedNotification(oldEmail, fullName, newEmail));
        return new MessageResponse(AuthMessages.EMAIL_CHANGED);
    }
}