package com.accart.auth.service;

import com.accart.auth.dto.request.ForgotPasswordRequest;
import com.accart.auth.dto.request.ResetPasswordRequest;
import com.accart.auth.dto.response.MessageResponse;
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
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;

@Service
public class PasswordResetService {

    private final UserRepository userRepository;
    private final PasswordResetTokenRepository resetRepository;
    private final UserSessionRepository sessionRepository;
    private final OneTimeTokenIssuer tokenIssuer;
    private final OpaqueTokenGenerator tokenGenerator;
    private final PasswordService passwordService;
    private final AuthMailSender mailSender;
    private final AfterCommitExecutor afterCommit;
    private final Clock clock;

    public PasswordResetService(UserRepository userRepository,
                                PasswordResetTokenRepository resetRepository,
                                UserSessionRepository sessionRepository,
                                OneTimeTokenIssuer tokenIssuer,
                                OpaqueTokenGenerator tokenGenerator,
                                PasswordService passwordService,
                                AuthMailSender mailSender,
                                AfterCommitExecutor afterCommit,
                                Clock clock) {
        this.userRepository = userRepository;
        this.resetRepository = resetRepository;
        this.sessionRepository = sessionRepository;
        this.tokenIssuer = tokenIssuer;
        this.tokenGenerator = tokenGenerator;
        this.passwordService = passwordService;
        this.mailSender = mailSender;
        this.afterCommit = afterCommit;
        this.clock = clock;
    }

    @Transactional
    public MessageResponse requestReset(ForgotPasswordRequest request) {
        userRepository.findByEmail(request.email())
                .filter(User::isActive)
                // Per-account throttling is silent on purpose: a 429 here would reveal the account exists.
                .filter(user -> !tokenIssuer.isPasswordResetCoolingDown(user.getId()))
                .ifPresent(user -> {
                    IssuedToken token = tokenIssuer.issuePasswordResetToken(user);
                    String email = user.getEmail();
                    String fullName = user.getFullName();
                    afterCommit.execute(() -> mailSender.sendPasswordResetEmail(email, fullName, token.value()));
                });
        return new MessageResponse(AuthMessages.PASSWORD_RESET_REQUESTED);
    }

    @Transactional
    public MessageResponse reset(ResetPasswordRequest request) {
        Instant now = clock.instant();
        PasswordResetToken token = resetRepository
                .findByTokenHash(tokenGenerator.hash(request.token()))
                .orElseThrow(InvalidTokenException::new);

        if (resetRepository.consumeIfUsable(token.getId(), now) == 0) {
            throw new InvalidTokenException();
        }

        User user = token.getUser();
        if (!user.isActive()) {
            throw new InvalidTokenException();
        }

        user.setPasswordHash(passwordService.hash(request.newPassword()));
        user.setEmailVerified(true); // the token proved control of the mailbox
        resetRepository.invalidatePendingTokens(user.getId(), now);
        sessionRepository.revokeAllByUserId(user.getId(), now);

        String email = user.getEmail();
        String fullName = user.getFullName();
        afterCommit.execute(() -> mailSender.sendPasswordChangedNotification(email, fullName));
        return new MessageResponse(AuthMessages.PASSWORD_RESET_DONE);
    }
}