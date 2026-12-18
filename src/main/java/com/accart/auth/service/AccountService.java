package com.accart.auth.service;

import com.accart.auth.dto.request.ChangeEmailRequest;
import com.accart.auth.dto.request.ChangePasswordRequest;
import com.accart.auth.dto.response.MessageResponse;
import com.accart.auth.dto.response.UserResponse;
import com.accart.auth.entity.User;
import com.accart.auth.exception.AccountDisabledException;
import com.accart.auth.exception.EmailAlreadyRegisteredException;
import com.accart.auth.exception.InvalidCurrentPasswordException;
import com.accart.auth.exception.InvalidSessionException;
import com.accart.auth.exception.PasswordUnchangedException;
import com.accart.auth.exception.TooManyRequestsException;
import com.accart.auth.mapper.UserMapper;
import com.accart.auth.notification.AuthMailSender;
import com.accart.auth.repository.PasswordResetTokenRepository;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.AuthenticatedUser;
import com.accart.auth.security.IssuedToken;
import com.accart.auth.security.PasswordService;
import com.accart.auth.util.AfterCommitExecutor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;

@Service
public class AccountService {

    private final UserRepository userRepository;
    private final UserSessionRepository sessionRepository;
    private final PasswordResetTokenRepository resetRepository;
    private final PasswordService passwordService;
    private final OneTimeTokenIssuer tokenIssuer;
    private final SessionService sessionService;
    private final AuthMailSender mailSender;
    private final AfterCommitExecutor afterCommit;
    private final UserMapper userMapper;
    private final Clock clock;

    public AccountService(UserRepository userRepository,
                          UserSessionRepository sessionRepository,
                          PasswordResetTokenRepository resetRepository,
                          PasswordService passwordService,
                          OneTimeTokenIssuer tokenIssuer,
                          SessionService sessionService,
                          AuthMailSender mailSender,
                          AfterCommitExecutor afterCommit,
                          UserMapper userMapper,
                          Clock clock) {
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.resetRepository = resetRepository;
        this.passwordService = passwordService;
        this.tokenIssuer = tokenIssuer;
        this.sessionService = sessionService;
        this.mailSender = mailSender;
        this.afterCommit = afterCommit;
        this.userMapper = userMapper;
        this.clock = clock;
    }

    @Transactional(readOnly = true)
    public UserResponse getCurrentUser(AuthenticatedUser principal) {
        return userMapper.toResponse(loadActiveUser(principal));
    }

    @Transactional
    public MessageResponse changePassword(AuthenticatedUser principal, ChangePasswordRequest request) {
        User user = loadActiveUser(principal);

        if (!passwordService.matches(request.currentPassword(), user.getPasswordHash())) {
            throw new InvalidCurrentPasswordException();
        }
        if (request.currentPassword().equals(request.newPassword())) {
            throw new PasswordUnchangedException();
        }

        Instant now = clock.instant();
        user.setPasswordHash(passwordService.hash(request.newPassword()));
        sessionRepository.revokeAllByUserIdExcept(user.getId(), principal.sessionId(), now);
        resetRepository.invalidatePendingTokens(user.getId(), now); // old reset links must die too

        String email = user.getEmail();
        String fullName = user.getFullName();
        afterCommit.execute(() -> mailSender.sendPasswordChangedNotification(email, fullName));
        return new MessageResponse(AuthMessages.PASSWORD_CHANGED);
    }

    @Transactional
    public MessageResponse requestEmailChange(AuthenticatedUser principal, ChangeEmailRequest request) {
        User user = loadActiveUser(principal);

        if (!passwordService.matches(request.currentPassword(), user.getPasswordHash())) {
            throw new InvalidCurrentPasswordException();
        }
        String newEmail = request.newEmail();
        if (newEmail.equals(user.getEmail())) {
            return new MessageResponse(AuthMessages.EMAIL_CHANGE_REQUESTED); // nothing to change
        }
        if (userRepository.existsByEmail(newEmail)) {
            throw new EmailAlreadyRegisteredException();
        }
        if (tokenIssuer.isVerificationCoolingDown(user.getId())) {
            throw new TooManyRequestsException(tokenIssuer.cooldown());
        }

        IssuedToken token = tokenIssuer.issueEmailChangeToken(user, newEmail);
        String fullName = user.getFullName();
        afterCommit.execute(() -> mailSender.sendEmailChangeVerification(newEmail, fullName, token.value()));
        return new MessageResponse(AuthMessages.EMAIL_CHANGE_REQUESTED);
    }

    private User loadActiveUser(AuthenticatedUser principal) {
        sessionService.requireActiveSession(principal);
        User user = userRepository.findById(principal.userId()).orElseThrow(InvalidSessionException::new);
        if (!user.isActive()) {
            throw new AccountDisabledException();
        }
        return user;
    }
}