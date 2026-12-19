package com.accart.auth.service;

import com.accart.auth.dto.request.ChangePasswordRequest;
import com.accart.auth.dto.request.RegisterRequest;
import com.accart.auth.dto.request.ResetPasswordRequest;
import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.exception.AuthException;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.repository.UserSessionRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Instant;
import java.util.UUID;

@Service
@RequiredArgsConstructor
public class DefaultAccountService implements AccountService {
    private final UserRepository users;
    private final UserSessionRepository sessions;
    private final PasswordEncoder passwords;
    private final AccountLinks links;
    private final TransactionTemplate transactions;

    @Override
    public void register(RegisterRequest request) {
        checkPassword(request.email(), request.password());
        // Pay the same BCrypt cost for duplicate requests without changing an existing account.
        String hash = passwords.encode(request.password());
        if (users.existsByEmail(request.email())) {
            return;
        }
        try {
            transactions.executeWithoutResult(status -> {
                User user = new User();
                user.setFullName(request.fullName().strip());
                user.setEmail(request.email());
                user.setPasswordHash(hash);
                user.setPhone(request.phone());
                users.saveAndFlush(user);
                links.sendVerification(user);
            });
        } catch (DataIntegrityViolationException ex) {
            // A concurrent signup may have won the unique constraint. Check only after rollback.
            if (!users.existsByEmail(request.email())) {
                throw ex;
            }
        }
    }

    @Override
    @Transactional
    public void verify(String token, String password) {
        User user = links.consumeVerification(token);
        // Never activate a password planted by someone else using the mailbox owner's address.
        if (user.getPasswordHash() == null || !passwords.matches(password, user.getPasswordHash())) {
            throw new AuthException(HttpStatus.BAD_REQUEST, "INVALID_TOKEN", "Check the link and registration password.");
        }
        user.setEmailVerified(true);
    }

    @Override
    @Transactional
    public void resend(String email) {
        users.findLockedByEmail(email)
                .filter(user -> user.isActive() && !user.isEmailVerified())
                .ifPresent(links::sendVerification);
    }

    @Override
    @Transactional
    public void forgot(String email) {
        users.findLockedByEmail(email)
                .filter(user -> user.isActive() && user.getPasswordHash() != null)
                .ifPresent(links::sendReset);
    }

    @Override
    @Transactional
    public void reset(ResetPasswordRequest request) {
        User user = links.consumeReset(request.token());
        replacePassword(user, request.newPassword());
        // The mailbox owner can also recover a pending registration by choosing a new password.
        user.setEmailVerified(true);
    }

    @Override
    @Transactional
    public void change(UUID userId, UUID sessionId, ChangePasswordRequest request) {
        User user = users.findLockedById(userId)
                .filter(User::isActive).filter(User::isEmailVerified)
                .orElseThrow(DefaultAccountService::invalidSession);
        sessions.findWithUserById(sessionId)
                .filter(UserSession::isActive)
                .filter(session -> userId.equals(session.getUser().getId()))
                .orElseThrow(DefaultAccountService::invalidSession);
        if (user.getPasswordHash() == null || !passwords.matches(request.currentPassword(), user.getPasswordHash())) {
            throw new AuthException(HttpStatus.BAD_REQUEST, "INVALID_CURRENT_PASSWORD", "Incorrect current password.");
        }
        if (request.currentPassword().equals(request.newPassword())) {
            throw new AuthException(HttpStatus.BAD_REQUEST, "PASSWORD_UNCHANGED", "Choose a different password.");
        }
        replacePassword(user, request.newPassword());
    }

    private void replacePassword(User user, String newPassword) {
        checkPassword(user.getEmail(), newPassword);
        user.setPasswordHash(passwords.encode(newPassword));
        Instant now = Instant.now();
        links.invalidateResets(user.getId(), now);
        sessions.revokeAll(user.getId(), now);
    }

    private static void checkPassword(String email, String password) {
        if (password.equalsIgnoreCase(email) || password.equalsIgnoreCase(email.substring(0, email.lastIndexOf('@')))) {
            throw new AuthException(HttpStatus.BAD_REQUEST, "WEAK_PASSWORD", "Choose a password unrelated to the email.");
        }
    }

    private static AuthException invalidSession() {
        return new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_SESSION", "Please sign in again.");
    }
}
