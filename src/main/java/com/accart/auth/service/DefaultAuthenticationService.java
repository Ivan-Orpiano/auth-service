package com.accart.auth.service;

import com.accart.auth.dto.request.LoginRequest;
import com.accart.auth.dto.response.UserResponse;
import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.exception.AuthException;
import com.accart.auth.exception.InvalidRefreshTokenException;
import com.accart.auth.mapper.UserMapper;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.AccessTokens;
import com.accart.auth.security.OpaqueTokens;
import com.accart.auth.security.RequestLimits;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpStatus;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import org.springframework.util.Assert;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

@Service
public class DefaultAuthenticationService implements AuthenticationService {
    private final UserRepository users;
    private final UserSessionRepository sessions;
    private final PasswordEncoder passwords;
    private final AccessTokens tokens;
    private final RequestLimits limits;
    private final UserMapper mapper;
    private final TransactionTemplate transactions;
    private final Duration refreshTtl;
    private final String dummyHash;

    public DefaultAuthenticationService(UserRepository users, UserSessionRepository sessions, PasswordEncoder passwords,
                                        AccessTokens tokens, RequestLimits limits, UserMapper mapper,
                                        TransactionTemplate transactions,
                                        @Value("${accart.auth.tokens.refresh-ttl}") Duration refreshTtl) {
        Assert.isTrue(refreshTtl.toSeconds() > 0, "Refresh lifetime must be at least one second");
        this.users = users;
        this.sessions = sessions;
        this.passwords = passwords;
        this.tokens = tokens;
        this.limits = limits;
        this.mapper = mapper;
        this.transactions = transactions;
        this.refreshTtl = refreshTtl;
        this.dummyHash = passwords.encode(OpaqueTokens.generate());
    }

    @Override
    public Grant login(LoginRequest request, Client client) {
        limits.checkLoginIp(client.ip());
        // Hold the per-email counter lock through the password check. A failure must commit its increment.
        Grant result = transactions.execute(status -> {
            limits.checkLoginEmail(request.email());
            User user = users.findLockedByEmail(request.email()).orElse(null);
            String hash = user == null ? null : user.getPasswordHash();
            boolean valid = passwords.matches(request.password(), hash == null ? dummyHash : hash);
            if (!valid || hash == null || !user.isActive() || !user.isEmailVerified()) {
                return null;
            }
            limits.clearLogin(request.email());
            user.setLastLoginAt(Instant.now());
            return issue(user, UUID.randomUUID(), client);
        });
        if (result == null) {
            throw new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_CREDENTIALS", "Invalid email or password");
        }
        return result;
    }

    @Override
    @Transactional(noRollbackFor = InvalidRefreshTokenException.class)
    public Grant refresh(String token, Client client) {
        UserSession previous = lockedSession(token).orElseThrow(InvalidRefreshTokenException::new);
        User user = previous.getUser();
        if (!previous.isActive() || !user.isActive() || !user.isEmailVerified()) {
            // Commit family revocation even when rejecting replay with 401.
            sessions.revokeFamily(previous.getFamilyId(), Instant.now());
            throw new InvalidRefreshTokenException();
        }
        previous.revoke();
        return issue(user, previous.getFamilyId(), client);
    }

    @Override
    @Transactional
    public void logout(String token) {
        lockedSession(token).ifPresent(session -> sessions.revokeFamily(session.getFamilyId(), Instant.now()));
    }

    private Optional<UserSession> lockedSession(String token) {
        if (token == null || !token.matches("[A-Za-z0-9_-]{43}")) {
            return Optional.empty();
        }
        byte[] hash = OpaqueTokens.hash(token);
        // Acquire locks in the same order as password changes and resets.
        return sessions.findOwner(hash).flatMap(users::findLockedById)
                .flatMap(user -> sessions.findLockedByTokenHash(hash));
    }

    private Grant issue(User user, UUID family, Client client) {
        String raw = OpaqueTokens.generate();
        UserSession session = new UserSession();
        session.setFamilyId(family);
        session.setUser(user);
        session.setTokenHash(OpaqueTokens.hash(raw));
        session.setIpAddressText(client.ip());
        session.setUserAgent(client.userAgent());
        session.setExpiresAt(Instant.now().plus(refreshTtl));
        sessions.save(session);
        return new Grant(tokens.issue(session), raw, refreshTtl.toSeconds());
    }

    @Override
    public UserResponse me(UUID userId) {
        return users.findById(userId).map(mapper::toResponse)
                .orElseThrow(() -> new AuthException(HttpStatus.UNAUTHORIZED, "INVALID_SESSION", "Please sign in again."));
    }

    @Override
    public long userCount() {
        return users.count();
    }
}
