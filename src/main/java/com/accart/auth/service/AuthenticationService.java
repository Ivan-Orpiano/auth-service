package com.accart.auth.service;

import com.accart.auth.dto.request.LoginRequest;
import com.accart.auth.dto.request.RefreshTokenRequest;
import com.accart.auth.dto.response.AuthResponse;
import com.accart.auth.dto.response.MessageResponse;
import com.accart.auth.dto.response.TokenResponse;
import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.exception.AccountDisabledException;
import com.accart.auth.exception.EmailNotVerifiedException;
import com.accart.auth.exception.InvalidCredentialsException;
import com.accart.auth.exception.InvalidRefreshTokenException;
import com.accart.auth.mapper.UserMapper;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.AuthenticatedUser;
import com.accart.auth.security.OpaqueTokenGenerator;
import com.accart.auth.security.PasswordService;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Slf4j
@Service
public class AuthenticationService {

    /** A token revoked this recently is treated as a concurrent refresh, not as theft. */
    private static final Duration REUSE_GRACE = Duration.ofSeconds(10);

    private final UserRepository userRepository;
    private final UserSessionRepository sessionRepository;
    private final PasswordService passwordService;
    private final OpaqueTokenGenerator tokenGenerator;
    private final AuthTokenIssuer tokenIssuer;
    private final SessionService sessionService;
    private final UserMapper userMapper;
    private final Clock clock;


    public AuthenticationService(UserRepository userRepository,
                                 UserSessionRepository sessionRepository,
                                 PasswordService passwordService,
                                 OpaqueTokenGenerator tokenGenerator,
                                 AuthTokenIssuer tokenIssuer,
                                 SessionService sessionService,
                                 UserMapper userMapper,
                                 Clock clock) {
        this.userRepository = userRepository;
        this.sessionRepository = sessionRepository;
        this.passwordService = passwordService;
        this.tokenGenerator = tokenGenerator;
        this.tokenIssuer = tokenIssuer;
        this.sessionService = sessionService;
        this.userMapper = userMapper;
        this.clock = clock;
    }

    @Transactional
    public AuthResponse login(LoginRequest request, ClientContext context) {
        User user = userRepository.findByEmail(request.email()).orElse(null);
        String storedHash = user == null ? null : user.getPasswordHash();

        // Always runs a BCrypt comparison (dummy hash if there is no user or no password).
        boolean passwordMatches = passwordService.matches(request.password(), storedHash);
        if (user == null || !passwordMatches) {
            throw new InvalidCredentialsException();
        }
        // Account state is only revealed to someone who proved they know the password.
        if (!user.isActive()) {
            throw new AccountDisabledException();
        }
        if (!user.isEmailVerified()) {
            throw new EmailNotVerifiedException();
        }

        if (passwordService.needsRehash(storedHash)) {
            user.setPasswordHash(passwordService.hash(request.password()));
        }
        user.setLastLoginAt(clock.instant());

        TokenResponse tokens = tokenIssuer.issue(user, context);
        return new AuthResponse(tokens, userMapper.toResponse(user));
    }

    /** noRollbackFor: the reuse-detection revocation must be committed even though we then throw. */
    @Transactional(noRollbackFor = InvalidRefreshTokenException.class)
    public TokenResponse refresh(RefreshTokenRequest request, ClientContext context) {
        Instant now = clock.instant();
        UserSession session = sessionRepository
                .findByTokenHash(tokenGenerator.hash(request.refreshToken()))
                .orElseThrow(InvalidRefreshTokenException::new);

        if (session.isRevoked()) {
            handlePossibleReuse(session, now);
            throw new InvalidRefreshTokenException();
        }
        if (!now.isBefore(session.getExpiresAt())) {
            throw new InvalidRefreshTokenException();
        }
        // Atomic rotation: exactly one concurrent caller revokes the session and continues.
        if (sessionRepository.revokeIfActive(session.getId(), now) == 0) {
            throw new InvalidRefreshTokenException();
        }

        User user = session.getUser();
        if (!user.isActive() || !user.isEmailVerified()) {
            throw new InvalidRefreshTokenException();
        }
        return tokenIssuer.issue(user, context);
    }

    @Transactional
    public MessageResponse logout(RefreshTokenRequest request) {
        sessionRepository.findByTokenHash(tokenGenerator.hash(request.refreshToken()))
                .ifPresent(session -> sessionRepository.revokeIfActive(session.getId(), clock.instant()));
        return new MessageResponse(AuthMessages.SIGNED_OUT);
    }

    @Transactional
    public MessageResponse logoutAll(AuthenticatedUser principal) {
        sessionService.requireActiveSession(principal);
        sessionRepository.revokeAllByUserId(principal.userId(), clock.instant());
        return new MessageResponse(AuthMessages.ALL_SESSIONS_REVOKED);
    }

    private void handlePossibleReuse(UserSession session, Instant now) {
        boolean concurrentRefresh = session.getRevokedAt().isAfter(now.minus(REUSE_GRACE));
        if (!concurrentRefresh) {
            UUID userId = session.getUser().getId();
            sessionRepository.revokeAllByUserId(userId, now);
            log.warn("Refresh token reuse detected; revoked all sessions for user {}", userId);
        }
    }
}