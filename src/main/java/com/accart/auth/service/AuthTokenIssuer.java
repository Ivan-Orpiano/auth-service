package com.accart.auth.service;

import com.accart.auth.config.AuthProperties;
import com.accart.auth.dto.response.TokenResponse;
import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.IssuedToken;
import com.accart.auth.security.OpaqueTokenGenerator;
import com.accart.auth.security.jwt.AccessToken;
import com.accart.auth.security.jwt.AccessTokenService;
import org.springframework.stereotype.Component;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.time.Instant;

@Component
public class AuthTokenIssuer {

    private static final int MAX_USER_AGENT_LENGTH = 512;

    private final UserSessionRepository sessionRepository;
    private final OpaqueTokenGenerator tokenGenerator;
    private final AccessTokenService accessTokenService;
    private final AuthProperties properties;
    private final Clock clock;

    public AuthTokenIssuer(UserSessionRepository sessionRepository,
                           OpaqueTokenGenerator tokenGenerator,
                           AccessTokenService accessTokenService,
                           AuthProperties properties,
                           Clock clock) {
        this.sessionRepository = sessionRepository;
        this.tokenGenerator = tokenGenerator;
        this.accessTokenService = accessTokenService;
        this.properties = properties;
        this.clock = clock;
    }

    @Transactional(propagation = Propagation.MANDATORY)
    public TokenResponse issue(User user, ClientContext context) {
        Instant now = clock.instant();
        IssuedToken refreshToken = tokenGenerator.generate();

        UserSession session = new UserSession();
        session.setUser(user);
        session.setTokenHash(refreshToken.hash());
        session.setUserAgent(truncate(context.userAgent()));
        applyIpAddress(session, context.ipAddress());
        session.setExpiresAt(now.plus(properties.tokens().refreshTtl()));
        sessionRepository.save(session);

        AccessToken accessToken = accessTokenService.issue(user, session.getId());
        return TokenResponse.bearer(
                accessToken.value(),
                accessToken.expiresInSeconds(),
                refreshToken.value(),
                session.getExpiresAt());
    }

    private static void applyIpAddress(UserSession session, String ip) {
        if (ip == null || !ip.matches("[0-9a-fA-F:.]{2,45}")) {
            return; // not a literal IP: never hand arbitrary text to InetAddress (DNS lookup)
        }
        try {
            session.setIpAddressText(ip);
        } catch (IllegalArgumentException ignored) {
            // unparseable address: store none
        }
    }

    private static String truncate(String value) {
        return value == null || value.length() <= MAX_USER_AGENT_LENGTH
                ? value
                : value.substring(0, MAX_USER_AGENT_LENGTH);
    }
}