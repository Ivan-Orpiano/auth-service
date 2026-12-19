package com.accart.auth.security;

import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.mapper.UserMapper;
import com.accart.auth.repository.UserSessionRepository;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationToken;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component
@RequiredArgsConstructor
public class SessionAuthentication {
    private final UserSessionRepository sessions;

    public JwtAuthenticationToken authenticate(Jwt jwt) {
        if (!(jwt.getClaims().get("sid") instanceof String sid)) {
            throw invalidToken();
        }
        UUID id;
        try {
            id = UUID.fromString(sid);
        } catch (IllegalArgumentException ex) {
            throw invalidToken();
        }

        UserSession session = sessions.findWithUserById(id).filter(UserSession::isActive)
                .orElseThrow(SessionAuthentication::invalidToken);
        User user = session.getUser();
        if (!user.isActive() || !user.isEmailVerified() || !user.getId().toString().equals(jwt.getSubject())) {
            throw invalidToken();
        }

        // A promotion requires a fresh token, and a demotion takes effect immediately.
        var roles = UserMapper.roles(user);
        if (!roles.equals(jwt.getClaims().get("roles"))) {
            throw invalidToken();
        }
        var authorities = roles.stream().map(role -> new SimpleGrantedAuthority("ROLE_" + role)).toList();
        return new JwtAuthenticationToken(jwt, authorities);
    }

    private static InvalidBearerTokenException invalidToken() {
        return new InvalidBearerTokenException("Invalid or expired access token");
    }
}
