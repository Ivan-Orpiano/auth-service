package com.accart.auth.security;

import com.accart.auth.dto.response.TokenResponse;
import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.mapper.UserMapper;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.stereotype.Component;
import org.springframework.util.Assert;

import java.time.Duration;
import java.time.Instant;
import java.util.UUID;

@Component
public class AccessTokens {
    private final JwtEncoder encoder;
    private final String issuer;
    private final long lifetimeSeconds;

    public AccessTokens(JwtEncoder encoder, @Value("${accart.auth.jwt.issuer}") String issuer,
                        @Value("${accart.auth.tokens.access-ttl}") Duration lifetime) {
        Assert.hasText(issuer, "JWT issuer is required");
        Assert.isTrue(lifetime.toSeconds() > 0, "Access lifetime must be at least one second");
        this.encoder = encoder;
        this.issuer = issuer;
        this.lifetimeSeconds = lifetime.toSeconds();
    }

    public TokenResponse issue(UserSession session) {
        User user = session.getUser();
        Instant now = Instant.now();
        JwtClaimsSet claims = JwtClaimsSet.builder()
                .issuer(issuer)
                .subject(user.getId().toString())
                .issuedAt(now)
                .expiresAt(now.plusSeconds(lifetimeSeconds))
                .id(UUID.randomUUID().toString())
                .claim("sid", session.getId().toString())
                .claim("roles", UserMapper.roles(user))
                .build();
        String token = encoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
        return new TokenResponse(token, "Bearer", lifetimeSeconds);
    }
}
