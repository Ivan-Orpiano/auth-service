package com.accart.auth.config;

import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.AccessTokens;
import com.accart.auth.security.SessionAuthentication;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.BadJwtException;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtClaimsSet;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtEncoderParameters;
import org.springframework.security.oauth2.server.resource.InvalidBearerTokenException;

import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.time.Duration;
import java.time.Instant;
import java.util.Base64;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

class JwtConfigTest {
    private static final String ISSUER = "accart-auth";
    private static JwtEncoder encoder;
    private static JwtDecoder decoder;

    @BeforeAll
    static void setUp() throws GeneralSecurityException {
        var generator = KeyPairGenerator.getInstance("RSA");
        generator.initialize(2048);
        var encoded = Base64.getEncoder().encodeToString(generator.generateKeyPair().getPrivate().getEncoded());
        var config = new JwtConfig();
        KeyPair keys = config.signingKeys(encoded);
        encoder = config.jwtEncoder(keys);
        decoder = config.jwtDecoder(keys, ISSUER);
    }

    @Test
    void signedTokenBindsUserAndSessionAndHonorsLivePrivileges() {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmailVerified(true);
        user.setSuperuser(true);
        UserSession session = new UserSession();
        session.setId(UUID.randomUUID());
        session.setUser(user);
        session.setExpiresAt(Instant.now().plusSeconds(600));
        var sessions = mock(UserSessionRepository.class);
        when(sessions.findWithUserById(session.getId())).thenReturn(Optional.of(session));
        var authentication = new SessionAuthentication(sessions);
        var tokens = new AccessTokens(encoder, ISSUER, Duration.ofMinutes(5));

        var response = tokens.issue(session);
        Jwt jwt = decoder.decode(response.accessToken());
        assertThat(jwt.getHeaders()).containsEntry("alg", "RS256").containsKey("kid");
        assertThat(jwt.getSubject()).isEqualTo(user.getId().toString());
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(Duration.ofSeconds(300));
        assertThat(response.expiresIn()).isEqualTo(300);
        assertThat(authentication.authenticate(jwt).getAuthorities())
                .extracting(GrantedAuthority::getAuthority).containsExactly("ROLE_USER", "ROLE_ADMIN");

        user.setSuperuser(false);
        assertThatThrownBy(() -> authentication.authenticate(jwt)).isInstanceOf(InvalidBearerTokenException.class);
        user.setSuperuser(true);
        session.revoke();
        assertThatThrownBy(() -> authentication.authenticate(jwt)).isInstanceOf(InvalidBearerTokenException.class);
    }

    @Test
    void rejectsMissingExpiryExpiredWrongIssuerAndInvalidSignature() {
        Instant now = Instant.now();
        String missing = encode(JwtClaimsSet.builder().issuer(ISSUER).build());
        String expired = encode(JwtClaimsSet.builder().issuer(ISSUER).expiresAt(now.minusSeconds(1)).build());
        String wrongIssuer = encode(JwtClaimsSet.builder().issuer("other").expiresAt(now.plusSeconds(60)).build());
        String valid = encode(JwtClaimsSet.builder().issuer(ISSUER).expiresAt(now.plusSeconds(60)).build());
        int start = valid.lastIndexOf('.') + 1;
        String tampered = valid.substring(0, start) + (valid.charAt(start) == 'A' ? 'B' : 'A') + valid.substring(start + 1);
        for (String token : new String[]{missing, expired, wrongIssuer, tampered}) {
            assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(BadJwtException.class);
        }
    }

    private String encode(JwtClaimsSet claims) {
        return encoder.encode(JwtEncoderParameters.from(claims)).getTokenValue();
    }
}
