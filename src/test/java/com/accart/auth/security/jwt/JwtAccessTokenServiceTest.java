package com.accart.auth.security.jwt;

import com.accart.auth.config.AuthProperties;
import com.accart.auth.config.JwtConfig;
import com.accart.auth.entity.User;
import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtException;

import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.time.ZoneOffset;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.assertj.core.api.Assertions.assertThatCode;

class JwtAccessTokenServiceTest {

    private static final Duration ACCESS_TTL = Duration.ofMinutes(15);

    private final JwtConfig jwtConfig = new JwtConfig();
    private final AuthProperties properties = properties(secret(1), "accart-auth");
    private final JwtDecoder decoder = jwtConfig.jwtDecoder(properties);
    private final AccessTokenService service =
            new JwtAccessTokenService(jwtConfig.jwtEncoder(properties), properties, Clock.systemUTC());

    @Test
    void issuesVerifiableTokenWithExpectedClaims() {
        User user = user(false);
        UUID sessionId = UUID.randomUUID();

        AccessToken token = service.issue(user, sessionId);
        Jwt jwt = decoder.decode(token.value());

        assertThat(jwt.getSubject()).isEqualTo(user.getId().toString());
        assertThat(jwt.getClaimAsString("sid")).isEqualTo(sessionId.toString());
        assertThat(jwt.getClaimAsStringList("roles")).containsExactly("USER");
        assertThat(jwt.getClaimAsString("iss")).isEqualTo("accart-auth");
        assertThat(jwt.getId()).isNotBlank();
        assertThat(Duration.between(jwt.getIssuedAt(), jwt.getExpiresAt())).isEqualTo(ACCESS_TTL);
        assertThat(token.expiresInSeconds()).isEqualTo(900);
    }

    @Test
    void superuserReceivesAdminRole() {
        Jwt jwt = decoder.decode(service.issue(user(true), UUID.randomUUID()).value());

        assertThat(jwt.getClaimAsStringList("roles")).containsExactly("USER", "ADMIN");
    }

    @Test
    void rejectsTokenSignedWithDifferentSecret() {
        AuthProperties other = properties(secret(2), "accart-auth");
        AccessTokenService otherService =
                new JwtAccessTokenService(jwtConfig.jwtEncoder(other), other, Clock.systemUTC());
        String token = otherService.issue(user(false), UUID.randomUUID()).value();

        assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(JwtException.class);
    }

    @Test
    void rejectsTokenFromAnotherIssuer() {
        AuthProperties other = properties(secret(1), "someone-else");
        AccessTokenService otherService =
                new JwtAccessTokenService(jwtConfig.jwtEncoder(other), other, Clock.systemUTC());
        String token = otherService.issue(user(false), UUID.randomUUID()).value();

        assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(JwtException.class);
    }

    @Test
    void rejectsExpiredToken() {
        Clock anHourAgo = Clock.fixed(Instant.now().minus(Duration.ofHours(1)), ZoneOffset.UTC);
        AccessTokenService pastService =
                new JwtAccessTokenService(jwtConfig.jwtEncoder(properties), properties, anHourAgo);
        String token = pastService.issue(user(false), UUID.randomUUID()).value();

        assertThatThrownBy(() -> decoder.decode(token)).isInstanceOf(JwtException.class);
    }

    @Test
    void rejectsTokenWithSwappedPayload() {
        String first = service.issue(user(false), UUID.randomUUID()).value();
        String second = service.issue(user(true), UUID.randomUUID()).value();
        String[] a = first.split("\\.");
        String[] b = second.split("\\.");
        String forged = a[0] + "." + b[1] + "." + a[2]; // payload from one token, signature from another

        assertThatThrownBy(() -> decoder.decode(forged)).isInstanceOf(JwtException.class);
    }

    @Test
    void tooShortSecretFailsFast() {
        AuthProperties weak = properties(Base64.getEncoder().encodeToString(new byte[16]), "accart-auth");

        assertThatThrownBy(() -> jwtConfig.jwtEncoder(weak)).isInstanceOf(IllegalStateException.class);
        assertThatThrownBy(() -> jwtConfig.jwtDecoder(weak)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void nonBase64SecretFailsFast() {
        AuthProperties invalid = properties("not base64 !!", "accart-auth");

        assertThatThrownBy(() -> jwtConfig.jwtEncoder(invalid)).isInstanceOf(IllegalStateException.class);
    }

    @Test
    void unresolvedPlaceholderGivesAClearMessage() {
        AuthProperties unset = properties("${JWT_SECRET}", "accart-auth");

        assertThatThrownBy(() -> jwtConfig.jwtEncoder(unset))
                .isInstanceOf(IllegalStateException.class)
                .hasMessageContaining("JWT_SECRET");
    }

    @Test
    void surroundingWhitespaceInSecretIsIgnored() {
        AuthProperties padded = properties(secret(1) + "\n", "accart-auth");

        assertThatCode(() -> jwtConfig.jwtEncoder(padded)).doesNotThrowAnyException();
    }

    private static AuthProperties properties(String secret, String issuer) {
        return new AuthProperties(
                new AuthProperties.Tokens(ACCESS_TTL, Duration.ofDays(30), Duration.ofHours(24), Duration.ofMinutes(30)),
                new AuthProperties.Password(12),
                new AuthProperties.Jwt(secret, issuer),
                new AuthProperties.Cors(List.of()),
                new AuthProperties.Email(Duration.ofSeconds(60)),
                new AuthProperties.Frontend("http://localhost:5173"));
    }

    private static String secret(int fill) {
        byte[] bytes = new byte[32];
        Arrays.fill(bytes, (byte) fill);
        return Base64.getEncoder().encodeToString(bytes);
    }

    private static User user(boolean superuser) {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setSuperuser(superuser);
        return user;
    }
}