package com.accart.auth.config;

import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.security.oauth2.core.DelegatingOAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jose.jws.MacAlgorithm;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.JwtValidators;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;
import com.nimbusds.jose.jwk.source.ImmutableSecret;
import com.accart.auth.security.jwt.JwtClaims;

import javax.crypto.SecretKey;
import javax.crypto.spec.SecretKeySpec;
import java.util.Base64;
import java.util.UUID;

@Configuration
public class JwtConfig {

    private static final int MIN_SECRET_BYTES = 32; // 256 bits, required for HS256

    @Bean
    public JwtEncoder jwtEncoder(AuthProperties properties) {
        return new NimbusJwtEncoder(new ImmutableSecret<>(secretKey(properties)));
    }

    @Bean
    public JwtDecoder jwtDecoder(AuthProperties properties) {
        NimbusJwtDecoder decoder = NimbusJwtDecoder
                .withSecretKey(secretKey(properties))
                .macAlgorithm(MacAlgorithm.HS256)
                .build();

        decoder.setJwtValidator(new DelegatingOAuth2TokenValidator<>(
                JwtValidators.createDefaultWithIssuer(properties.jwt().issuer()),
                requiredClaimsValidator()));
        return decoder;
    }

    private static SecretKey secretKey(AuthProperties properties) {
        String secret = properties.jwt().secret().trim();

        // Boot leaves an unresolved ${...} placeholder as literal text instead of failing.
        if (secret.startsWith("${")) {
            throw new IllegalStateException(
                    "accart.auth.jwt.secret is not set: the JWT_SECRET environment variable "
                            + "was not found by this process");
        }

        byte[] bytes = decode(secret);
        if (bytes.length < MIN_SECRET_BYTES) {
            throw new IllegalStateException(
                    "accart.auth.jwt.secret must decode to at least " + MIN_SECRET_BYTES + " bytes");
        }
        return new SecretKeySpec(bytes, "HmacSHA256");
    }

    private static byte[] decode(String secret) {
        try {
            return Base64.getDecoder().decode(secret);
        } catch (IllegalArgumentException standardFailure) {
            try {
                return Base64.getUrlDecoder().decode(secret); // tolerate URL-safe Base64 (- and _)
            } catch (IllegalArgumentException urlSafeFailure) {
                throw new IllegalStateException(
                        "accart.auth.jwt.secret is set but is not valid Base64 "
                                + "(check for quotes, spaces, or line breaks around the value)");
            }
        }
    }

    private static OAuth2TokenValidator<Jwt> requiredClaimsValidator() {
        return jwt -> isUuid(jwt.getSubject()) && isUuid(jwt.getClaimAsString(JwtClaims.SESSION_ID))
                ? OAuth2TokenValidatorResult.success()
                : OAuth2TokenValidatorResult.failure(
                new OAuth2Error("invalid_token", "Missing or malformed subject or session claim", null));
    }

    private static boolean isUuid(String value) {
        if (value == null) {
            return false;
        }
        try {
            UUID.fromString(value);
            return true;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }
}