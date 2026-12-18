package com.accart.auth.support;

import com.accart.auth.config.AuthProperties;

import java.time.Duration;
import java.util.List;

public final class TestProperties {

    private TestProperties() {
    }

    public static AuthProperties defaults() {
        return new AuthProperties(
                new AuthProperties.Tokens(Duration.ofMinutes(15), Duration.ofDays(30),
                        Duration.ofHours(24), Duration.ofMinutes(30)),
                new AuthProperties.Password(12),
                new AuthProperties.Jwt("unused-in-service-tests", "accart-auth"),
                new AuthProperties.Cors(List.of()),
                new AuthProperties.Email(Duration.ofSeconds(60)),
                new AuthProperties.Frontend("http://localhost:5173"));
    }
}