package com.accart.auth.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;
import java.util.List;

@Validated
@ConfigurationProperties(prefix = "accart.auth")
public record AuthProperties(
        @Valid @DefaultValue Tokens tokens,
        @Valid @DefaultValue Password password,
        @Valid @NotNull Jwt jwt,
        @Valid @DefaultValue Cors cors,
        @Valid @DefaultValue Email email,
        @Valid @DefaultValue Frontend frontend
) {

    public record Tokens(
            @NotNull @DefaultValue("15m") Duration accessTtl,
            @NotNull @DefaultValue("30d") Duration refreshTtl,
            @NotNull @DefaultValue("24h") Duration emailVerificationTtl,
            @NotNull @DefaultValue("30m") Duration passwordResetTtl
    ) {
    }

    public record Password(
            @Min(10) @Max(15) @DefaultValue("12") int bcryptStrength
    ) {
    }

    public record Jwt(
            @NotBlank String secret,
            @NotBlank @DefaultValue("accart-auth") String issuer
    ) {
        @Override
        public String toString() {
            return "Jwt[issuer=" + issuer + ", secret=REDACTED]";
        }
    }

    public record Cors(List<String> allowedOrigins) {
        public Cors {
            allowedOrigins = allowedOrigins == null ? List.of() : List.copyOf(allowedOrigins);
        }
    }

    /** Minimum gap between verification or reset emails for one account. */
    public record Email(
            @NotNull @DefaultValue("60s") Duration resendCooldown
    ) {
    }

    /** Base URL of the React app, used to build the links inside emails. */
    public record Frontend(
            @NotBlank @DefaultValue("http://localhost:5173") String baseUrl
    ) {
    }
}