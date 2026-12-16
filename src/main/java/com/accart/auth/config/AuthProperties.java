package com.accart.auth.config;

import jakarta.validation.Valid;
import jakarta.validation.constraints.Max;
import jakarta.validation.constraints.Min;
import jakarta.validation.constraints.NotNull;
import org.springframework.boot.context.properties.ConfigurationProperties;
import org.springframework.boot.context.properties.bind.DefaultValue;
import org.springframework.validation.annotation.Validated;

import java.time.Duration;

@Validated
@ConfigurationProperties(prefix = "accart.auth")
public record AuthProperties(
        @Valid @DefaultValue Tokens tokens,
        @Valid @DefaultValue Password password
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
}