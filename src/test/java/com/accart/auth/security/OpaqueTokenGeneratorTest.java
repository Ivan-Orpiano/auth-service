package com.accart.auth.security;

import org.junit.jupiter.api.Test;

import java.util.HashSet;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class OpaqueTokenGeneratorTest {

    private final OpaqueTokenGenerator generator = new OpaqueTokenGenerator();

    @Test
    void generatesUrlSafeTokensOf43Characters() {
        IssuedToken token = generator.generate();

        assertThat(token.value()).hasSize(43).matches("^[A-Za-z0-9_-]+$");
    }

    @Test
    void generatesUniqueTokens() {
        Set<String> seen = new HashSet<>();
        for (int i = 0; i < 1000; i++) {
            seen.add(generator.generate().value());
        }

        assertThat(seen).hasSize(1000);
    }

    @Test
    void issuedHashIs32BytesAndMatchesRehashOfValue() {
        IssuedToken token = generator.generate();

        assertThat(token.hash()).hasSize(32);
        assertThat(generator.hash(token.value())).isEqualTo(token.hash());
    }

    @Test
    void differentTokensHaveDifferentHashes() {
        assertThat(generator.generate().hash()).isNotEqualTo(generator.generate().hash());
    }
}