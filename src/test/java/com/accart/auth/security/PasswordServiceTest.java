package com.accart.auth.security;

import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class PasswordServiceTest {

    private final PasswordService service = new PasswordService(new BCryptPasswordEncoder(4));

    @Test
    void hashesAndMatchesPassword() {
        String hash = service.hash("Correct1Horse");

        assertThat(hash).isNotEqualTo("Correct1Horse");
        assertThat(service.matches("Correct1Horse", hash)).isTrue();
        assertThat(service.matches("Wrong1Horse", hash)).isFalse();
    }

    @Test
    void missingHashNeverMatches() {
        assertThat(service.matches("Correct1Horse", null)).isFalse();
        assertThat(service.matches("Correct1Horse", "")).isFalse();
    }

    @Test
    void oversizedPasswordFailsWithoutThrowing() {
        String tooLong = "a1".repeat(40); // 80 bytes
        String hash = service.hash("Correct1Horse");

        assertThat(service.matches(tooLong, hash)).isFalse();
        assertThatThrownBy(() -> service.hash(tooLong)).isInstanceOf(IllegalArgumentException.class);
    }

    @Test
    void detectsHashesCreatedWithWeakerCost() {
        String weakHash = new BCryptPasswordEncoder(4).encode("Correct1Horse");

        assertThat(new PasswordService(new BCryptPasswordEncoder(5)).needsRehash(weakHash)).isTrue();
        assertThat(service.needsRehash(weakHash)).isFalse();
    }
}