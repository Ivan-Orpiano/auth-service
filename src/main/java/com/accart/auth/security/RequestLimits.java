package com.accart.auth.security;

import com.accart.auth.exception.RateLimitException;
import lombok.RequiredArgsConstructor;
import org.springframework.jdbc.core.JdbcTemplate;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Instant;

@Service
@RequiredArgsConstructor
public class RequestLimits {
    private static final long WINDOW_SECONDS = 15 * 60;
    private final JdbcTemplate jdbc;

    @Transactional
    public void checkLoginIp(String ip) {
        count("login-ip:" + ip, 60);
    }

    @Transactional
    public void checkLoginEmail(String email) {
        count("login:" + email, 5);
    }

    @Transactional
    public void checkAccountAction(String ip) {
        count("account:" + ip, 40);
    }

    public void clearLogin(String email) {
        jdbc.update("delete from auth_request_limits where bucket = ?", OpaqueTokens.hash("login:" + email));
    }

    // The upsert locks this bucket until commit, including when two instances see its first request.
    private void count(String key, int limit) {
        long now = Instant.now().getEpochSecond();
        byte[] bucket = OpaqueTokens.hash(key);
        jdbc.update("""
                insert into auth_request_limits (bucket, attempts, expires_at) values (?, 0, ?)
                on duplicate key update bucket = bucket
                """, bucket, now + WINDOW_SECONDS);
        long expiry = jdbc.queryForObject("select expires_at from auth_request_limits where bucket = ? for update",
                Long.class, bucket);
        if (expiry <= now) {
            jdbc.update("update auth_request_limits set attempts = 1, expires_at = ? where bucket = ?",
                    now + WINDOW_SECONDS, bucket);
        } else if (jdbc.update("""
                update auth_request_limits set attempts = attempts + 1 where bucket = ? and attempts < ?
                """, bucket, limit) == 0) {
            throw new RateLimitException(expiry - now);
        }
    }

    @Scheduled(fixedDelay = 900_000)
    public void purgeExpired() {
        jdbc.update("delete from auth_request_limits where expires_at <= ?", Instant.now().getEpochSecond());
    }
}
