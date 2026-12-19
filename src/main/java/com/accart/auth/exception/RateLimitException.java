package com.accart.auth.exception;

import org.springframework.http.HttpStatus;

public class RateLimitException extends AuthException {
    private final long retryAfter;

    public RateLimitException(long retryAfter) {
        super(HttpStatus.TOO_MANY_REQUESTS, "RATE_LIMITED", "Too many attempts. Try again later.");
        this.retryAfter = retryAfter;
    }

    public long retryAfter() { return retryAfter; }
}
