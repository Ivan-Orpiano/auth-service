package com.accart.auth.dto.response;

import java.time.Instant;
import java.util.List;
import java.util.UUID;

public record ApiErrorResponse(Instant timestamp, int status, String error, String message,
                               String path, UUID traceId, List<Detail> details) {
    public record Detail(String field, String message) {}

    public static ApiErrorResponse of(int status, String code, String message, String path) {
        return new ApiErrorResponse(Instant.now(), status, code, message, path, UUID.randomUUID(), List.of());
    }
}
