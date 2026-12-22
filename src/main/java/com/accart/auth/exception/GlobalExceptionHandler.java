package com.accart.auth.exception;

import com.accart.auth.dto.response.ApiErrorResponse;
import com.accart.auth.dto.response.ApiErrorResponse.Detail;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.web.ErrorResponse;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;

import java.time.Instant;
import java.util.UUID;

@RestControllerAdvice
@Slf4j
public class GlobalExceptionHandler {
    @ExceptionHandler(AuthException.class)
    ResponseEntity<ApiErrorResponse> auth(AuthException ex, HttpServletRequest request) {
        var response = ResponseEntity.status(ex.status());
        if (ex instanceof RateLimitException limited) {
            response.header(HttpHeaders.RETRY_AFTER, Long.toString(limited.retryAfter()));
        }
        return response.body(ApiErrorResponse.of(ex.status().value(), ex.code(), ex.getMessage(), request.getRequestURI()));
    }

    @ExceptionHandler(MethodArgumentNotValidException.class)
    ResponseEntity<ApiErrorResponse> validation(MethodArgumentNotValidException ex, HttpServletRequest request) {
        var details = ex.getBindingResult().getFieldErrors().stream()
                .map(error -> new Detail(error.getField(), error.getDefaultMessage())).toList();
        return ResponseEntity.badRequest().body(new ApiErrorResponse(Instant.now(), 400, "VALIDATION_FAILED",
                "Request validation failed", request.getRequestURI(), UUID.randomUUID(), details));
    }

    @ExceptionHandler(HttpMessageNotReadableException.class)
    ResponseEntity<ApiErrorResponse> malformed(HttpServletRequest request) {
        return ResponseEntity.badRequest().body(ApiErrorResponse.of(400, "BAD_REQUEST",
                "Invalid request body", request.getRequestURI()));
    }

    @ExceptionHandler(Exception.class)
    ResponseEntity<ApiErrorResponse> other(Exception ex, HttpServletRequest request) {
        if (ex instanceof ErrorResponse error && error.getStatusCode().is4xxClientError()) {
            HttpStatus status = HttpStatus.valueOf(error.getStatusCode().value());
            return ResponseEntity.status(status).headers(error.getHeaders()).body(ApiErrorResponse.of(
                    status.value(), status.name(), status.getReasonPhrase(), request.getRequestURI()));
        }
        var body = ApiErrorResponse.of(500, "INTERNAL_ERROR", "Unable to process request", request.getRequestURI());
        log.error("Request {} failed ({})", body.traceId(), ex.getClass().getSimpleName());
        return ResponseEntity.internalServerError().body(body);
    }
}
