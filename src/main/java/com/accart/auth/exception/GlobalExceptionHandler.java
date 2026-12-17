package com.accart.auth.exception;

import com.accart.auth.dto.response.ApiErrorResponse;
import com.accart.auth.dto.response.ApiErrorResponse.FieldViolation;
import jakarta.servlet.http.HttpServletRequest;
import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatusCode;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.http.converter.HttpMessageNotReadableException;
import org.springframework.security.access.AccessDeniedException;
import org.springframework.security.core.AuthenticationException;
import org.springframework.web.bind.MethodArgumentNotValidException;
import org.springframework.web.bind.annotation.ExceptionHandler;
import org.springframework.web.bind.annotation.RestControllerAdvice;
import org.springframework.web.context.request.ServletWebRequest;
import org.springframework.web.context.request.WebRequest;
import org.springframework.web.servlet.mvc.method.annotation.ResponseEntityExceptionHandler;

import java.time.Clock;
import java.time.Instant;
import java.util.Comparator;
import java.util.List;
import java.util.Objects;
import java.util.stream.Stream;

@Slf4j
@RestControllerAdvice
public class GlobalExceptionHandler extends ResponseEntityExceptionHandler {

    private final Clock clock;

    public GlobalExceptionHandler(Clock clock) {
        this.clock = clock;
    }

    // ---- Our own domain exceptions ------------------------------------------------------------

    @ExceptionHandler(AuthException.class)
    public ResponseEntity<Object> handleAuthException(AuthException ex, HttpServletRequest request) {
        ErrorCode code = ex.getErrorCode();
        log.debug("Auth error {} on {}", code, request.getRequestURI());

        HttpHeaders headers = new HttpHeaders();
        if (ex instanceof TooManyRequestsException tooMany && tooMany.getRetryAfter() != null) {
            long seconds = Math.max(1L, (tooMany.getRetryAfter().toMillis() + 999) / 1000);
            headers.set(HttpHeaders.RETRY_AFTER, String.valueOf(seconds));
        }
        return build(code.getStatus(), code, ex.getMessage(), request.getRequestURI(), List.of(), headers);
    }

    // ---- Data layer ---------------------------------------------------------------------------

    /**
     * Known uniqueness races (for example a duplicate email) are translated by the services into
     * specific exceptions. Anything that still reaches here is unexpected, so it is logged in full
     * but never described to the client.
     */
    @ExceptionHandler(DataIntegrityViolationException.class)
    public ResponseEntity<Object> handleDataIntegrity(DataIntegrityViolationException ex,
                                                      HttpServletRequest request) {
        log.error("Unhandled data integrity violation on {}", request.getRequestURI(), ex);
        ErrorCode code = ErrorCode.CONFLICT;
        return build(code.getStatus(), code, code.getDefaultMessage(), request.getRequestURI(), List.of(), null);
    }

    // ---- Catch-all ----------------------------------------------------------------------------

    @ExceptionHandler(Exception.class)
    public ResponseEntity<Object> handleUnexpected(Exception ex, HttpServletRequest request) throws Exception {
        // Let Spring Security's filter chain produce the 401/403 for these.
        if (ex instanceof AccessDeniedException || ex instanceof AuthenticationException) {
            throw ex;
        }
        log.error("Unexpected error on {}", request.getRequestURI(), ex);
        ErrorCode code = ErrorCode.INTERNAL_ERROR;
        return build(code.getStatus(), code, code.getDefaultMessage(), request.getRequestURI(), List.of(), null);
    }

    // ---- Spring MVC exceptions (overrides of ResponseEntityExceptionHandler hooks) ------------

    @Override
    protected ResponseEntity<Object> handleMethodArgumentNotValid(MethodArgumentNotValidException ex,
                                                                  HttpHeaders headers,
                                                                  HttpStatusCode status,
                                                                  WebRequest request) {
        // Only field names and our own constraint messages: rejected values are never echoed back.
        List<FieldViolation> violations = Stream.concat(
                        ex.getBindingResult().getFieldErrors().stream()
                                .map(e -> new FieldViolation(e.getField(), messageOf(e.getDefaultMessage()))),
                        ex.getBindingResult().getGlobalErrors().stream()
                                .map(e -> new FieldViolation(e.getObjectName(), messageOf(e.getDefaultMessage()))))
                .sorted(Comparator.comparing(FieldViolation::field).thenComparing(FieldViolation::message))
                .toList();

        ErrorCode code = ErrorCode.VALIDATION_FAILED;
        return build(status, code, code.getDefaultMessage(), path(request), violations, headers);
    }

    @Override
    protected ResponseEntity<Object> handleHttpMessageNotReadable(HttpMessageNotReadableException ex,
                                                                  HttpHeaders headers,
                                                                  HttpStatusCode status,
                                                                  WebRequest request) {
        // Jackson's message can expose class and field internals, so it is deliberately dropped.
        ErrorCode code = ErrorCode.MALFORMED_REQUEST;
        return build(status, code, code.getDefaultMessage(), path(request), List.of(), headers);
    }

    /** Funnel for every other Spring MVC exception: 404, 405, 406, 415, type mismatches, and so on. */
    @Override
    protected ResponseEntity<Object> handleExceptionInternal(Exception ex,
                                                             Object body,
                                                             HttpHeaders headers,
                                                             HttpStatusCode statusCode,
                                                             WebRequest request) {
        ErrorCode code = codeFor(statusCode);
        if (statusCode.is5xxServerError()) {
            log.error("MVC exception on {}", path(request), ex);
        } else {
            log.debug("MVC exception {} on {}", ex.getClass().getSimpleName(), path(request));
        }
        return build(statusCode, code, code.getDefaultMessage(), path(request), List.of(), headers);
    }

    // ---- Helpers ------------------------------------------------------------------------------

    private ResponseEntity<Object> build(HttpStatusCode status,
                                         ErrorCode code,
                                         String message,
                                         String path,
                                         List<FieldViolation> violations,
                                         HttpHeaders headers) {
        HttpHeaders responseHeaders = new HttpHeaders();
        if (headers != null) {
            responseHeaders.putAll(headers); // keeps headers Spring adds, such as Allow on a 405
        }
        // Set explicitly so the JSON error is returned even when the client's Accept header is odd.
        responseHeaders.setContentType(MediaType.APPLICATION_JSON);

        ApiErrorResponse body = new ApiErrorResponse(
                Instant.now(clock), status.value(), code.name(), message, path, violations);
        return new ResponseEntity<>(body, responseHeaders, status);
    }

    private static ErrorCode codeFor(HttpStatusCode status) {
        return switch (status.value()) {
            case 400 -> ErrorCode.BAD_REQUEST;
            case 404 -> ErrorCode.NOT_FOUND;
            case 405 -> ErrorCode.METHOD_NOT_ALLOWED;
            case 406 -> ErrorCode.NOT_ACCEPTABLE;
            case 415 -> ErrorCode.UNSUPPORTED_MEDIA_TYPE;
            default -> status.is5xxServerError() ? ErrorCode.INTERNAL_ERROR : ErrorCode.BAD_REQUEST;
        };
    }

    private static String path(WebRequest request) {
        return request instanceof ServletWebRequest servletRequest
                ? servletRequest.getRequest().getRequestURI()
                : null;
    }

    private static String messageOf(String message) {
        return Objects.requireNonNullElse(message, "Invalid value");
    }
}