package com.accart.auth.exception;

import org.springframework.http.HttpStatus;

public enum ErrorCode {

    // 400
    BAD_REQUEST(HttpStatus.BAD_REQUEST, "The request is invalid"),
    VALIDATION_FAILED(HttpStatus.BAD_REQUEST, "Request validation failed"),
    MALFORMED_REQUEST(HttpStatus.BAD_REQUEST, "The request body is missing or malformed"),
    INVALID_TOKEN(HttpStatus.BAD_REQUEST, "The token is invalid, expired, or has already been used"),
    INVALID_CURRENT_PASSWORD(HttpStatus.BAD_REQUEST, "The current password is incorrect"),
    PASSWORD_UNCHANGED(HttpStatus.BAD_REQUEST, "The new password must be different from the current password"),

    // 401
    UNAUTHORIZED(HttpStatus.UNAUTHORIZED, "Authentication is required"),
    INVALID_CREDENTIALS(HttpStatus.UNAUTHORIZED, "Invalid email or password"),
    INVALID_REFRESH_TOKEN(HttpStatus.UNAUTHORIZED, "The refresh token is invalid or has expired"),

    // 403
    FORBIDDEN(HttpStatus.FORBIDDEN, "You do not have permission to perform this action"),
    EMAIL_NOT_VERIFIED(HttpStatus.FORBIDDEN, "Please verify your email address before signing in"),
    ACCOUNT_DISABLED(HttpStatus.FORBIDDEN, "This account has been disabled"),

    // 404 / 405 / 406
    NOT_FOUND(HttpStatus.NOT_FOUND, "The requested resource was not found"),
    SESSION_NOT_FOUND(HttpStatus.NOT_FOUND, "Session not found"),
    METHOD_NOT_ALLOWED(HttpStatus.METHOD_NOT_ALLOWED, "The HTTP method is not supported for this endpoint"),
    NOT_ACCEPTABLE(HttpStatus.NOT_ACCEPTABLE, "The requested response format is not supported"),

    // 409 / 415 / 429
    EMAIL_ALREADY_REGISTERED(HttpStatus.CONFLICT, "An account with this email already exists"),
    CONFLICT(HttpStatus.CONFLICT, "The request conflicts with the current state of the resource"),
    UNSUPPORTED_MEDIA_TYPE(HttpStatus.UNSUPPORTED_MEDIA_TYPE, "The content type is not supported"),
    TOO_MANY_REQUESTS(HttpStatus.TOO_MANY_REQUESTS, "Too many requests. Please try again later"),

    // 500
    INTERNAL_ERROR(HttpStatus.INTERNAL_SERVER_ERROR, "An unexpected error occurred");

    private final HttpStatus status;
    private final String defaultMessage;

    ErrorCode(HttpStatus status, String defaultMessage) {
        this.status = status;
        this.defaultMessage = defaultMessage;
    }

    public HttpStatus getStatus() {
        return status;
    }

    public String getDefaultMessage() {
        return defaultMessage;
    }
}