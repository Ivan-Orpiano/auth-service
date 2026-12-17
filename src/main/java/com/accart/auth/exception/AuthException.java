package com.accart.auth.exception;

public abstract class AuthException extends RuntimeException {

    private final ErrorCode errorCode;

    protected AuthException(ErrorCode errorCode) {
        this(errorCode, errorCode.getDefaultMessage());
    }

    protected AuthException(ErrorCode errorCode, String message) {
        // Expected business failures: no suppression, no stack trace.
        super(message, null, false, false);
        this.errorCode = errorCode;
    }

    public ErrorCode getErrorCode() {
        return errorCode;
    }
}