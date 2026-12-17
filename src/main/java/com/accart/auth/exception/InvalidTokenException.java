// File: InvalidTokenException.java  (verification, email-change, and password-reset tokens)
package com.accart.auth.exception;

public class InvalidTokenException extends AuthException {
    public InvalidTokenException() {
        super(ErrorCode.INVALID_TOKEN);
    }
}