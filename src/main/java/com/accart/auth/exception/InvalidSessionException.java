package com.accart.auth.exception;

public class InvalidSessionException extends AuthException {
    public InvalidSessionException() {
        super(ErrorCode.UNAUTHORIZED, "Your session is no longer valid. Please sign in again");
    }
}