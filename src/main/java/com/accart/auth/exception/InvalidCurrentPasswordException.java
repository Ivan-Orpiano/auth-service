// File: InvalidCurrentPasswordException.java
package com.accart.auth.exception;

public class InvalidCurrentPasswordException extends AuthException {
    public InvalidCurrentPasswordException() {
        super(ErrorCode.INVALID_CURRENT_PASSWORD);
    }
}