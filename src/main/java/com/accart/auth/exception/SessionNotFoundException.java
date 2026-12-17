// File: SessionNotFoundException.java
package com.accart.auth.exception;

public class SessionNotFoundException extends AuthException {
    public SessionNotFoundException() {
        super(ErrorCode.SESSION_NOT_FOUND);
    }
}