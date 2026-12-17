// File: EmailAlreadyRegisteredException.java
package com.accart.auth.exception;

public class EmailAlreadyRegisteredException extends AuthException {
    public EmailAlreadyRegisteredException() {
        super(ErrorCode.EMAIL_ALREADY_REGISTERED);
    }
}