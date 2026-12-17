// File: EmailNotVerifiedException.java
package com.accart.auth.exception;

public class EmailNotVerifiedException extends AuthException {
    public EmailNotVerifiedException() {
        super(ErrorCode.EMAIL_NOT_VERIFIED);
    }
}