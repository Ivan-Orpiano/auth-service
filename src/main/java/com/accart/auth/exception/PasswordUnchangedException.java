// File: PasswordUnchangedException.java
package com.accart.auth.exception;

public class PasswordUnchangedException extends AuthException {
    public PasswordUnchangedException() {
        super(ErrorCode.PASSWORD_UNCHANGED);
    }
}