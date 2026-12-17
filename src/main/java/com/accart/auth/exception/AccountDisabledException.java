// File: AccountDisabledException.java
package com.accart.auth.exception;

public class AccountDisabledException extends AuthException {
    public AccountDisabledException() {
        super(ErrorCode.ACCOUNT_DISABLED);
    }
}