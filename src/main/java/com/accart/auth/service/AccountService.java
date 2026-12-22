package com.accart.auth.service;

import com.accart.auth.dto.request.ChangePasswordRequest;
import com.accart.auth.dto.request.RegisterRequest;
import com.accart.auth.dto.request.ResetPasswordRequest;

import java.util.UUID;

public interface AccountService {
    void register(RegisterRequest request);
    void verify(String token, String password);
    void resend(String email);
    void forgot(String email);
    void reset(ResetPasswordRequest request);
    void change(UUID userId, UUID sessionId, ChangePasswordRequest request);
}
