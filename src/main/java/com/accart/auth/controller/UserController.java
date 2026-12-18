package com.accart.auth.controller;

import com.accart.auth.dto.request.ChangeEmailRequest;
import com.accart.auth.dto.request.ChangePasswordRequest;
import com.accart.auth.dto.response.MessageResponse;
import com.accart.auth.dto.response.SessionResponse;
import com.accart.auth.dto.response.UserResponse;
import com.accart.auth.security.AuthenticatedUser;
import com.accart.auth.service.AccountService;
import com.accart.auth.service.SessionService;
import jakarta.validation.Valid;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.List;
import java.util.UUID;

@RestController
@RequestMapping("/api/users/me")
public class UserController {

    private final AccountService accountService;
    private final SessionService sessionService;

    public UserController(AccountService accountService, SessionService sessionService) {
        this.accountService = accountService;
        this.sessionService = sessionService;
    }

    @GetMapping
    public UserResponse me(AuthenticatedUser principal) {
        return accountService.getCurrentUser(principal);
    }

    @PostMapping("/change-password")
    public MessageResponse changePassword(AuthenticatedUser principal,
                                          @Valid @RequestBody ChangePasswordRequest request) {
        return accountService.changePassword(principal, request);
    }

    @PostMapping("/change-email")
    public MessageResponse changeEmail(AuthenticatedUser principal,
                                       @Valid @RequestBody ChangeEmailRequest request) {
        return accountService.requestEmailChange(principal, request);
    }

    @GetMapping("/sessions")
    public List<SessionResponse> sessions(AuthenticatedUser principal) {
        return sessionService.listActiveSessions(principal);
    }

    @DeleteMapping("/sessions/{sessionId}")
    public MessageResponse revokeSession(AuthenticatedUser principal, @PathVariable UUID sessionId) {
        return sessionService.revokeSession(principal, sessionId);
    }
}