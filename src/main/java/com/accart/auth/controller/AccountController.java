package com.accart.auth.controller;

import com.accart.auth.dto.request.ChangePasswordRequest;
import com.accart.auth.dto.request.EmailRequest;
import com.accart.auth.dto.request.RegisterRequest;
import com.accart.auth.dto.request.ResetPasswordRequest;
import com.accart.auth.dto.request.VerifyEmailRequest;
import com.accart.auth.service.AccountService;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

import java.util.UUID;

import static org.springframework.http.HttpStatus.ACCEPTED;
import static org.springframework.http.HttpStatus.NO_CONTENT;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AccountController {
    private final AccountService accounts;

    @PostMapping("/register")
    @ResponseStatus(ACCEPTED)
    public void register(@Valid @RequestBody RegisterRequest request) {
        accounts.register(request);
    }

    @PostMapping("/verify-email")
    @ResponseStatus(NO_CONTENT)
    public void verify(@Valid @RequestBody VerifyEmailRequest request) {
        accounts.verify(request.token(), request.password());
    }

    @PostMapping("/resend-verification")
    @ResponseStatus(ACCEPTED)
    public void resend(@Valid @RequestBody EmailRequest request) {
        accounts.resend(request.email());
    }

    @PostMapping("/password/forgot")
    @ResponseStatus(ACCEPTED)
    public void forgot(@Valid @RequestBody EmailRequest request) {
        accounts.forgot(request.email());
    }

    @PostMapping("/password/reset")
    @ResponseStatus(NO_CONTENT)
    public void reset(@Valid @RequestBody ResetPasswordRequest request) {
        accounts.reset(request);
    }

    @PostMapping("/password/change")
    @ResponseStatus(NO_CONTENT)
    public void change(@AuthenticationPrincipal Jwt jwt, @Valid @RequestBody ChangePasswordRequest request) {
        accounts.change(UUID.fromString(jwt.getSubject()), UUID.fromString(jwt.getClaimAsString("sid")), request);
    }
}
