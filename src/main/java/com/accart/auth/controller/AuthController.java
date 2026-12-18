package com.accart.auth.controller;

import com.accart.auth.dto.request.ForgotPasswordRequest;
import com.accart.auth.dto.request.LoginRequest;
import com.accart.auth.dto.request.RefreshTokenRequest;
import com.accart.auth.dto.request.RegisterRequest;
import com.accart.auth.dto.request.ResendVerificationRequest;
import com.accart.auth.dto.request.ResetPasswordRequest;
import com.accart.auth.dto.request.VerifyEmailRequest;
import com.accart.auth.dto.response.AuthResponse;
import com.accart.auth.dto.response.MessageResponse;
import com.accart.auth.dto.response.RegisterResponse;
import com.accart.auth.dto.response.TokenResponse;
import com.accart.auth.security.AuthenticatedUser;
import com.accart.auth.service.AuthenticationService;
import com.accart.auth.service.ClientContext;
import com.accart.auth.service.EmailVerificationService;
import com.accart.auth.service.PasswordResetService;
import com.accart.auth.service.RegistrationService;
import jakarta.validation.Valid;
import org.springframework.http.HttpStatus;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;

@RestController
@RequestMapping("/api/auth")
public class AuthController {

    private final RegistrationService registrationService;
    private final EmailVerificationService emailVerificationService;
    private final AuthenticationService authenticationService;
    private final PasswordResetService passwordResetService;

    public AuthController(RegistrationService registrationService,
                          EmailVerificationService emailVerificationService,
                          AuthenticationService authenticationService,
                          PasswordResetService passwordResetService) {
        this.registrationService = registrationService;
        this.emailVerificationService = emailVerificationService;
        this.authenticationService = authenticationService;
        this.passwordResetService = passwordResetService;
    }

    @PostMapping("/register")
    @ResponseStatus(HttpStatus.CREATED)
    public RegisterResponse register(@Valid @RequestBody RegisterRequest request) {
        return registrationService.register(request);
    }

    @PostMapping("/verify-email")
    public MessageResponse verifyEmail(@Valid @RequestBody VerifyEmailRequest request) {
        return emailVerificationService.verify(request);
    }

    @PostMapping("/resend-verification")
    public MessageResponse resendVerification(@Valid @RequestBody ResendVerificationRequest request) {
        return emailVerificationService.resend(request);
    }

    @PostMapping("/login")
    public AuthResponse login(@Valid @RequestBody LoginRequest request, ClientContext context) {
        return authenticationService.login(request, context);
    }

    @PostMapping("/refresh")
    public TokenResponse refresh(@Valid @RequestBody RefreshTokenRequest request, ClientContext context) {
        return authenticationService.refresh(request, context);
    }

    @PostMapping("/logout")
    public MessageResponse logout(@Valid @RequestBody RefreshTokenRequest request) {
        return authenticationService.logout(request);
    }

    @PostMapping("/logout-all")
    public MessageResponse logoutAll(AuthenticatedUser principal) {
        return authenticationService.logoutAll(principal);
    }

    @PostMapping("/forgot-password")
    public MessageResponse forgotPassword(@Valid @RequestBody ForgotPasswordRequest request) {
        return passwordResetService.requestReset(request);
    }

    @PostMapping("/reset-password")
    public MessageResponse resetPassword(@Valid @RequestBody ResetPasswordRequest request) {
        return passwordResetService.reset(request);
    }
}