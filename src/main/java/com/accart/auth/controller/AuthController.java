package com.accart.auth.controller;

import com.accart.auth.dto.request.LoginRequest;
import com.accart.auth.dto.response.TokenResponse;
import com.accart.auth.dto.response.UserResponse;
import com.accart.auth.service.AuthenticationService;
import com.accart.auth.service.AuthenticationService.Client;
import com.accart.auth.service.AuthenticationService.Grant;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseCookie;
import org.springframework.http.ResponseEntity;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Map;
import java.util.UUID;

@RestController
@RequestMapping("/api/v1/auth")
@RequiredArgsConstructor
public class AuthController {
    private static final String COOKIE = "accart_rt";
    private final AuthenticationService auth;

    @PostMapping("/login")
    public ResponseEntity<TokenResponse> login(@Valid @RequestBody LoginRequest request, HttpServletRequest http) {
        return granted(auth.login(request, client(http)));
    }

    @PostMapping("/refresh")
    public ResponseEntity<TokenResponse> refresh(@CookieValue(name = COOKIE, required = false) String token,
                                                 HttpServletRequest http) {
        return granted(auth.refresh(token, client(http)));
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(@CookieValue(name = COOKIE, required = false) String token) {
        auth.logout(token);
        return ResponseEntity.noContent().header(HttpHeaders.SET_COOKIE, cookie("", 0)).build();
    }

    @GetMapping("/me")
    public UserResponse me(@AuthenticationPrincipal Jwt jwt) {
        return auth.me(UUID.fromString(jwt.getSubject()));
    }

    @GetMapping("/admin/stats")
    public Map<String, Long> stats() {
        return Map.of("users", auth.userCount());
    }

    private static Client client(HttpServletRequest request) {
        return new Client(request.getRemoteAddr(), request.getHeader(HttpHeaders.USER_AGENT));
    }

    private static ResponseEntity<TokenResponse> granted(Grant grant) {
        return ResponseEntity.ok().header(HttpHeaders.SET_COOKIE, cookie(grant.refreshToken(), grant.refreshSeconds()))
                .body(grant.access());
    }

    private static String cookie(String token, long seconds) {
        return ResponseCookie.from(COOKIE, token).path("/api/v1/auth").secure(true)
                .httpOnly(true).sameSite("Strict").maxAge(seconds).build().toString();
    }
}
