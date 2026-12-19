package com.accart.auth.service;

import com.accart.auth.dto.request.LoginRequest;
import com.accart.auth.entity.User;
import com.accart.auth.entity.UserSession;
import com.accart.auth.exception.AuthException;
import com.accart.auth.exception.InvalidRefreshTokenException;
import com.accart.auth.mapper.UserMapper;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.AccessTokens;
import com.accart.auth.security.OpaqueTokens;
import com.accart.auth.security.RequestLimits;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.support.TransactionTemplate;

import java.time.Duration;
import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.*;

class DefaultAuthenticationServiceTest {
    private final UserRepository users = mock(UserRepository.class);
    private final UserSessionRepository sessions = mock(UserSessionRepository.class);
    private final PasswordEncoder passwords = mock(PasswordEncoder.class);
    private final RequestLimits limits = mock(RequestLimits.class);
    private final AccessTokens tokens = mock(AccessTokens.class);
    private final AuthenticationService.Client client = new AuthenticationService.Client("127.0.0.1", "Test");

    private AuthenticationService service() {
        when(passwords.encode(anyString())).thenReturn("dummy");
        return new DefaultAuthenticationService(users, sessions, passwords, tokens, limits, new UserMapper(),
                new TransactionTemplate(mock(PlatformTransactionManager.class)), Duration.ofDays(30));
    }

    @Test
    void missingAccountPaysBcryptCostAndKeepsFailedAttempt() {
        LoginRequest request = new LoginRequest("Nobody@example.test", "Test-password-449!");
        var auth = service();
        assertThatThrownBy(() -> auth.login(request, client)).isInstanceOf(AuthException.class)
                .hasMessage("Invalid email or password");
        verify(passwords).matches(request.password(), "dummy");
        verify(limits).checkLoginEmail("nobody@example.test");
        verify(limits, never()).clearLogin(any());
        verifyNoInteractions(sessions, tokens);
    }

    @Test
    void reusedRefreshTokenRevokesOnlyItsFamilyWithoutIssuingNewCredentials() {
        var auth = service();
        String raw = OpaqueTokens.generate();
        byte[] hash = OpaqueTokens.hash(raw);
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setEmailVerified(true);
        UserSession previous = new UserSession();
        previous.setUser(user);
        previous.setFamilyId(UUID.randomUUID());
        previous.revoke();
        when(sessions.findOwner(hash)).thenReturn(Optional.of(user.getId()));
        when(users.findLockedById(user.getId())).thenReturn(Optional.of(user));
        when(sessions.findLockedByTokenHash(hash)).thenReturn(Optional.of(previous));
        assertThatThrownBy(() -> auth.refresh(raw, client)).isInstanceOf(InvalidRefreshTokenException.class);
        verify(sessions).revokeFamily(eq(previous.getFamilyId()), any(Instant.class));
        verify(sessions, never()).save(any());
        verifyNoInteractions(tokens);
    }
}
