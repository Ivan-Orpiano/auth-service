package com.accart.auth.service;

import com.accart.auth.dto.request.RegisterRequest;
import com.accart.auth.dto.response.RegisterResponse;
import com.accart.auth.entity.User;
import com.accart.auth.exception.EmailAlreadyRegisteredException;
import com.accart.auth.mapper.UserMapper;
import com.accart.auth.notification.AuthMailSender;
import com.accart.auth.repository.UserRepository;
import com.accart.auth.security.IssuedToken;
import com.accart.auth.security.PasswordService;
import com.accart.auth.util.AfterCommitExecutor;
import org.junit.jupiter.api.Test;
import org.mockito.ArgumentCaptor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.never;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

class RegistrationServiceTest {

    private final UserRepository userRepository = mock(UserRepository.class);
    private final OneTimeTokenIssuer tokenIssuer = mock(OneTimeTokenIssuer.class);
    private final AuthMailSender mailSender = mock(AuthMailSender.class);
    private final RegistrationService service = new RegistrationService(
            userRepository, new PasswordService(new BCryptPasswordEncoder(4)), tokenIssuer,
            mailSender, new AfterCommitExecutor(), new UserMapper());

    private final RegisterRequest request =
            new RegisterRequest("Ana Cruz", "Ana@Example.com", "Correct1Horse", null);

    @Test
    void registersAnUnverifiedUserWithAHashedPasswordAndSendsTheEmail() {
        when(userRepository.existsByEmail("ana@example.com")).thenReturn(false);
        when(userRepository.saveAndFlush(any(User.class))).thenAnswer(call -> call.getArgument(0));
        when(tokenIssuer.issueSignupToken(any(User.class))).thenReturn(new IssuedToken("raw-token", new byte[32]));

        RegisterResponse response = service.register(request);

        ArgumentCaptor<User> saved = ArgumentCaptor.forClass(User.class);
        verify(userRepository).saveAndFlush(saved.capture());
        assertThat(saved.getValue().getEmail()).isEqualTo("ana@example.com");
        assertThat(saved.getValue().isEmailVerified()).isFalse();
        assertThat(saved.getValue().getPasswordHash()).isNotEqualTo("Correct1Horse").startsWith("$2");
        assertThat(response.message()).isEqualTo(AuthMessages.REGISTERED);
        verify(mailSender).sendVerificationEmail("ana@example.com", "Ana Cruz", "raw-token");
    }

    @Test
    void duplicateEmailIsRejectedBeforeAnythingIsSaved() {
        when(userRepository.existsByEmail("ana@example.com")).thenReturn(true);

        assertThatThrownBy(() -> service.register(request)).isInstanceOf(EmailAlreadyRegisteredException.class);
        verify(userRepository, never()).saveAndFlush(any());
    }

    @Test
    void aUniqueConstraintRaceBecomesTheSameException() {
        when(userRepository.existsByEmail("ana@example.com")).thenReturn(false);
        when(userRepository.saveAndFlush(any(User.class))).thenThrow(new DataIntegrityViolationException("dup"));

        assertThatThrownBy(() -> service.register(request)).isInstanceOf(EmailAlreadyRegisteredException.class);
        verify(mailSender, never()).sendVerificationEmail(any(), any(), any());
    }
}