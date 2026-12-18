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
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

@Service
public class RegistrationService {

    private final UserRepository userRepository;
    private final PasswordService passwordService;
    private final OneTimeTokenIssuer tokenIssuer;
    private final AuthMailSender mailSender;
    private final AfterCommitExecutor afterCommit;
    private final UserMapper userMapper;

    public RegistrationService(UserRepository userRepository,
                               PasswordService passwordService,
                               OneTimeTokenIssuer tokenIssuer,
                               AuthMailSender mailSender,
                               AfterCommitExecutor afterCommit,
                               UserMapper userMapper) {
        this.userRepository = userRepository;
        this.passwordService = passwordService;
        this.tokenIssuer = tokenIssuer;
        this.mailSender = mailSender;
        this.afterCommit = afterCommit;
        this.userMapper = userMapper;
    }

    @Transactional
    public RegisterResponse register(RegisterRequest request) {
        if (userRepository.existsByEmail(request.email())) {
            throw new EmailAlreadyRegisteredException();
        }

        User user = new User();
        user.setEmail(request.email());
        user.setFullName(request.fullName());
        user.setPhone(request.phone());
        user.setPasswordHash(passwordService.hash(request.password()));
        try {
            userRepository.saveAndFlush(user);
        } catch (DataIntegrityViolationException raceOnUniqueEmail) {
            throw new EmailAlreadyRegisteredException();
        }

        IssuedToken token = tokenIssuer.issueSignupToken(user);
        String email = user.getEmail();
        String fullName = user.getFullName();
        afterCommit.execute(() -> mailSender.sendVerificationEmail(email, fullName, token.value()));

        return new RegisterResponse(userMapper.toResponse(user), AuthMessages.REGISTERED);
    }
}