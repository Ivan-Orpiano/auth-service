package com.accart.auth.service;

import com.accart.auth.dto.response.MessageResponse;
import com.accart.auth.dto.response.SessionResponse;
import com.accart.auth.exception.InvalidSessionException;
import com.accart.auth.exception.SessionNotFoundException;
import com.accart.auth.mapper.SessionMapper;
import com.accart.auth.repository.UserSessionRepository;
import com.accart.auth.security.AuthenticatedUser;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;

import java.time.Clock;
import java.util.List;
import java.util.UUID;

@Service
public class SessionService {

    private final UserSessionRepository sessionRepository;
    private final SessionMapper sessionMapper;
    private final Clock clock;

    public SessionService(UserSessionRepository sessionRepository, SessionMapper sessionMapper, Clock clock) {
        this.sessionRepository = sessionRepository;
        this.sessionMapper = sessionMapper;
        this.clock = clock;
    }

    /** The access token is valid, but is the login session behind it still active? */
    @Transactional(readOnly = true)
    public void requireActiveSession(AuthenticatedUser principal) {
        if (!sessionRepository.existsActive(principal.sessionId(), principal.userId(), clock.instant())) {
            throw new InvalidSessionException();
        }
    }

    @Transactional(readOnly = true)
    public List<SessionResponse> listActiveSessions(AuthenticatedUser principal) {
        requireActiveSession(principal);
        return sessionRepository.findActiveByUserId(principal.userId(), clock.instant()).stream()
                .map(session -> sessionMapper.toResponse(session, principal.sessionId()))
                .toList();
    }

    @Transactional
    public MessageResponse revokeSession(AuthenticatedUser principal, UUID sessionId) {
        requireActiveSession(principal);
        if (sessionRepository.revokeOwnedSession(sessionId, principal.userId(), clock.instant()) == 0) {
            throw new SessionNotFoundException();
        }
        return new MessageResponse(AuthMessages.SESSION_REVOKED);
    }
}