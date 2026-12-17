package com.accart.auth.mapper;

import com.accart.auth.dto.response.SessionResponse;
import com.accart.auth.entity.UserSession;
import org.springframework.stereotype.Component;

import java.util.UUID;

@Component
public class SessionMapper {

    public SessionResponse toResponse(UserSession session, UUID currentSessionId) {
        return new SessionResponse(
                session.getId(),
                session.getUserAgent(),
                session.getIpAddressText(),
                session.getCreatedAt(),
                session.getExpiresAt(),
                session.getId().equals(currentSessionId));
    }
}