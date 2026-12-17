package com.accart.auth.security.jwt;

import com.accart.auth.entity.User;

import java.util.UUID;

public interface AccessTokenService {

    /** Issues a signed access token bound to the user and the login session it belongs to. */
    AccessToken issue(User user, UUID sessionId);
}