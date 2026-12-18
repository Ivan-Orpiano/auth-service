package com.accart.auth.mapper;

import com.accart.auth.dto.response.UserResponse;
import com.accart.auth.entity.User;
import org.springframework.stereotype.Component;

@Component
public class UserMapper {

    public UserResponse toResponse(User user) {
        return new UserResponse(
                user.getId(),
                user.getEmail(),
                user.isEmailVerified(),
                user.getFullName(),
                user.getPhone(),
                user.getAvatarUrl(),
                user.getLocale(),
                user.getTimezone(),
                user.getLastLoginAt(),
                user.getCreatedAt());
    }
}