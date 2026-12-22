package com.accart.auth.mapper;

import com.accart.auth.dto.response.UserResponse;
import com.accart.auth.entity.User;
import org.springframework.stereotype.Component;

import java.util.List;

@Component
public class UserMapper {
    public UserResponse toResponse(User user) {
        return new UserResponse(user.getEmail(), user.getFullName(), user.isEmailVerified(),
                roles(user), user.getLastLoginAt());
    }

    public static List<String> roles(User user) {
        return user.isSuperuser() ? List.of("USER", "ADMIN") : List.of("USER");
    }
}
