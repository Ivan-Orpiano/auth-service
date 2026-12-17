package com.accart.auth.config;

import com.accart.auth.entity.User;
import com.accart.auth.security.AuthenticatedUser;
import com.accart.auth.security.jwt.AccessTokenService;
import com.accart.auth.security.jwt.JwtAccessTokenService;
import com.accart.auth.security.web.RestAccessDeniedHandler;
import com.accart.auth.security.web.RestAuthenticationEntryPoint;
import com.accart.auth.security.web.SecurityErrorWriter;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.webmvc.test.autoconfigure.WebMvcTest;
import org.springframework.context.annotation.Import;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.annotation.AuthenticationPrincipal;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RestController;

import java.util.Arrays;
import java.util.Base64;
import java.util.UUID;

import static org.hamcrest.Matchers.containsString;
import static org.springframework.http.HttpHeaders.AUTHORIZATION;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

@WebMvcTest(controllers = SecurityConfigTest.ProbeController.class)
@Import({SecurityConfig.class, JwtConfig.class, AuthConfig.class, JwtAccessTokenService.class,
        RestAuthenticationEntryPoint.class, RestAccessDeniedHandler.class, SecurityErrorWriter.class,
        SecurityConfigTest.ProbeController.class})
class SecurityConfigTest {

    @DynamicPropertySource
    static void jwtSecret(DynamicPropertyRegistry registry) {
        byte[] key = new byte[32];
        Arrays.fill(key, (byte) 7);
        registry.add("accart.auth.jwt.secret", () -> Base64.getEncoder().encodeToString(key));
    }

    @Autowired
    private MockMvc mockMvc;

    @Autowired
    private AccessTokenService accessTokenService;

    @Test
    void publicAuthEndpointsNeedNoToken() throws Exception {
        mockMvc.perform(post("/api/auth/login"))
                .andExpect(status().isOk());
    }

    @Test
    void protectedEndpointWithoutTokenReturns401InSharedShape() throws Exception {
        mockMvc.perform(get("/api/users/me"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", "Bearer"))
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"))
                .andExpect(jsonPath("$.path").value("/api/users/me"));
    }

    @Test
    void garbageTokenReturns401WithInvalidTokenChallenge() throws Exception {
        mockMvc.perform(get("/api/users/me").header(AUTHORIZATION, "Bearer not-a-jwt"))
                .andExpect(status().isUnauthorized())
                .andExpect(header().string("WWW-Authenticate", containsString("invalid_token")))
                .andExpect(jsonPath("$.code").value("UNAUTHORIZED"));
    }

    @Test
    void validTokenReachesTheControllerWithItsIdentity() throws Exception {
        User user = user(false);

        mockMvc.perform(get("/api/users/me").header(AUTHORIZATION, bearerFor(user)))
                .andExpect(status().isOk())
                .andExpect(content().string(user.getId().toString()));
    }

    @Test
    void regularUserIsForbiddenOnAdminEndpoint() throws Exception {
        mockMvc.perform(get("/api/admin/probe").header(AUTHORIZATION, bearerFor(user(false))))
                .andExpect(status().isForbidden())
                .andExpect(jsonPath("$.code").value("FORBIDDEN"));
    }

    @Test
    void superuserCanReachAdminEndpoint() throws Exception {
        mockMvc.perform(get("/api/admin/probe").header(AUTHORIZATION, bearerFor(user(true))))
                .andExpect(status().isOk());
    }

    private String bearerFor(User user) {
        return "Bearer " + accessTokenService.issue(user, UUID.randomUUID()).value();
    }

    private static User user(boolean superuser) {
        User user = new User();
        user.setId(UUID.randomUUID());
        user.setSuperuser(superuser);
        return user;
    }

    @RestController
    public static class ProbeController {

        @PostMapping("/api/auth/login")
        public void login() {
        }

        @GetMapping("/api/users/me")
        public String me(@AuthenticationPrincipal Jwt jwt) {
            return AuthenticatedUser.from(jwt).userId().toString();
        }

        @GetMapping("/api/admin/probe")
        @PreAuthorize("hasRole('ADMIN')")
        public String admin() {
            return "ok";
        }
    }
}