package com.accart.auth.config;

import com.accart.auth.security.SecurityErrors;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;
import org.springframework.http.HttpHeaders;
import org.springframework.mock.web.MockFilterChain;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;
import org.springframework.web.filter.CorsFilter;
import tools.jackson.databind.ObjectMapper;

import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

class CorsPolicyTest {
    private static final String ORIGIN = "https://shop.example.com";
    private final ObjectMapper mapper = new ObjectMapper();
    private final SecurityErrors errors = new SecurityErrors(mapper);
    private final CorsFilter filter = new SecurityConfig().corsFilter(List.of(ORIGIN), errors);

    @Test
    void preflightAllowsCredentialsOnlyFromConfiguredOrigin() throws Exception {
        var request = new MockHttpServletRequest("OPTIONS", "/api/v1/auth/login");
        request.addHeader(HttpHeaders.ORIGIN, ORIGIN);
        request.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_METHOD, "POST");
        request.addHeader(HttpHeaders.ACCESS_CONTROL_REQUEST_HEADERS, "Content-Type");
        var response = new MockHttpServletResponse();
        var chain = new MockFilterChain();
        filter.doFilter(request, response, chain);
        assertThat(chain.getRequest()).isNull();
        assertThat(response.getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_ORIGIN)).isEqualTo(ORIGIN);
        assertThat(response.getHeader(HttpHeaders.ACCESS_CONTROL_ALLOW_CREDENTIALS)).isEqualTo("true");
    }

    @ParameterizedTest
    @ValueSource(strings = {"refresh", "logout"})
    void cookieRequestsRequireAnAllowedOrigin(String action) throws Exception {
        for (String origin : List.of("", "https://untrusted.example.com", ORIGIN)) {
            var request = new MockHttpServletRequest("POST", "/api/v1/auth/" + action);
            if (!origin.isEmpty()) {
                request.addHeader(HttpHeaders.ORIGIN, origin);
            }
            var response = new MockHttpServletResponse();
            var chain = new MockFilterChain();
            filter.doFilter(request, response, chain);
            if (ORIGIN.equals(origin)) {
                assertThat(chain.getRequest()).isSameAs(request);
            } else {
                assertThat(chain.getRequest()).isNull();
                assertThat(response.getStatus()).isEqualTo(403);
                assertThat(mapper.readTree(response.getContentAsByteArray()).get("error").asString())
                        .isEqualTo("FORBIDDEN");
            }
        }
    }

    @Test
    void wildcardConfigurationFailsAtStartup() {
        assertThatThrownBy(() -> new SecurityConfig().corsFilter(List.of("*"), errors))
                .isInstanceOf(IllegalArgumentException.class);
    }
}
