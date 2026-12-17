package com.accart.auth.security.web;

import com.accart.auth.exception.ErrorCode;
import org.junit.jupiter.api.Test;
import org.springframework.mock.web.MockHttpServletRequest;
import org.springframework.mock.web.MockHttpServletResponse;

import java.time.Clock;

import static org.assertj.core.api.Assertions.assertThat;

class SecurityErrorWriterTest {

    private final SecurityErrorWriter writer = new SecurityErrorWriter(Clock.systemUTC());

    @Test
    void writesStatusAndJsonBodyInTheSharedErrorShape() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/api/users/me");
        MockHttpServletResponse response = new MockHttpServletResponse();

        writer.write(request, response, ErrorCode.UNAUTHORIZED);

        assertThat(response.getStatus()).isEqualTo(401);
        assertThat(response.getContentType()).startsWith("application/json");
        assertThat(response.getContentAsString())
                .contains("\"status\":401")
                .contains("\"code\":\"UNAUTHORIZED\"")
                .contains("\"path\":\"/api/users/me\"")
                .contains("\"timestamp\":\"");
    }

    @Test
    void escapesQuotesAndControlCharactersInThePath() throws Exception {
        MockHttpServletRequest request = new MockHttpServletRequest("GET", "/a\"b\\c");
        MockHttpServletResponse response = new MockHttpServletResponse();

        writer.write(request, response, ErrorCode.FORBIDDEN);

        assertThat(response.getContentAsString()).contains("\"path\":\"/a\\\"b\\\\c\"");
        assertThat(SecurityErrorWriter.escape("line\nbreak\u0001")).isEqualTo("line\\nbreak\\u0001");
    }
}