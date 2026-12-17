package com.accart.auth.exception;

import com.accart.auth.dto.request.RegisterRequest;
import jakarta.validation.Valid;
import org.junit.jupiter.api.Test;
import org.springframework.http.MediaType;
import org.springframework.test.web.servlet.MockMvc;
import org.springframework.test.web.servlet.setup.MockMvcBuilders;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;

import java.time.Clock;
import java.time.Duration;

import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.not;
import static org.hamcrest.Matchers.containsString;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.get;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.content;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.jsonPath;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

class GlobalExceptionHandlerTest {

    private final MockMvc mockMvc = MockMvcBuilders
            .standaloneSetup(new TestController())
            .setControllerAdvice(new GlobalExceptionHandler(Clock.systemUTC()))
            .build();

    @Test
    void validationFailureListsFieldsWithoutEchoingRejectedValues() throws Exception {
        String body = """
                {"fullName":"","email":"not-an-email","password":"weakpw"}
                """;

        mockMvc.perform(post("/test/register").contentType(MediaType.APPLICATION_JSON).content(body))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("VALIDATION_FAILED"))
                .andExpect(jsonPath("$.status").value(400))
                .andExpect(jsonPath("$.path").value("/test/register"))
                .andExpect(jsonPath("$.fieldErrors[*].field",
                        containsInAnyOrder("fullName", "email", "password")))
                .andExpect(content().string(not(containsString("weakpw"))))
                .andExpect(content().string(not(containsString("not-an-email"))));
    }

    @Test
    void malformedJsonReturnsGenericMessage() throws Exception {
        mockMvc.perform(post("/test/register").contentType(MediaType.APPLICATION_JSON).content("{bad"))
                .andExpect(status().isBadRequest())
                .andExpect(jsonPath("$.code").value("MALFORMED_REQUEST"))
                .andExpect(jsonPath("$.fieldErrors").doesNotExist());
    }

    @Test
    void domainExceptionUsesItsErrorCodeAndStatus() throws Exception {
        mockMvc.perform(get("/test/conflict"))
                .andExpect(status().isConflict())
                .andExpect(jsonPath("$.code").value("EMAIL_ALREADY_REGISTERED"))
                .andExpect(jsonPath("$.path").value("/test/conflict"))
                .andExpect(jsonPath("$.timestamp").exists());
    }

    @Test
    void tooManyRequestsSetsRetryAfterHeader() throws Exception {
        mockMvc.perform(get("/test/throttled"))
                .andExpect(status().isTooManyRequests())
                .andExpect(header().string("Retry-After", "60"))
                .andExpect(jsonPath("$.code").value("TOO_MANY_REQUESTS"));
    }

    @Test
    void unsupportedMethodKeepsAllowHeaderAndUsesOurShape() throws Exception {
        mockMvc.perform(get("/test/register"))
                .andExpect(status().isMethodNotAllowed())
                .andExpect(header().exists("Allow"))
                .andExpect(jsonPath("$.code").value("METHOD_NOT_ALLOWED"));
    }

    @Test
    void unexpectedExceptionNeverLeaksDetails() throws Exception {
        mockMvc.perform(get("/test/boom"))
                .andExpect(status().isInternalServerError())
                .andExpect(jsonPath("$.code").value("INTERNAL_ERROR"))
                .andExpect(content().string(not(containsString("secret detail"))));
    }

    @RestController
    @RequestMapping("/test")
    static class TestController {

        @PostMapping("/register")
        void register(@Valid @RequestBody RegisterRequest request) {
        }

        @GetMapping("/conflict")
        void conflict() {
            throw new EmailAlreadyRegisteredException();
        }

        @GetMapping("/throttled")
        void throttled() {
            throw new TooManyRequestsException(Duration.ofSeconds(60));
        }

        @GetMapping("/boom")
        void boom() {
            throw new IllegalStateException("secret detail");
        }
    }
}