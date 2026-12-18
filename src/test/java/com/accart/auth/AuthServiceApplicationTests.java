package com.accart.auth;

import com.accart.auth.notification.AuthMailSender;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.context.annotation.Import;
import org.springframework.test.context.ActiveProfiles;
import org.springframework.test.context.bean.override.mockito.MockitoBean;

@SpringBootTest
@ActiveProfiles("test")
@Import(TestcontainersConfiguration.class)
class AuthServiceApplicationTests {



	@MockitoBean
    AuthMailSender authMailSender;

	@Test
	void contextLoads() {
	}
}