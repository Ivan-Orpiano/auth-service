package com.accart.auth.config;

import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Profile;
import org.springframework.context.annotation.PropertySource;
import org.springframework.core.env.PropertiesPropertySource;
import org.springframework.core.io.support.EncodedResource;
import org.springframework.core.io.support.PropertiesLoaderUtils;
import org.springframework.core.io.support.PropertySourceFactory;

import java.io.IOException;
import java.util.Set;

@Configuration(proxyBeanMethods = false)
@Profile({"default", "local"})
@PropertySource(value = "file:./.env", ignoreResourceNotFound = true, factory = LocalMailConfig.MailCredentials.class)
class LocalMailConfig {
    static class MailCredentials implements PropertySourceFactory {
        @Override
        public PropertiesPropertySource createPropertySource(String name, EncodedResource resource) throws IOException {
            // The local .env also contains legacy database and profile settings.
            var credentials = PropertiesLoaderUtils.loadProperties(resource);
            credentials.keySet().retainAll(Set.of("MAIL_USERNAME", "MAIL_PASSWORD"));
            return new PropertiesPropertySource("localMailCredentials", credentials);
        }
    }
}
