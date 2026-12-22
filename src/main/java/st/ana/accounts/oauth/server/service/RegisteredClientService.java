package st.ana.accounts.oauth.server.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.jspecify.annotations.Nullable;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.ClientAuthenticationMethod;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClient;
import org.springframework.security.oauth2.server.authorization.client.RegisteredClientRepository;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.ConfigurationSettingNames;
import org.springframework.security.oauth2.server.authorization.settings.OAuth2TokenFormat;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Service;
import st.ana.accounts.oauth.server.model.OAuthClient;
import st.ana.accounts.oauth.server.repository.OAuthClientRepository;

import java.time.Duration;
import java.util.HashMap;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

@Service
@RequiredArgsConstructor
public class RegisteredClientService implements RegisteredClientRepository {

    private static final TypeReference<Map<String, Object>> SETTINGS_TYPE =
            new TypeReference<>() {};

    private static final Set<String> DURATION_KEYS = Set.of(
            ConfigurationSettingNames.Token.AUTHORIZATION_CODE_TIME_TO_LIVE,
            ConfigurationSettingNames.Token.ACCESS_TOKEN_TIME_TO_LIVE,
            ConfigurationSettingNames.Token.REFRESH_TOKEN_TIME_TO_LIVE,
            ConfigurationSettingNames.Token.DEVICE_CODE_TIME_TO_LIVE
    );

    private static final String ACCESS_TOKEN_FORMAT =
            ConfigurationSettingNames.Token.ACCESS_TOKEN_FORMAT;

    private final OAuthClientRepository clientRepository;
    private final ObjectMapper objMapper;

    @Override
    public void save(RegisteredClient registeredClient) {
        OAuthClient client = OAuthClient.builder()
                .id(registeredClient.getId())
                .name(registeredClient.getClientName())
                .secret(registeredClient.getClientSecret())
                .scopes(registeredClient.getScopes())
                .tokenSettings(writeSettings(registeredClient.getTokenSettings().getSettings()))
                .clientSettings(writeSettings(registeredClient.getClientSettings().getSettings()))
                .authenticationMethods(registeredClient.getClientAuthenticationMethods().stream()
                        .map(ClientAuthenticationMethod::getValue)
                        .collect(Collectors.toSet()))
                .redirectUris(registeredClient.getRedirectUris())
                .postLogoutRedirectUris(registeredClient.getPostLogoutRedirectUris())
                .authorizationGrantTypes(registeredClient.getAuthorizationGrantTypes().stream()
                        .map(AuthorizationGrantType::getValue)
                        .collect(Collectors.toSet()))
                .build();

        clientRepository.save(client);
    }

    @Override
    public @Nullable RegisteredClient findById(String id) {
        return findByClientId(id);
    }

    @Override
    public @Nullable RegisteredClient findByClientId(String clientId) {
        return clientRepository.findById(clientId)
                .map(this::toRegisteredClient)
                .orElse(null);
    }

    private RegisteredClient toRegisteredClient(OAuthClient client) {
        return RegisteredClient.withId(client.getId())
                .clientId(client.getId())
                .clientName(client.getName())
                .clientSecret(client.getSecret())
                .scopes(scopes -> scopes.addAll(client.getScopes()))
                .tokenSettings(readTokenSettings(client.getTokenSettings()))
                .clientSettings(readClientSettings(client.getClientSettings()))
                .clientAuthenticationMethods(methods -> methods.addAll(
                        client.getAuthenticationMethods().stream()
                                .map(ClientAuthenticationMethod::new)
                                .collect(Collectors.toSet())))
                .redirectUris(uris -> uris.addAll(client.getRedirectUris()))
                .postLogoutRedirectUris(uris -> uris.addAll(client.getPostLogoutRedirectUris()))
                .authorizationGrantTypes(types -> types.addAll(
                        client.getAuthorizationGrantTypes().stream()
                                .map(AuthorizationGrantType::new)
                                .collect(Collectors.toSet())))
                .build();
    }

    private String writeSettings(Map<String, Object> settings) {
        try {
            return objMapper.writeValueAsString(settings);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize OAuth client settings", e);
        }
    }

    private Map<String, Object> readSettings(@Nullable String storedSettings) {
        if (storedSettings == null || storedSettings.isBlank()) {
            return new HashMap<>();
        }
        try {
            return objMapper.readValue(storedSettings, SETTINGS_TYPE);
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to deserialize OAuth client settings", e);
        }
    }

    private ClientSettings readClientSettings(@Nullable String storedSettings) {
        Map<String, Object> settings = new HashMap<>();
        settings.put(ConfigurationSettingNames.Client.REQUIRE_PROOF_KEY, false);
        settings.put(ConfigurationSettingNames.Client.REQUIRE_AUTHORIZATION_CONSENT, false);
        settings.putAll(readSettings(storedSettings));
        return ClientSettings.withSettings(settings).build();
    }

    private TokenSettings readTokenSettings(@Nullable String storedSettings) {
        Map<String, Object> fixed = fixDurations(readSettings(storedSettings));
        return TokenSettings.builder()
                .settings(settings -> settings.putAll(fixed))
                .build();
    }

    private static Map<String, Object> fixDurations(Map<String, Object> settings) {
        Map<String, Object> result = new LinkedHashMap<>(settings);
        for (String key : DURATION_KEYS) {
            Object value = result.get(key);
            if (value instanceof String s) {
                result.put(key, Duration.parse(s));
            } else if (value instanceof Number n) {
                long seconds = n.longValue();
                long nanos = (long) ((n.doubleValue() - seconds) * 1_000_000_000L);
                result.put(key, Duration.ofSeconds(seconds, nanos));
            }
        }

        Object tokenFormat = result.get(ACCESS_TOKEN_FORMAT);
        if (tokenFormat instanceof Map<?, ?> map) {
            Object value = map.get("value");
            if (value != null) {
                result.put(ACCESS_TOKEN_FORMAT, new OAuth2TokenFormat(value.toString()));
            }
        } else if (tokenFormat instanceof String format) {
            result.put(ACCESS_TOKEN_FORMAT, new OAuth2TokenFormat(format));
        }

        return result;
    }
}
