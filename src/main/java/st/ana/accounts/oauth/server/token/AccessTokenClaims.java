package st.ana.accounts.oauth.server.token;

import org.springframework.security.oauth2.jwt.Jwt;

import java.util.Arrays;
import java.util.Collection;
import java.util.Set;
import java.util.stream.Collectors;

/**
 * AnAccount가 발급하는 Access Token의 공통 claim 및 scope 규칙.
 *
 * <p>사용자 토큰과 서비스(Client Credentials) 토큰을 {@code token_type} claim으로 구분한다.
 */
public final class AccessTokenClaims {

    public static final String CLAIM_TOKEN_TYPE = "token_type";
    public static final String CLAIM_CLIENT_ID = "client_id";

    public static final String TOKEN_TYPE_USER = "user";
    public static final String TOKEN_TYPE_SERVICE = "service";

    public static final String SERVICE_AUTHORITY = "SERVICE";

    /**
     * 서비스가 특정 Namespace에 대해 Owner Bootstrap을 수행할 수 있는 Scope 규칙.
     */
    public static final String BOOTSTRAP_SCOPE_PREFIX = "permission:bootstrap:";

    private AccessTokenClaims() {
    }

    public static String bootstrapScope(String namespace) {
        return BOOTSTRAP_SCOPE_PREFIX + namespace;
    }

    public static Set<String> extractScopes(Jwt jwt) {
        Object scope = jwt.getClaim("scope");
        if (scope instanceof Collection<?> collection) {
            return collection.stream()
                    .map(String::valueOf)
                    .filter(value -> !value.isBlank())
                    .collect(Collectors.toUnmodifiableSet());
        }
        if (scope instanceof String value) {
            return Arrays.stream(value.split("\\s+"))
                    .filter(part -> !part.isBlank())
                    .collect(Collectors.toUnmodifiableSet());
        }
        return Set.of();
    }
}
