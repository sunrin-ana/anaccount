package st.ana.accounts.oauth.server.token;

import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtIssuerValidator;
import org.springframework.security.oauth2.jwt.JwtValidators;

import java.util.ArrayList;
import java.util.List;

/**
 * Access Token 검증 규칙.
 *
 * <p>공통으로 서명/만료/발급자({@code iss})를 검증하고, 토큰 종류에 따라
 * 사용자 API와 서비스 API가 서로의 토큰을 받아들이지 않도록 구분한다.
 */
public final class AccessTokenValidators {

    private static final String INVALID_TOKEN = "invalid_token";

    private AccessTokenValidators() {
    }

    public static OAuth2TokenValidator<Jwt> defaultValidator(String issuer) {
        return JwtValidators.createDefaultWithIssuer(issuer);
    }

    public static OAuth2TokenValidator<Jwt> user(String issuer) {
        return JwtValidators.createDefaultWithValidators(List.of(
                new JwtIssuerValidator(issuer),
                tokenTypeValidator(AccessTokenClaims.TOKEN_TYPE_USER)));
    }

    public static OAuth2TokenValidator<Jwt> service(String issuer) {
        return JwtValidators.createDefaultWithValidators(List.of(
                new JwtIssuerValidator(issuer),
                AccessTokenValidators::validateServiceToken));
    }

    private static OAuth2TokenValidator<Jwt> tokenTypeValidator(String expectedType) {
        return jwt -> expectedType.equals(jwt.getClaimAsString(AccessTokenClaims.CLAIM_TOKEN_TYPE))
                ? OAuth2TokenValidatorResult.success()
                : failure("Access token is not a " + expectedType + " token");
    }

    private static OAuth2TokenValidatorResult validateServiceToken(Jwt jwt) {
        List<String> errors = new ArrayList<>();
        if (!AccessTokenClaims.TOKEN_TYPE_SERVICE.equals(jwt.getClaimAsString(AccessTokenClaims.CLAIM_TOKEN_TYPE))) {
            errors.add("Access token is not a service token");
        }

        String clientId = jwt.getClaimAsString(AccessTokenClaims.CLAIM_CLIENT_ID);
        if (clientId == null || clientId.isBlank()) {
            errors.add("client_id claim is missing");
        } else {
            if (!clientId.equals(jwt.getSubject())) {
                errors.add("client_id claim does not match subject");
            }
            List<String> audience = jwt.getAudience();
            if (audience == null || !audience.contains(clientId)) {
                errors.add("audience does not contain client_id");
            }
        }

        return errors.isEmpty()
                ? OAuth2TokenValidatorResult.success()
                : failure(String.join("; ", errors));
    }

    private static OAuth2TokenValidatorResult failure(String description) {
        return OAuth2TokenValidatorResult.failure(new OAuth2Error(INVALID_TOKEN, description, null));
    }
}
