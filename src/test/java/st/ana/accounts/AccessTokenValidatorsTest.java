package st.ana.accounts;

import org.junit.jupiter.api.Test;
import org.springframework.security.oauth2.core.OAuth2TokenValidatorResult;
import org.springframework.security.oauth2.jwt.Jwt;
import st.ana.accounts.oauth.server.token.AccessTokenClaims;
import st.ana.accounts.oauth.server.token.AccessTokenValidators;

import java.time.Instant;
import java.util.List;

import static org.assertj.core.api.Assertions.assertThat;

class AccessTokenValidatorsTest {

    private static final String ISSUER = "http://localhost:8080";
    private static final String CLIENT_ID = "anannouncement";

    @Test
    void serviceValidatorAcceptsClientCredentialsToken() {
        assertThat(validateService(jwt(AccessTokenClaims.TOKEN_TYPE_SERVICE, CLIENT_ID)).hasErrors()).isFalse();
    }

    @Test
    void serviceValidatorRejectsUserToken() {
        assertThat(validateService(jwt(AccessTokenClaims.TOKEN_TYPE_USER, CLIENT_ID)).hasErrors()).isTrue();
    }

    @Test
    void serviceValidatorRejectsTokenWithoutTokenType() {
        assertThat(validateService(jwt(null, CLIENT_ID)).hasErrors()).isTrue();
    }

    @Test
    void serviceValidatorRequiresClientIdClaimAndMatchingAudience() {
        Instant now = Instant.now();
        Jwt missingClientId = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .issuer(ISSUER)
                .subject(CLIENT_ID)
                .audience(List.of(CLIENT_ID))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(300))
                .claim(AccessTokenClaims.CLAIM_TOKEN_TYPE, AccessTokenClaims.TOKEN_TYPE_SERVICE)
                .build();
        Jwt wrongAudience = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .issuer(ISSUER)
                .subject(CLIENT_ID)
                .audience(List.of("someone-else"))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(300))
                .claim(AccessTokenClaims.CLAIM_TOKEN_TYPE, AccessTokenClaims.TOKEN_TYPE_SERVICE)
                .claim(AccessTokenClaims.CLAIM_CLIENT_ID, CLIENT_ID)
                .build();

        assertThat(validateService(missingClientId).hasErrors()).isTrue();
        assertThat(validateService(wrongAudience).hasErrors()).isTrue();
    }

    @Test
    void userValidatorRejectsServiceToken() {
        OAuth2TokenValidatorResult result =
                AccessTokenValidators.user(ISSUER).validate(jwt(AccessTokenClaims.TOKEN_TYPE_SERVICE, CLIENT_ID));
        assertThat(result.hasErrors()).isTrue();
    }

    @Test
    void userValidatorRejectsTokenWithoutTokenType() {
        OAuth2TokenValidatorResult result =
                AccessTokenValidators.user(ISSUER).validate(jwt(null, CLIENT_ID));
        assertThat(result.hasErrors()).isTrue();
    }

    private static OAuth2TokenValidatorResult validateService(Jwt jwt) {
        return AccessTokenValidators.service(ISSUER).validate(jwt);
    }

    private static Jwt jwt(String tokenType, String clientId) {
        Instant now = Instant.now();
        Jwt.Builder builder = Jwt.withTokenValue("token")
                .header("alg", "RS256")
                .issuer(ISSUER)
                .subject(clientId)
                .audience(List.of(clientId))
                .issuedAt(now)
                .expiresAt(now.plusSeconds(300))
                .claim(AccessTokenClaims.CLAIM_CLIENT_ID, clientId);
        if (tokenType != null) {
            builder.claim(AccessTokenClaims.CLAIM_TOKEN_TYPE, tokenType);
        }
        return builder.build();
    }
}
