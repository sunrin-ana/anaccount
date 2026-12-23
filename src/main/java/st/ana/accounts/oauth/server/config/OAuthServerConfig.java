package st.ana.accounts.oauth.server.config;

import com.fasterxml.jackson.databind.ObjectMapper;
import com.fasterxml.jackson.databind.SerializationFeature;
import com.fasterxml.jackson.datatype.jsr310.JavaTimeModule;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.annotation.Order;
import org.springframework.http.MediaType;
import org.springframework.security.config.Customizer;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.OAuth2AuthorizationServerConfiguration;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.annotation.web.configurers.oauth2.server.authorization.OAuth2AuthorizationServerConfigurer;
import org.springframework.security.core.Authentication;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.security.oauth2.core.AuthorizationGrantType;
import org.springframework.security.oauth2.core.OAuth2TokenValidator;
import org.springframework.security.oauth2.core.oidc.OidcScopes;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.StandardClaimNames;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.jwt.NimbusJwtDecoder;
import org.springframework.security.oauth2.server.authorization.OAuth2Authorization;
import org.springframework.security.oauth2.server.authorization.OAuth2TokenType;
import org.springframework.security.oauth2.server.authorization.settings.AuthorizationServerSettings;
import org.springframework.security.oauth2.server.authorization.token.JwtEncodingContext;
import org.springframework.security.oauth2.server.authorization.token.OAuth2TokenCustomizer;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.LoginUrlAuthenticationEntryPoint;
import org.springframework.security.web.context.HttpSessionSecurityContextRepository;
import org.springframework.security.web.savedrequest.HttpSessionRequestCache;
import org.springframework.security.web.savedrequest.RequestCache;
import org.springframework.security.web.util.matcher.MediaTypeRequestMatcher;
import st.ana.accounts.oauth.client.OIDCUserPrincipal;
import st.ana.accounts.oauth.server.service.RegisteredClientService;
import st.ana.accounts.oauth.server.token.AccessTokenClaims;
import st.ana.accounts.oauth.server.token.AccessTokenValidators;
import st.ana.accounts.user.model.User;
import st.ana.accounts.user.repository.UserRepository;

import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.util.HashMap;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.UUID;

@Slf4j
@Configuration
@RequiredArgsConstructor
public class OAuthServerConfig {

    private static final String CLAIM_USER_ID = "user_id";
    private static final String CLAIM_USER_EMAIL = "user_email";
    private static final String CLAIM_USER_HANDLE = "user_handle";
    private static final String CLAIM_TYPE = "type";
    private static final String CLAIM_GENERATION = "generation";

    @Value("${spring.security.oauth2.authorizationserver.issuer:http://localhost:8080}")
    private String issuerUri;

    private final UserRepository userRepository;

    @Bean
    @Order(1)
    public SecurityFilterChain authorizationServerSecurityFilterChain(
            HttpSecurity http,
            RegisteredClientService service,
            RequestCache requestCache,
            @Qualifier("userResourceJwtDecoder") JwtDecoder userJwtDecoder) {
        OAuth2AuthorizationServerConfigurer authorizationServerConfigurer =
                new OAuth2AuthorizationServerConfigurer();
        http.securityMatcher(authorizationServerConfigurer.getEndpointsMatcher())
                .cors(Customizer.withDefaults())
                .csrf(AbstractHttpConfigurer::disable)
                .securityContext(ctx -> ctx.securityContextRepository(new HttpSessionSecurityContextRepository()))
                .requestCache(cache -> cache.requestCache(requestCache))
                .authorizeHttpRequests(authorize -> authorize.anyRequest().authenticated())
                .with(authorizationServerConfigurer, Customizer.withDefaults())
                // 로그인 페이지로 이동
                .exceptionHandling(exceptions -> exceptions.defaultAuthenticationEntryPointFor(
                        new LoginUrlAuthenticationEntryPoint("/login"),
                        new MediaTypeRequestMatcher(MediaType.TEXT_HTML)))
                // 리소스 서버(JWT) 인증 활성화 - 사용자 토큰만 허용
                .oauth2ResourceServer(resourceServer ->
                        resourceServer.jwt(jwt -> jwt.decoder(userJwtDecoder)));

        authorizationServerConfigurer
                .authorizationEndpoint(auth -> auth.consentPage("/oauth2/consent"))
                .registeredClientRepository(service)
                .oidc(oidc -> oidc.userInfoEndpoint(userInfo -> userInfo.userInfoMapper(ctx -> {
                    OAuth2Authorization authorization = ctx.getAuthorization();
                    String principalName = authorization.getPrincipalName();
                    Set<String> scopes = authorization.getAuthorizedScopes();
                    User user = userRepository.findByHandle(principalName).orElse(null);
                    return new OidcUserInfo(processClaims(user, principalName, scopes));
                })));

        return http.build();
    }

    private static Map<String, Object> processClaims(User user, String subject, Set<String> scopes) {
        Map<String, Object> claims = new HashMap<>();
        claims.put(StandardClaimNames.SUB, subject);
        if (user == null) {
            return claims;
        }

        claims.put(CLAIM_TYPE, user.getGeneration() == -1 ? "user" : "member");
        if (scopes.contains(OidcScopes.EMAIL) && user.getEmail() != null) {
            claims.put(StandardClaimNames.EMAIL, user.getEmail());
            // 클라이언트는 email_verified가 true일 때만 email을 신뢰한다
            // (OIDC Core 1.0 §5.3). 이 계정의 email은 Google 로그인으로
            // 확인된 값이므로 검증됨으로 표시한다.
            claims.put(StandardClaimNames.EMAIL_VERIFIED, true);
        }
        if (scopes.contains(OidcScopes.PROFILE) && user.getName() != null) {
            claims.put(StandardClaimNames.NAME, user.getName());
            claims.put(StandardClaimNames.PREFERRED_USERNAME, user.getHandle());
            claims.put(CLAIM_GENERATION, user.getGeneration());
        }
        return claims;
    }

    @Bean
    public OAuth2TokenCustomizer<JwtEncodingContext> jwtTokenCustomizer() {
        return context -> {
            if (!OAuth2TokenType.ACCESS_TOKEN.equals(context.getTokenType())) {
                return;
            }

            // Client Credentials Grant: 서비스 토큰으로 명시한다.
            if (AuthorizationGrantType.CLIENT_CREDENTIALS.equals(context.getAuthorizationGrantType())) {
                String clientId = context.getRegisteredClient().getClientId();
                log.debug("Customizing service access token for client {}", clientId);
                context.getClaims().claim(AccessTokenClaims.CLAIM_TOKEN_TYPE, AccessTokenClaims.TOKEN_TYPE_SERVICE);
                context.getClaims().claim(AccessTokenClaims.CLAIM_CLIENT_ID, clientId);
                context.getClaims().audience(List.of(clientId));
                return;
            }

            // 그 외 Access Token은 사용자 토큰이다.
            context.getClaims().claim(AccessTokenClaims.CLAIM_TOKEN_TYPE, AccessTokenClaims.TOKEN_TYPE_USER);

            Authentication principal = context.getPrincipal();
            if (principal == null || !(principal.getPrincipal() instanceof OIDCUserPrincipal oidcPrincipal)) {
                return;
            }

            User user = oidcPrincipal.getUser();
            log.debug("Customizing access token for user {}", user.getId());
            context.getClaims().claim(AccessTokenClaims.CLAIM_CLIENT_ID, context.getRegisteredClient().getClientId());
            context.getClaims().claim(CLAIM_USER_ID, user.getId());
            context.getClaims().claim(CLAIM_USER_EMAIL, user.getEmail());
            context.getClaims().claim(CLAIM_USER_HANDLE, user.getHandle());
        };
    }

    @Bean
    public JWKSource<SecurityContext> jwkSource() {
        KeyPair keyPair = generateRsaKey();
        RSAKey rsaKey = new RSAKey.Builder((RSAPublicKey) keyPair.getPublic())
                .privateKey((RSAPrivateKey) keyPair.getPrivate())
                .keyID(UUID.randomUUID().toString())
                .build();
        return new ImmutableJWKSet<>(new JWKSet(rsaKey));
    }

    private static KeyPair generateRsaKey() {
        try {
            KeyPairGenerator keyPairGenerator = KeyPairGenerator.getInstance("RSA");
            keyPairGenerator.initialize(2048);
            return keyPairGenerator.generateKeyPair();
        } catch (GeneralSecurityException e) {
            throw new IllegalStateException("Failed to generate RSA key pair", e);
        }
    }

    @Bean
    public AuthorizationServerSettings authorizationServerSettings() {
        return AuthorizationServerSettings.builder().issuer(issuerUri).build();
    }

    @Bean
    @Primary
    public JwtDecoder jwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return createJwtDecoder(jwkSource, AccessTokenValidators.defaultValidator(issuerUri));
    }

    @Bean
    public JwtDecoder userResourceJwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return createJwtDecoder(jwkSource, AccessTokenValidators.user(issuerUri));
    }

    @Bean
    public JwtDecoder serviceResourceJwtDecoder(JWKSource<SecurityContext> jwkSource) {
        return createJwtDecoder(jwkSource, AccessTokenValidators.service(issuerUri));
    }

    private static JwtDecoder createJwtDecoder(
            JWKSource<SecurityContext> jwkSource, OAuth2TokenValidator<Jwt> validator) {
        NimbusJwtDecoder decoder =
                (NimbusJwtDecoder) OAuth2AuthorizationServerConfiguration.jwtDecoder(jwkSource);
        decoder.setJwtValidator(validator);
        return decoder;
    }

    @Bean
    public PasswordEncoder passwordEncoder() {
        BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder();
        return new PasswordEncoder() {
            @Override
            public String encode(CharSequence rawPassword) {
                return bcrypt.encode(sha256(rawPassword));
            }

            @Override
            public boolean matches(CharSequence rawPassword, String encodedPassword) {
                return bcrypt.matches(sha256(rawPassword), encodedPassword);
            }

            private String sha256(CharSequence input) {
                try {
                    byte[] hash = MessageDigest.getInstance("SHA-256")
                            .digest(input.toString().getBytes(StandardCharsets.UTF_8));
                    return HexFormat.of().formatHex(hash);
                } catch (NoSuchAlgorithmException e) {
                    throw new IllegalStateException(e);
                }
            }
        };
    }

    @Bean
    public ObjectMapper objectMapper() {
        ObjectMapper mapper = new ObjectMapper();
        mapper.registerModule(new JavaTimeModule());
        mapper.disable(SerializationFeature.WRITE_DATES_AS_TIMESTAMPS);
        return mapper;
    }

    @Bean
    public RequestCache requestCache() {
        return new HttpSessionRequestCache();
    }
}
