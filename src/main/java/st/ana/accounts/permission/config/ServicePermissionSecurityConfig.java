package st.ana.accounts.permission.config;

import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.oauth2.server.resource.authentication.JwtAuthenticationConverter;
import org.springframework.security.oauth2.server.resource.authentication.JwtGrantedAuthoritiesConverter;
import org.springframework.security.web.SecurityFilterChain;
import st.ana.accounts.oauth.server.token.AccessTokenClaims;

import java.util.ArrayList;
import java.util.Collection;

/**
 * 서비스 인증이 필요한 Permission API 전용 SecurityFilterChain.
 *
 * <p>일반 사용자 JWT/OAuth2 리소스 서버 설정과 분리하여 OAuth2 Client Credentials로
 * 발급된 서비스 Access Token만 허용한다.
 */
@Configuration
public class ServicePermissionSecurityConfig {

    @Bean
    @Order(0)
    public SecurityFilterChain servicePermissionSecurityFilterChain(
            HttpSecurity http,
            @Qualifier("serviceResourceJwtDecoder") JwtDecoder serviceJwtDecoder) throws Exception {
        http
                .securityMatcher("/api/anamericano/owner", "/api/anamericano/owner/**")
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .authorizeHttpRequests(auth -> auth
                        .anyRequest().hasAuthority(AccessTokenClaims.SERVICE_AUTHORITY))
                .oauth2ResourceServer(oauth2 -> oauth2.jwt(jwt -> jwt
                        .decoder(serviceJwtDecoder)
                        .jwtAuthenticationConverter(serviceJwtAuthenticationConverter())));

        return http.build();
    }

    private static JwtAuthenticationConverter serviceJwtAuthenticationConverter() {
        JwtGrantedAuthoritiesConverter scopeConverter = new JwtGrantedAuthoritiesConverter();
        JwtAuthenticationConverter converter = new JwtAuthenticationConverter();
        converter.setJwtGrantedAuthoritiesConverter(jwt -> {
            Collection<GrantedAuthority> authorities = new ArrayList<>();
            Collection<GrantedAuthority> scopeAuthorities = scopeConverter.convert(jwt);
            if (scopeAuthorities != null) {
                authorities.addAll(scopeAuthorities);
            }
            authorities.add(new SimpleGrantedAuthority(AccessTokenClaims.SERVICE_AUTHORITY));
            return authorities;
        });
        return converter;
    }
}
