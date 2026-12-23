package st.ana.accounts.service.config;

import lombok.RequiredArgsConstructor;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configurers.AbstractHttpConfigurer;
import org.springframework.security.config.http.SessionCreationPolicy;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import st.ana.accounts.service.security.ServiceAuthenticationEntryPoint;
import st.ana.accounts.service.security.ServiceAuthenticationFilter;
import st.ana.accounts.service.service.ServiceCredentialService;

/**
 * bootstrap API 전용 SecurityFilterChain.
 *
 * <p>기존 사용자 JWT/OAuth2 리소스 서버 설정과 분리하여 서비스 Credential만
 * 인증 수단으로 사용한다.
 */
@Configuration
@RequiredArgsConstructor
public class ServiceSecurityConfig {

    private final ServiceCredentialService credentialService;
    private final ServiceAuthenticationEntryPoint authenticationEntryPoint;

    @Bean
    @Order(0)
    public SecurityFilterChain bootstrapSecurityFilterChain(HttpSecurity http) throws Exception {
        ServiceAuthenticationFilter serviceAuthenticationFilter =
                new ServiceAuthenticationFilter(credentialService, authenticationEntryPoint);

        http
                .securityMatcher("/api/anamericano/bootstrap")
                .csrf(AbstractHttpConfigurer::disable)
                .sessionManagement(session -> session.sessionCreationPolicy(SessionCreationPolicy.STATELESS))
                .addFilterBefore(serviceAuthenticationFilter, UsernamePasswordAuthenticationFilter.class)
                .authorizeHttpRequests(auth -> auth.anyRequest().authenticated())
                .exceptionHandling(exceptions -> exceptions.authenticationEntryPoint(authenticationEntryPoint));

        return http.build();
    }
}
