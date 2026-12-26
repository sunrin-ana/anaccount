package st.ana.accounts.config;

import lombok.RequiredArgsConstructor;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.core.annotation.Order;
import org.springframework.security.config.annotation.method.configuration.EnableMethodSecurity;
import org.springframework.security.config.annotation.web.builders.HttpSecurity;
import org.springframework.security.config.annotation.web.configuration.EnableWebSecurity;
import org.springframework.security.oauth2.jwt.JwtDecoder;
import org.springframework.security.web.SecurityFilterChain;
import org.springframework.security.web.authentication.UsernamePasswordAuthenticationFilter;
import org.springframework.security.web.savedrequest.RequestCache;
import st.ana.accounts.masterkey.security.MasterCodeAuthenticationFilter;
import st.ana.accounts.oauth.client.OIDCUserService;

@Configuration
@EnableWebSecurity
@EnableMethodSecurity
@RequiredArgsConstructor
public class SecurityConfig {

    private final MasterCodeAuthenticationFilter masterCodeAuthenticationFilter;

    @Bean
    @Order(2)
    public SecurityFilterChain securityFilterChain(
            HttpSecurity http,
            OIDCUserService oidcUserService,
            RequestCache requestCache,
            @Qualifier("userResourceJwtDecoder") JwtDecoder userJwtDecoder) {
        http
                .csrf(csrf -> csrf.ignoringRequestMatchers("/api/**"))
                .addFilterBefore(masterCodeAuthenticationFilter, UsernamePasswordAuthenticationFilter.class)
                .requestCache(cache -> cache.requestCache(requestCache))
                .authorizeHttpRequests(auth -> auth
                        .requestMatchers(
                                "/login", "/oauth2/consent", "/device-code",
                                "/console", "/console/**", "/api/console/**",
                                "/css/**", "/images/**", "/error")
                        .permitAll()
                        .requestMatchers("/signup").hasRole("UNKNOWN")
                        .anyRequest().authenticated())
                .oauth2Login(oauth2 -> oauth2
                        .loginPage("/login")
                        .userInfoEndpoint(userInfo -> userInfo.oidcUserService(oidcUserService)))
                .logout(logout -> logout
                        .logoutUrl("/logout")
                        .logoutSuccessUrl("/login")
                        .invalidateHttpSession(true)
                        .deleteCookies("JSESSIONID"))
                // 사용자 API는 사용자 Access Token만 허용한다. (서비스 토큰 거절)
                .oauth2ResourceServer(oauth2 -> oauth2
                        .jwt(jwt -> jwt.decoder(userJwtDecoder)));

        return http.build();
    }
}
