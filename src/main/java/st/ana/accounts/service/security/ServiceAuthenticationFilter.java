package st.ana.accounts.service.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import org.jspecify.annotations.NonNull;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.authentication.InsufficientAuthenticationException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.web.filter.OncePerRequestFilter;
import st.ana.accounts.service.model.RegisteredService;
import st.ana.accounts.service.service.ServiceCredentialService;

import java.io.IOException;
import java.util.Optional;

/**
 * {@code Authorization: Bearer {SERVICE_TOKEN}} 헤더로 도메인 서비스를 인증한다.
 *
 * <p>사용자 JWT와 같은 Bearer 스킴을 사용하므로, 이 필터는 bootstrap 전용
 * SecurityFilterChain에만 등록한다.
 */
public class ServiceAuthenticationFilter extends OncePerRequestFilter {

    private static final String HEADER_NAME = "Authorization";
    private static final String PREFIX = "Bearer ";

    private final ServiceCredentialService credentialService;
    private final ServiceAuthenticationEntryPoint entryPoint;

    public ServiceAuthenticationFilter(
            ServiceCredentialService credentialService,
            ServiceAuthenticationEntryPoint entryPoint) {
        this.credentialService = credentialService;
        this.entryPoint = entryPoint;
    }

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain)
            throws ServletException, IOException {
        String header = request.getHeader(HEADER_NAME);
        if (header == null || !header.startsWith(PREFIX)) {
            SecurityContextHolder.clearContext();
            entryPoint.commence(
                    request,
                    response,
                    new InsufficientAuthenticationException("Service credential is required"));
            return;
        }

        String credential = header.substring(PREFIX.length()).trim();
        Optional<RegisteredService> service = credentialService.authenticate(credential);
        if (service.isEmpty()) {
            SecurityContextHolder.clearContext();
            entryPoint.commence(
                    request,
                    response,
                    new BadCredentialsException("Invalid or disabled service credential"));
            return;
        }

        ServiceAuthentication authentication = new ServiceAuthentication(service.get().getServiceId());
        authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
        SecurityContextHolder.getContext().setAuthentication(authentication);

        filterChain.doFilter(request, response);
    }
}
