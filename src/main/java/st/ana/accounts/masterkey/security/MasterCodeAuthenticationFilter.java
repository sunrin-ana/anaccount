package st.ana.accounts.masterkey.security;

import jakarta.servlet.FilterChain;
import jakarta.servlet.ServletException;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.jspecify.annotations.NonNull;
import org.springframework.security.authentication.BadCredentialsException;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.web.authentication.WebAuthenticationDetailsSource;
import org.springframework.stereotype.Component;
import org.springframework.web.filter.OncePerRequestFilter;
import st.ana.accounts.masterkey.service.MasterCodeService;

import java.io.IOException;

@Component
@Slf4j
@RequiredArgsConstructor
public class MasterCodeAuthenticationFilter extends OncePerRequestFilter {

    private static final String HEADER_NAME = "Authorization";
    private static final String PREFIX = "AnAMasterCode ";
    private static final int MASTER_CODE_LENGTH = 18;

    private final MasterCodeService service;

    @Override
    protected void doFilterInternal(
            @NonNull HttpServletRequest request,
            @NonNull HttpServletResponse response,
            @NonNull FilterChain filterChain)
            throws ServletException, IOException {
        String header = request.getHeader(HEADER_NAME);

        // 인증 방식이 AnAMasterCode가 아니면 다음 필터로 넘긴다.
        if (header == null || !header.startsWith(PREFIX)) {
            filterChain.doFilter(request, response);
            return;
        }

        String masterCode = header.substring(PREFIX.length()).trim();

        // 마스터코드 형식에 맞지 않으면 거부한다.
        if (masterCode.length() != MASTER_CODE_LENGTH) {
            throw new BadCredentialsException("Invalid mastercode length received");
        }

        if (!service.validateMasterKey(masterCode)) {
            log.warn("Invalid mastercode received");
            throw new BadCredentialsException("Invalid mastercode received");
        }

        MasterCodeAuthentication authentication = new MasterCodeAuthentication();
        authentication.setDetails(new WebAuthenticationDetailsSource().buildDetails(request));
        SecurityContextHolder.getContext().setAuthentication(authentication);

        filterChain.doFilter(request, response);
    }
}
