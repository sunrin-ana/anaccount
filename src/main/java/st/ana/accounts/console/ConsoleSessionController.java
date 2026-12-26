package st.ana.accounts.console;

import jakarta.servlet.http.Cookie;
import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import jakarta.servlet.http.HttpSession;
import org.jspecify.annotations.Nullable;
import org.springframework.http.ResponseEntity;
import org.springframework.security.authentication.AnonymousAuthenticationToken;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.context.SecurityContextHolder;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import st.ana.accounts.masterkey.security.MasterCodeAuthentication;
import st.ana.accounts.oauth.client.OIDCUserPrincipal;
import st.ana.accounts.oauth.client.UnknownOAuthPrincipal;
import st.ana.accounts.user.model.User;

import java.util.LinkedHashSet;
import java.util.Set;

/**
 * Session helpers for the console frontend.
 */
@RestController
@RequestMapping("/api/console")
public class ConsoleSessionController {

    private static final String MASTERCODE_AUTHORITY = "MASTERCODE";

    @GetMapping("/session")
    public SessionResponse session(@Nullable Authentication authentication) {
        boolean mastercode = authentication != null && authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(MASTERCODE_AUTHORITY::equals);

        if (authentication == null
                || !authentication.isAuthenticated()
                || authentication instanceof AnonymousAuthenticationToken) {
            return new SessionResponse(false, "anonymous", null, null, null, Set.of(), mastercode);
        }

        Object principal = authentication.getPrincipal();

        if (principal instanceof OIDCUserPrincipal oidcUser) {
            User user = oidcUser.getUser();
            Set<String> roles = user.getRoles() == null ? Set.of() : new LinkedHashSet<>(user.getRoles());
            return new SessionResponse(
                    true, "user", user.getHandle(), user.getName(), user.getEmail(), roles, mastercode);
        }

        if (principal instanceof UnknownOAuthPrincipal unknown) {
            return new SessionResponse(
                    true,
                    "pending",
                    null,
                    unknown.getAttribute("name"),
                    unknown.getAttribute("email"),
                    Set.of(),
                    mastercode);
        }

        if (principal instanceof Jwt jwt) {
            String tokenType = jwt.getClaimAsString("token_type");
            if ("user".equals(tokenType)) {
                return new SessionResponse(
                        true,
                        "user",
                        jwt.getClaimAsString("user_handle"),
                        null,
                        jwt.getClaimAsString("user_email"),
                        Set.of(),
                        mastercode);
            }
            return new SessionResponse(
                    true, "service", jwt.getSubject(), null, null, Set.of(), mastercode);
        }

        if (authentication instanceof MasterCodeAuthentication) {
            return new SessionResponse(false, "anonymous", null, null, null, Set.of(), true);
        }

        return new SessionResponse(
                true, "unknown", authentication.getName(), null, null, Set.of(), mastercode);
    }

    @PostMapping("/logout")
    public ResponseEntity<Void> logout(HttpServletRequest request, HttpServletResponse response) {
        HttpSession session = request.getSession(false);
        if (session != null) {
            session.invalidate();
        }
        SecurityContextHolder.clearContext();

        Cookie cookie = new Cookie("JSESSIONID", "");
        String contextPath = request.getContextPath();
        cookie.setPath(contextPath == null || contextPath.isEmpty() ? "/" : contextPath);
        cookie.setHttpOnly(true);
        cookie.setMaxAge(0);
        response.addCookie(cookie);

        return ResponseEntity.noContent().build();
    }

    public record SessionResponse(
            boolean authenticated,
            String type,
            @Nullable String handle,
            @Nullable String name,
            @Nullable String email,
            Set<String> roles,
            boolean mastercode
    ) {}
}
