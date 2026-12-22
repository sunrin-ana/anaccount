package st.ana.accounts.oauth.client;

import lombok.Getter;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.core.authority.SimpleGrantedAuthority;
import org.springframework.security.oauth2.core.oidc.OidcIdToken;
import org.springframework.security.oauth2.core.oidc.OidcUserInfo;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import st.ana.accounts.user.model.User;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;

@Getter
public class OIDCUserPrincipal implements OidcUser {

    private final User user;

    public OIDCUserPrincipal(User user) {
        this.user = user;
    }

    @Override
    public Map<String, Object> getAttributes() {
        Map<String, Object> attributes = new LinkedHashMap<>();
        attributes.put("sub", user.getId());
        attributes.put("email", user.getEmail());
        attributes.put("generation", user.getGeneration());
        return Collections.unmodifiableMap(attributes);
    }

    @Override
    public Collection<? extends GrantedAuthority> getAuthorities() {
        Set<String> roles = user.getRoles();
        if (roles == null) {
            return List.of();
        }
        return roles.stream()
                .<GrantedAuthority>map(SimpleGrantedAuthority::new)
                .toList();
    }

    @Override
    public String getName() {
        return user.getHandle();
    }

    @Override
    public Map<String, Object> getClaims() {
        Map<String, Object> claims = new LinkedHashMap<>();
        claims.put("name", user.getName());
        claims.put("google", user.getGoogleId());
        return Collections.unmodifiableMap(claims);
    }

    @Override
    public OidcUserInfo getUserInfo() {
        return new OidcUserInfo(getAttributes());
    }

    @Override
    public OidcIdToken getIdToken() {
        return null;
    }
}
