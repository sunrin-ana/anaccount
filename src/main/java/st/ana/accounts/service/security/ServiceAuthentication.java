package st.ana.accounts.service.security;

import org.springframework.security.authentication.AbstractAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;

public class ServiceAuthentication extends AbstractAuthenticationToken {

    public static final String AUTHORITY = "SERVICE";

    private final String serviceId;

    public ServiceAuthentication(String serviceId) {
        super(List.of(new SimpleGrantedAuthority(AUTHORITY)));
        this.serviceId = serviceId;
        setAuthenticated(true);
    }

    @Override
    public Object getCredentials() {
        return null;
    }

    @Override
    public Object getPrincipal() {
        return serviceId;
    }

    @Override
    public String getName() {
        return serviceId;
    }
}
