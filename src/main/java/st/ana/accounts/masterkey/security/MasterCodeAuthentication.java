package st.ana.accounts.masterkey.security;

import org.springframework.security.authentication.UsernamePasswordAuthenticationToken;
import org.springframework.security.core.authority.SimpleGrantedAuthority;

import java.util.List;

public class MasterCodeAuthentication extends UsernamePasswordAuthenticationToken {

    public MasterCodeAuthentication() {
        super("mastercode", null, List.of(new SimpleGrantedAuthority("MASTERCODE")));
    }
}
