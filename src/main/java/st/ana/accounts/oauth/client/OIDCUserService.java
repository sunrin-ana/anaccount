package st.ana.accounts.oauth.client;

import lombok.extern.slf4j.Slf4j;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserRequest;
import org.springframework.security.oauth2.client.oidc.userinfo.OidcUserService;
import org.springframework.security.oauth2.core.OAuth2AuthenticationException;
import org.springframework.security.oauth2.core.OAuth2Error;
import org.springframework.security.oauth2.core.oidc.user.OidcUser;
import org.springframework.stereotype.Service;
import st.ana.accounts.user.model.User;
import st.ana.accounts.user.repository.UserRepository;

@Service
@Slf4j
public class OIDCUserService extends OidcUserService {

    private static final String ALLOWED_EMAIL_DOMAIN = "@sunrint.hs.kr";

    private final UserRepository userRepository;

    public OIDCUserService(UserRepository userRepository) {
        this.userRepository = userRepository;
    }

    @Override
    public OidcUser loadUser(OidcUserRequest userRequest) throws OAuth2AuthenticationException {
        OidcUser oidcUser = super.loadUser(userRequest);
        String registrationId = userRequest.getClientRegistration().getRegistrationId();
        log.debug("Processing OIDC login for provider: {}", registrationId);
        return processOIDCUser(oidcUser);
    }

    private OidcUser processOIDCUser(OidcUser oidcUser) {
        String email = oidcUser.getAttribute("email");
        if (email == null || !email.endsWith(ALLOWED_EMAIL_DOMAIN)) {
            throw new OAuth2AuthenticationException(new OAuth2Error(
                    "access_denied",
                    "Only @sunrint.hs.kr email addresses are allowed",
                    null));
        }

        String providerId = oidcUser.getSubject();
        return userRepository.findByGoogleId(providerId)
                .<OidcUser>map(OIDCUserPrincipal::new)
                .orElseGet(() -> {
                    log.debug("User not found in database: {}", providerId);
                    return new UnknownOAuthPrincipal(oidcUser);
                });
    }
}
