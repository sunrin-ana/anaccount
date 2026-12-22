package st.ana.accounts.oauth.server.service;

import dev.samstevens.totp.time.TimeProvider;
import lombok.RequiredArgsConstructor;
import org.springframework.security.crypto.password.PasswordEncoder;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import st.ana.accounts.oauth.server.model.OAuthClient;
import st.ana.accounts.oauth.server.repository.OAuthClientRepository;

import java.nio.ByteBuffer;
import java.nio.ByteOrder;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.util.Base64;
import java.util.Set;

@Service
@RequiredArgsConstructor
public class OAuthClientService {

    private static final Base64.Encoder URL_ENCODER = Base64.getUrlEncoder().withoutPadding();
    private static final String CLIENT_SUFFIX = ".accounts.ana.st";
    private static final String SECRET_SUFFIX = ".SECRET.accounts.ana.st";
    private static final int SECRET_BYTES = 128;

    private final OAuthClientRepository repository;
    private final TimeProvider timeProvider;
    private final PasswordEncoder passwordEncoder;
    private final SecureRandom random = new SecureRandom();

    @Transactional
    public OAuthClient upsertClient(String id, OAuthClient build) {
        String rawSecret = generateClientSecret();
        String encodedSecret = passwordEncoder.encode(rawSecret);

        OAuthClient client = repository.findById(id)
                .map(existing -> {
                    copyMutableFields(existing, build);
                    existing.setSecret(encodedSecret);
                    return existing;
                })
                .orElseGet(() -> {
                    build.setId(id);
                    build.setSecret(encodedSecret);
                    return build;
                });

        OAuthClient saved = repository.save(client);
        return copyWithRawSecret(saved, rawSecret);
    }

    private static void copyMutableFields(OAuthClient target, OAuthClient source) {
        target.setName(source.getName());
        replaceCollection(target.getScopes(), source.getScopes());
        target.setTokenSettings(source.getTokenSettings());
        target.setClientSettings(source.getClientSettings());
        replaceCollection(target.getAuthenticationMethods(), source.getAuthenticationMethods());
        replaceCollection(target.getRedirectUris(), source.getRedirectUris());
        replaceCollection(target.getPostLogoutRedirectUris(), source.getPostLogoutRedirectUris());
        replaceCollection(target.getAuthorizationGrantTypes(), source.getAuthorizationGrantTypes());
    }

    @Transactional
    public OAuthClient updateClient(String id, OAuthClient update) {
        OAuthClient existing = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Client not found: " + id));
        existing.setName(update.getName());
        existing.setAmsRefer(update.getAmsRefer());
        existing.setClientSettings(update.getClientSettings());
        existing.setTokenSettings(update.getTokenSettings());
        replaceCollection(existing.getScopes(), update.getScopes());
        replaceCollection(existing.getRedirectUris(), update.getRedirectUris());
        replaceCollection(existing.getPostLogoutRedirectUris(), update.getPostLogoutRedirectUris());
        replaceCollection(existing.getAuthenticationMethods(), update.getAuthenticationMethods());
        replaceCollection(existing.getAuthorizationGrantTypes(), update.getAuthorizationGrantTypes());
        replaceCollection(existing.getAllowedRoles(), update.getAllowedRoles());
        return existing; // dirty checking으로 자동 flush
    }

    @Transactional
    public OAuthClient rotateSecret(String id) {
        OAuthClient existing = repository.findById(id)
                .orElseThrow(() -> new IllegalArgumentException("Client not found: " + id));
        String rawSecret = generateClientSecret();
        existing.setSecret(passwordEncoder.encode(rawSecret));
        return copyWithRawSecret(existing, rawSecret);
    }

    private static void replaceCollection(Set<String> target, Set<String> source) {
        target.clear();
        if (source != null) {
            target.addAll(source);
        }
    }

    public String generateClientId() {
        return URL_ENCODER.encodeToString(sha512(timeProvider.getTime())) + "." +
                URL_ENCODER.encodeToString(sha512(System.currentTimeMillis())) +
                CLIENT_SUFFIX;
    }

    public String generateClientSecret() {
        byte[] bytes = new byte[SECRET_BYTES];
        random.nextBytes(bytes);

        return URL_ENCODER.encodeToString(sha512(timeProvider.getTime())) + "." +
                URL_ENCODER.encodeToString(sha512(bytes)) +
                SECRET_SUFFIX;
    }

    @Transactional
    public void deleteClient(String id) {
        if (!repository.existsById(id)) {
            throw new IllegalArgumentException("Client not found: " + id);
        }
        repository.deleteById(id);
    }

    private static OAuthClient copyWithRawSecret(OAuthClient source, String rawSecret) {
        return OAuthClient.builder()
                .id(source.getId())
                .secret(rawSecret)
                .name(source.getName())
                .authenticationMethods(source.getAuthenticationMethods())
                .authorizationGrantTypes(source.getAuthorizationGrantTypes())
                .redirectUris(source.getRedirectUris())
                .postLogoutRedirectUris(source.getPostLogoutRedirectUris())
                .scopes(source.getScopes())
                .clientSettings(source.getClientSettings())
                .tokenSettings(source.getTokenSettings())
                .allowedRoles(source.getAllowedRoles())
                .amsRefer(source.getAmsRefer())
                .build();
    }

    private static byte[] sha512(long value) {
        byte[] input = ByteBuffer.allocate(Long.BYTES)
                .order(ByteOrder.LITTLE_ENDIAN)
                .putLong(value)
                .array();
        return sha512(input);
    }

    private static byte[] sha512(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-512").digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }
}
