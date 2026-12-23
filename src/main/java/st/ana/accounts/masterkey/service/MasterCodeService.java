package st.ana.accounts.masterkey.service;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.databind.ObjectMapper;
import dev.samstevens.totp.code.CodeGenerator;
import dev.samstevens.totp.exceptions.CodeGenerationException;
import dev.samstevens.totp.time.TimeProvider;
import jakarta.annotation.PostConstruct;
import lombok.extern.slf4j.Slf4j;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.scheduling.annotation.Scheduled;
import org.springframework.security.oauth2.server.authorization.settings.ClientSettings;
import org.springframework.security.oauth2.server.authorization.settings.TokenSettings;
import org.springframework.stereotype.Service;
import org.springframework.web.client.RestClient;
import st.ana.accounts.oauth.server.model.OAuthClient;
import st.ana.accounts.oauth.server.service.OAuthClientService;

import javax.crypto.Cipher;
import javax.crypto.spec.ChaCha20ParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Duration;
import java.util.Arrays;
import java.util.Base64;
import java.util.Set;

@Service
@Slf4j
public class MasterCodeService {

    private static final String MASTER_CODE_PATH = "/data/masterkey";
    private static final String MASTER_KEY_ENV = "AMS_INITIAL_MASTER_KEY";
    private static final int MASTER_KEY_PART_LENGTH = 64;
    private static final int MASTER_CODE_LENGTH = 18;
    private static final int CODE_TIME_STEP_SECONDS = 15;
    private static final int CREDENTIAL_TIME_WINDOW_SECONDS = 300;
    private static final int MAX_SEND_RETRIES = 3;

    /**
     * AMS가 로그인 완료 후 돌아갈 기본 콜백 주소.
     *
     * <p>{@code AMS_HOST}는 AMS 백엔드 API 주소라서 OAuth 콜백으로 쓸 수 없다.
     * 콜백은 사용자가 실제로 보는 AMS 프론트엔드(mgnt.ana.st) 주소이므로 별도
     * 환경변수({@code AMS_REDIRECT_URI})로 지정하고, 없을 때만 이 값을 사용한다.
     */
    private static final String DEFAULT_AMS_REDIRECT_URI = "https://mgnt.ana.st/oauth/anaccount/callback";

    private final CodeGenerator generator;
    private final TimeProvider timeProvider;
    private final OAuthClientService oauthService;
    private final ObjectMapper mapper;
    private final RestClient restClient = RestClient.create();
    private String[] masterKey;

    @Value("${spring.profiles.active:}")
    private String activeProfile;

    public MasterCodeService(
            CodeGenerator generator,
            TimeProvider timeProvider,
            OAuthClientService oauthService,
            ObjectMapper mapper) {
        this.generator = generator;
        this.timeProvider = timeProvider;
        this.oauthService = oauthService;
        this.mapper = mapper;
        this.masterKey = loadInitialMasterKey();
    }

    private static String[] loadInitialMasterKey() {
        Path path = Path.of(MASTER_CODE_PATH);
        if (Files.isRegularFile(path)) {
            try {
                return splitMasterKey(Files.readString(path));
            } catch (IOException e) {
                log.error("Failed to read master key from file, falling back to environment variable", e);
            }
        }
        return splitMasterKey(System.getenv(MASTER_KEY_ENV));
    }

    private static String[] splitMasterKey(String value) {
        if (value == null) {
            return new String[0];
        }
        String trimmed = value.trim();
        if (trimmed.isEmpty()) {
            return new String[0];
        }
        return trimmed.split("(?<=\\G.{" + MASTER_KEY_PART_LENGTH + "})");
    }

    private boolean hasCompleteMasterKey() {
        return masterKey != null && masterKey.length >= 3;
    }

    @PostConstruct
    public void sendCredentialsToAMS() {
        if ("local".equals(activeProfile)) {
            return;
        }
        if (!hasCompleteMasterKey()) {
            log.error("Master key is not initialized; skipping credential delivery to AMS");
            return;
        }

        String amsHost = System.getenv("AMS_HOST");
        if (amsHost == null || amsHost.isBlank()) {
            log.error("AMS_HOST is not configured; skipping credential delivery to AMS");
            return;
        }

        for (int attempt = 0; attempt <= MAX_SEND_RETRIES; attempt++) {
            try {
                OAuthClient client = oauthService.upsertClient("ams", buildAmsClient());
                long current = alignToWindow(timeProvider.getTime());
                String response = restClient.post()
                        .uri(amsHost + "/masterkey/anaccount/secret")
                        .body(encrypt(
                                "AMS_OAUTH_RESPONSE_" + client.getId() + "::" + client.getSecret(),
                                current))
                        .retrieve()
                        .body(String.class);

                if ("success".equals(response)) {
                    return;
                }
                log.error("Unexpected response from AMS while sending credentials: {}", response);
            } catch (Exception e) {
                log.error("Failed to send credentials to AMS (attempt {}/{})",
                        attempt + 1, MAX_SEND_RETRIES + 1, e);
            }
        }

        log.error("Failed to send credentials to AMS after retries");
    }

    private OAuthClient buildAmsClient() {
        try {
            // Authlib(AMS)은 PKCE를 보내지 않으므로 proof key를 요구하면 authorize 단계에서 실패한다.
            ClientSettings clientSettings = ClientSettings.builder()
                    .requireProofKey(false)
                    .requireAuthorizationConsent(false)
                    .build();
            TokenSettings tokenSettings = TokenSettings.builder()
                    .accessTokenTimeToLive(Duration.ofHours(2))
                    .refreshTokenTimeToLive(Duration.ofDays(7))
                    .build();

            return OAuthClient.builder()
                    .name("AMS")
                    .authenticationMethods(Set.of("client_secret_post", "client_secret_basic"))
                    .authorizationGrantTypes(Set.of("authorization_code", "refresh_token", "client_credentials"))
                    .redirectUris(Set.of(resolveAmsRedirectUri()))
                    .postLogoutRedirectUris(Set.of())
                    .clientSettings(mapper.writeValueAsString(clientSettings.getSettings()))
                    .tokenSettings(mapper.writeValueAsString(tokenSettings.getSettings()))
                    // AMS는 openid email profile을 요청한다. 등록되지 않은 scope를 요청하면 invalid_scope로 거절된다.
                    .scopes(Set.of("openid", "email", "profile", "permission:bootstrap:ams"))
                    .build();
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize AMS client settings", e);
        }
    }

    private static String resolveAmsRedirectUri() {
        String configured = System.getenv("AMS_REDIRECT_URI");
        if (configured != null && !configured.isBlank()) {
            return configured.trim();
        }
        return DEFAULT_AMS_REDIRECT_URI;
    }

    /**
     * 마스터코드를 검증합니다.
     *
     * @return 마스터코드가 유효한지 여부
     */
    public boolean validateMasterKey(String code) {
        if (code == null || code.length() != MASTER_CODE_LENGTH || !hasCompleteMasterKey()) {
            return false;
        }

        long currentStep = timeProvider.getTime() / CODE_TIME_STEP_SECONDS;
        long[] timeSteps = {currentStep, currentStep - 1, currentStep + 1};

        String[] parts = code.split("(?<=\\G.{6})");
        if (parts.length != 3) {
            return false;
        }

        for (long step : timeSteps) {
            try {
                if (constantTimeEquals(generator.generate(masterKey[2], step), parts[0])
                        && constantTimeEquals(generator.generate(masterKey[1], step), parts[1])
                        && constantTimeEquals(generator.generate(masterKey[0], step), parts[2])) {
                    return true;
                }
            } catch (CodeGenerationException ignored) {
                // 현재 스텝을 생성할 수 없으면 다음 스텝을 시도한다.
            }
        }
        return false;
    }

    @Scheduled(initialDelay = 1000 * 60 * 60 * 24, fixedRate = 1000 * 60 * 60 * 24)
    public void requestMasterKeyUpdate() {
        if (!hasCompleteMasterKey()) {
            log.error("Master key is not initialized; skipping master key update");
            return;
        }

        String amsHost = System.getenv("AMS_HOST");
        if (amsHost == null || amsHost.isBlank()) {
            log.error("AMS_HOST is not configured; skipping master key update");
            return;
        }

        long current = alignToWindow(timeProvider.getTime());
        try {
            String response = restClient.patch()
                    .uri(amsHost + "/api/masterkey/update")
                    .header("X-CLIENT-ID", System.getenv("AMS_CLIENT_ID"))
                    .body(encrypt(
                            "AMS_MASTER_" + masterKey[0] + masterKey[1] + masterKey[2],
                            current))
                    .retrieve()
                    .body(String.class);

            if (response == null || !response.startsWith("AMS_MASTER_CHANGED_")) {
                log.error("Unexpected response from master key update: {}", response);
                return;
            }

            String newKey = response.substring("AMS_MASTER_CHANGED_".length());
            String[] updatedKey = splitMasterKey(newKey);
            if (updatedKey.length < 3) {
                log.error("Received malformed master key from AMS");
                return;
            }

            masterKey = updatedKey;
            Files.writeString(Path.of(MASTER_CODE_PATH), newKey);
        } catch (Exception e) {
            log.error("Master key update failed", e);
        }
    }

    private static long alignToWindow(long time) {
        return time - time % CREDENTIAL_TIME_WINDOW_SECONDS;
    }

    private static boolean constantTimeEquals(String a, String b) {
        return MessageDigest.isEqual(
                a.getBytes(StandardCharsets.UTF_8),
                b.getBytes(StandardCharsets.UTF_8));
    }

    private static byte[] sha256(byte[] input) {
        try {
            return MessageDigest.getInstance("SHA-256").digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException(e);
        }
    }

    private String encrypt(String plainText, long current)
            throws GeneralSecurityException, CodeGenerationException {
        if (!hasCompleteMasterKey()) {
            throw new IllegalStateException("Master key is not initialized");
        }

        long currentStep = current / CODE_TIME_STEP_SECONDS;

        byte[] nonceHash = sha256(generator.generate(masterKey[1], currentStep)
                .getBytes(StandardCharsets.UTF_8));
        ChaCha20ParameterSpec param = new ChaCha20ParameterSpec(
                Arrays.copyOfRange(nonceHash, 20, 32),
                Integer.parseInt(generator.generate(masterKey[0], currentStep)));

        SecretKeySpec key = new SecretKeySpec(
                sha256(generator.generate(masterKey[2], currentStep)
                        .getBytes(StandardCharsets.UTF_8)),
                "ChaCha20");

        Cipher cipher = Cipher.getInstance("ChaCha20");
        cipher.init(Cipher.ENCRYPT_MODE, key, param);

        String cipherText = Base64.getEncoder()
                .encodeToString(cipher.doFinal(plainText.getBytes(StandardCharsets.UTF_8)));
        return cipherText + "@" + Long.toHexString(current);
    }
}
