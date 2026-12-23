package st.ana.accounts;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import st.ana.accounts.oauth.server.model.OAuthClient;
import st.ana.accounts.oauth.server.repository.OAuthClientRepository;
import st.ana.accounts.oauth.server.service.OAuthClientService;
import st.ana.accounts.permission.bootstrap.repository.BootstrapLockRepository;
import st.ana.accounts.permission.repository.RelationTupleRepository;
import st.ana.accounts.permission.service.AnamericanoService;

import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Base64;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;

import static org.assertj.core.api.Assertions.assertThat;

@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
@ActiveProfiles("local")
class BootstrapApiTest {

    private static final String SERVICE_ID = "anannouncement";
    private static final String OTHER_CLIENT_ID = "openidonly";
    private static final String NAMESPACE = "announcement";
    private static final String BOOTSTRAP_SCOPE = "permission:bootstrap:" + NAMESPACE;

    @LocalServerPort
    private int port;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private OAuthClientService oauthClientService;

    @Autowired
    private OAuthClientRepository oauthClientRepository;

    @Autowired
    private RelationTupleRepository tupleRepository;

    @Autowired
    private BootstrapLockRepository lockRepository;

    @Autowired
    private AnamericanoService anamericanoService;

    private final HttpClient httpClient = HttpClient.newHttpClient();

    @BeforeEach
    void setUp() {
        tupleRepository.deleteAll();
        lockRepository.deleteAll();
        oauthClientRepository.deleteAll();
    }

    @Test
    void bootstrapRegistersFirstOwner() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(BOOTSTRAP_SCOPE), BOOTSTRAP_SCOPE);

        HttpResponse<String> response = bootstrap(token, NAMESPACE, "123", "user", "alice");

        assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
        JsonNode body = objectMapper.readTree(response.body());
        assertThat(body.path("object_namespace").asText()).isEqualTo(NAMESPACE);
        assertThat(body.path("object_id").asText()).isEqualTo("123");
        assertThat(body.path("relation").asText()).isEqualTo("owner");
        assertThat(body.path("subject_type").asText()).isEqualTo("user");
        assertThat(body.path("subject_id").asText()).isEqualTo("alice");

        assertThat(anamericanoService.check("user", "alice", "owner", NAMESPACE, "123")).isTrue();
        assertThat(tupleRepository.findByObjectNamespaceAndObjectId(NAMESPACE, "123")).hasSize(1);
    }

    @Test
    void bootstrapRejectsMissingOrInvalidToken() throws Exception {
        registerClient(SERVICE_ID, Set.of(BOOTSTRAP_SCOPE));

        HttpResponse<String> missing = bootstrap(null, NAMESPACE, "123", "user", "alice");
        HttpResponse<String> invalid = bootstrap("not-a-valid-token", NAMESPACE, "123", "user", "alice");

        assertThat(missing.statusCode()).isEqualTo(401);
        assertThat(invalid.statusCode()).isEqualTo(401);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void bootstrapRejectsUnauthorizedNamespace() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(BOOTSTRAP_SCOPE), BOOTSTRAP_SCOPE);

        HttpResponse<String> response = bootstrap(token, "assignment", "123", "user", "alice");

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void bootstrapRejectsClientWithoutBootstrapScope() throws Exception {
        String token = registerAndIssueToken(OTHER_CLIENT_ID, Set.of("openid"), "openid");

        HttpResponse<String> response = bootstrap(token, NAMESPACE, "123", "user", "alice");

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void serviceTokenIsRejectedByUserApi() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(BOOTSTRAP_SCOPE), BOOTSTRAP_SCOPE);

        String body = objectMapper.writeValueAsString(Map.of(
                "subject_type", "user",
                "subject_id", "alice",
                "relation", "owner",
                "object_namespace", NAMESPACE,
                "object_id", "123"));
        HttpRequest request = HttpRequest.newBuilder(URI.create(base() + "/api/anamericano/check"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .header("Authorization", "Bearer " + token)
                .POST(HttpRequest.BodyPublishers.ofString(body))
                .build();
        HttpResponse<String> response = httpClient.send(request, HttpResponse.BodyHandlers.ofString());

        assertThat(response.statusCode()).isEqualTo(401);
    }

    @Test
    void bootstrapRejectsInvalidOwnerInformation() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(BOOTSTRAP_SCOPE), BOOTSTRAP_SCOPE);

        HttpResponse<String> blankSubject = bootstrap(token, NAMESPACE, "123", "user", " ");
        HttpResponse<String> invalidSubjectType = bootstrap(token, NAMESPACE, "123", "user!", "alice");

        assertThat(blankSubject.statusCode()).isEqualTo(400);
        assertThat(invalidSubjectType.statusCode()).isEqualTo(400);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void bootstrapIsIdempotentForSameOwnerAndConflictsForDifferentOwner() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(BOOTSTRAP_SCOPE), BOOTSTRAP_SCOPE);

        HttpResponse<String> first = bootstrap(token, NAMESPACE, "123", "user", "alice");
        HttpResponse<String> retry = bootstrap(token, NAMESPACE, "123", "user", "alice");
        HttpResponse<String> conflict = bootstrap(token, NAMESPACE, "123", "user", "bob");

        assertThat(first.statusCode()).as(first.body()).isEqualTo(201);
        assertThat(retry.statusCode()).as(retry.body()).isEqualTo(200);
        assertThat(conflict.statusCode()).as(conflict.body()).isEqualTo(409);
        assertThat(tupleRepository.findByObjectNamespaceAndObjectId(NAMESPACE, "123")).hasSize(1);
    }

    @Test
    void rotatedClientSecretTakesEffect() throws Exception {
        OAuthClient issued = registerClient(SERVICE_ID, Set.of(BOOTSTRAP_SCOPE));
        OAuthClient rotated = oauthClientService.rotateSecret(SERVICE_ID);

        HttpResponse<String> oldSecret = tokenResponse(SERVICE_ID, issued.getSecret(), BOOTSTRAP_SCOPE);
        String newToken = issueToken(SERVICE_ID, rotated.getSecret(), BOOTSTRAP_SCOPE);
        HttpResponse<String> response = bootstrap(newToken, NAMESPACE, "123", "user", "alice");

        assertThat(oldSecret.statusCode()).isNotEqualTo(200);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    }

    @Test
    void concurrentBootstrapRequestsCreateOnlyOneOwner() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(BOOTSTRAP_SCOPE), BOOTSTRAP_SCOPE);
        int requestCount = 4;
        ExecutorService executor = Executors.newFixedThreadPool(requestCount);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<HttpResponse<String>>> futures = new ArrayList<>();

        try {
            for (int i = 0; i < requestCount; i++) {
                String subjectId = "user-" + i;
                futures.add(executor.submit(() -> {
                    start.await(5, TimeUnit.SECONDS);
                    return bootstrap(token, NAMESPACE, "123", "user", subjectId);
                }));
            }
            start.countDown();

            List<Integer> statuses = new ArrayList<>();
            for (Future<HttpResponse<String>> future : futures) {
                statuses.add(future.get(10, TimeUnit.SECONDS).statusCode());
            }

            assertThat(statuses).containsOnly(201, 409);
            assertThat(statuses.stream().filter(status -> status == 201).count()).isEqualTo(1);
            assertThat(tupleRepository.findByObjectNamespaceAndObjectId(NAMESPACE, "123")).hasSize(1);
        } finally {
            executor.shutdownNow();
        }
    }

    private OAuthClient registerClient(String clientId, Set<String> scopes) {
        return oauthClientService.upsertClient(clientId, OAuthClient.builder()
                .id(clientId)
                .name(clientId)
                .scopes(new HashSet<>(scopes))
                .redirectUris(new HashSet<>())
                .postLogoutRedirectUris(new HashSet<>())
                .authenticationMethods(new HashSet<>(Set.of("client_secret_basic")))
                .authorizationGrantTypes(new HashSet<>(Set.of("client_credentials")))
                .allowedRoles(new HashSet<>())
                .clientSettings("{}")
                .tokenSettings("{}")
                .build());
    }

    private String registerAndIssueToken(String clientId, Set<String> scopes, String requestedScope) throws Exception {
        OAuthClient issued = registerClient(clientId, scopes);
        return issueToken(clientId, issued.getSecret(), requestedScope);
    }

    private String issueToken(String clientId, String clientSecret, String scope) throws Exception {
        HttpResponse<String> response = tokenResponse(clientId, clientSecret, scope);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(200);
        return objectMapper.readTree(response.body()).path("access_token").asText();
    }

    private HttpResponse<String> tokenResponse(String clientId, String clientSecret, String scope) throws Exception {
        String form = "grant_type=client_credentials&scope=" + URLEncoder.encode(scope, StandardCharsets.UTF_8);
        String basic = "Basic " + Base64.getEncoder()
                .encodeToString((clientId + ":" + clientSecret).getBytes(StandardCharsets.UTF_8));
        HttpRequest request = HttpRequest.newBuilder(URI.create(base() + "/oauth2/token"))
                .header("Content-Type", "application/x-www-form-urlencoded")
                .header("Accept", "application/json")
                .header("Authorization", basic)
                .POST(HttpRequest.BodyPublishers.ofString(form))
                .build();
        return httpClient.send(request, HttpResponse.BodyHandlers.ofString());
    }

    private HttpResponse<String> bootstrap(
            String token,
            String objectNamespace,
            String objectId,
            String subjectType,
            String subjectId)
            throws Exception {
        String body = objectMapper.writeValueAsString(Map.of(
                "object_namespace", objectNamespace,
                "object_id", objectId,
                "owner", Map.of(
                        "subject_type", subjectType,
                        "subject_id", subjectId)));

        HttpRequest.Builder builder = HttpRequest.newBuilder(
                        URI.create(base() + "/api/anamericano/bootstrap"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }

        return httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String base() {
        return "http://localhost:" + port;
    }
}
