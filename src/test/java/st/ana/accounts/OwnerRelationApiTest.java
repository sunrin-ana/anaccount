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
import st.ana.accounts.permission.repository.PermissionLockRepository;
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
import java.util.HashMap;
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
class OwnerRelationApiTest {

    private static final String SERVICE_ID = "anannouncement";
    private static final String OTHER_CLIENT_ID = "openidonly";
    private static final String NAMESPACE = "announcement";
    private static final String OWNER_SCOPE = "permission:owner:" + NAMESPACE;
    private static final String LEGACY_BOOTSTRAP_SCOPE = "permission:bootstrap:" + NAMESPACE;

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
    private PermissionLockRepository lockRepository;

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
    void bootstrapOwnerRegistersFirstOwner() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(OWNER_SCOPE), OWNER_SCOPE);

        HttpResponse<String> response = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", null, "user", "alice", null);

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
    void deleteOwnerRemovesRelationAndIsIdempotent() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(OWNER_SCOPE), OWNER_SCOPE);
        assertThat(ownerRequest(
                        HttpMethod.POST, token, NAMESPACE, "123", null, "user", "alice", null)
                .statusCode()).isEqualTo(201);

        HttpResponse<String> deleted = ownerRequest(
                HttpMethod.DELETE, token, NAMESPACE, "123", null, "user", "alice", null);
        HttpResponse<String> retry = ownerRequest(
                HttpMethod.DELETE, token, NAMESPACE, "123", null, "user", "alice", null);

        assertThat(deleted.statusCode()).as(deleted.body()).isEqualTo(204);
        assertThat(retry.statusCode()).as(retry.body()).isEqualTo(204);
        assertThat(anamericanoService.check("user", "alice", "owner", NAMESPACE, "123")).isFalse();
        assertThat(tupleRepository.findByObjectNamespaceAndObjectId(NAMESPACE, "123")).isEmpty();
    }

    @Test
    void deleteOwnerOnlyRemovesMatchingOwner() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(OWNER_SCOPE), OWNER_SCOPE);
        assertThat(ownerRequest(
                        HttpMethod.POST, token, NAMESPACE, "123", null, "user", "alice", null)
                .statusCode()).isEqualTo(201);

        HttpResponse<String> response = ownerRequest(
                HttpMethod.DELETE, token, NAMESPACE, "123", null, "user", "bob", null);

        assertThat(response.statusCode()).as(response.body()).isEqualTo(204);
        assertThat(anamericanoService.check("user", "alice", "owner", NAMESPACE, "123")).isTrue();
        assertThat(tupleRepository.findByObjectNamespaceAndObjectId(NAMESPACE, "123")).hasSize(1);
    }

    @Test
    void ownerApiAcceptsExplicitOwnerRelation() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(OWNER_SCOPE), OWNER_SCOPE);

        HttpResponse<String> created = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", "owner", "user", "alice", null);
        HttpResponse<String> deleted = ownerRequest(
                HttpMethod.DELETE, token, NAMESPACE, "123", "owner", "user", "alice", null);

        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        assertThat(deleted.statusCode()).as(deleted.body()).isEqualTo(204);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void ownerApiSupportsLegacyBootstrapScope() throws Exception {
        String token = registerAndIssueToken(
                SERVICE_ID, Set.of(LEGACY_BOOTSTRAP_SCOPE), LEGACY_BOOTSTRAP_SCOPE);

        HttpResponse<String> created = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", null, "user", "alice", null);
        HttpResponse<String> deleted = ownerRequest(
                HttpMethod.DELETE, token, NAMESPACE, "123", null, "user", "alice", null);

        assertThat(created.statusCode()).as(created.body()).isEqualTo(201);
        assertThat(deleted.statusCode()).as(deleted.body()).isEqualTo(204);
    }

    @Test
    void ownerApiRejectsMissingOrInvalidToken() throws Exception {
        registerClient(SERVICE_ID, Set.of(OWNER_SCOPE));

        for (HttpMethod method : List.of(HttpMethod.POST, HttpMethod.DELETE)) {
            HttpResponse<String> missing = ownerRequest(
                    method, null, NAMESPACE, "123", null, "user", "alice", null);
            HttpResponse<String> invalid = ownerRequest(
                    method, "not-a-valid-token", NAMESPACE, "123", null, "user", "alice", null);

            assertThat(missing.statusCode()).isEqualTo(401);
            assertThat(invalid.statusCode()).isEqualTo(401);
        }
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void ownerApiRejectsUnauthorizedNamespace() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(OWNER_SCOPE), OWNER_SCOPE);

        HttpResponse<String> create = ownerRequest(
                HttpMethod.POST, token, "assignment", "123", null, "user", "alice", null);
        HttpResponse<String> delete = ownerRequest(
                HttpMethod.DELETE, token, "assignment", "123", null, "user", "alice", null);

        assertThat(create.statusCode()).isEqualTo(403);
        assertThat(delete.statusCode()).isEqualTo(403);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void ownerApiRejectsClientWithoutOwnerScope() throws Exception {
        String token = registerAndIssueToken(OTHER_CLIENT_ID, Set.of("openid"), "openid");

        HttpResponse<String> create = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", null, "user", "alice", null);
        HttpResponse<String> delete = ownerRequest(
                HttpMethod.DELETE, token, NAMESPACE, "123", null, "user", "alice", null);

        assertThat(create.statusCode()).isEqualTo(403);
        assertThat(delete.statusCode()).isEqualTo(403);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void serviceTokenIsRejectedByUserApi() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(OWNER_SCOPE), OWNER_SCOPE);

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
    void ownerApiRejectsInvalidOwnerInformation() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(OWNER_SCOPE), OWNER_SCOPE);

        HttpResponse<String> blankSubject = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", null, "user", " ", null);
        HttpResponse<String> invalidSubjectType = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", null, "user!", "alice", null);
        HttpResponse<String> nonOwnerRelation = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", "viewer", "user", "alice", null);
        HttpResponse<String> subjectRelation = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", null, "user", "alice", "member");
        HttpResponse<String> deleteNonOwnerRelation = ownerRequest(
                HttpMethod.DELETE, token, NAMESPACE, "123", "viewer", "user", "alice", null);

        assertThat(blankSubject.statusCode()).isEqualTo(400);
        assertThat(invalidSubjectType.statusCode()).isEqualTo(400);
        assertThat(nonOwnerRelation.statusCode()).isEqualTo(400);
        assertThat(subjectRelation.statusCode()).isEqualTo(400);
        assertThat(deleteNonOwnerRelation.statusCode()).isEqualTo(400);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void bootstrapOwnerIsIdempotentForSameOwnerAndConflictsForDifferentOwner() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(OWNER_SCOPE), OWNER_SCOPE);

        HttpResponse<String> first = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", null, "user", "alice", null);
        HttpResponse<String> retry = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", null, "user", "alice", null);
        HttpResponse<String> conflict = ownerRequest(
                HttpMethod.POST, token, NAMESPACE, "123", null, "user", "bob", null);

        assertThat(first.statusCode()).as(first.body()).isEqualTo(201);
        assertThat(retry.statusCode()).as(retry.body()).isEqualTo(200);
        assertThat(conflict.statusCode()).as(conflict.body()).isEqualTo(409);
        assertThat(tupleRepository.findByObjectNamespaceAndObjectId(NAMESPACE, "123")).hasSize(1);
    }

    @Test
    void rotatedClientSecretTakesEffect() throws Exception {
        OAuthClient issued = registerClient(SERVICE_ID, Set.of(OWNER_SCOPE));
        OAuthClient rotated = oauthClientService.rotateSecret(SERVICE_ID);

        HttpResponse<String> oldSecret = tokenResponse(SERVICE_ID, issued.getSecret(), OWNER_SCOPE);
        String newToken = issueToken(SERVICE_ID, rotated.getSecret(), OWNER_SCOPE);
        HttpResponse<String> response = ownerRequest(
                HttpMethod.POST, newToken, NAMESPACE, "123", null, "user", "alice", null);

        assertThat(oldSecret.statusCode()).isNotEqualTo(200);
        assertThat(response.statusCode()).as(response.body()).isEqualTo(201);
    }

    @Test
    void concurrentBootstrapRequestsCreateOnlyOneOwner() throws Exception {
        String token = registerAndIssueToken(SERVICE_ID, Set.of(OWNER_SCOPE), OWNER_SCOPE);
        int requestCount = 4;
        ExecutorService executor = Executors.newFixedThreadPool(requestCount);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<HttpResponse<String>>> futures = new ArrayList<>();

        try {
            for (int i = 0; i < requestCount; i++) {
                String subjectId = "user-" + i;
                futures.add(executor.submit(() -> {
                    start.await(5, TimeUnit.SECONDS);
                    return ownerRequest(
                            HttpMethod.POST, token, NAMESPACE, "123", null, "user", subjectId, null);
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

    private HttpResponse<String> ownerRequest(
            HttpMethod method,
            String token,
            String objectNamespace,
            String objectId,
            String relation,
            String subjectType,
            String subjectId,
            String subjectRelation)
            throws Exception {
        Map<String, Object> payload = new HashMap<>();
        payload.put("object_namespace", objectNamespace);
        payload.put("object_id", objectId);
        payload.put("subject_type", subjectType);
        payload.put("subject_id", subjectId);
        if (relation != null) {
            payload.put("relation", relation);
        }
        if (subjectRelation != null) {
            payload.put("subject_relation", subjectRelation);
        }
        String body = objectMapper.writeValueAsString(payload);

        HttpRequest.Builder builder = HttpRequest.newBuilder(
                        URI.create(base() + "/api/anamericano/owner"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .method(method.name(), HttpRequest.BodyPublishers.ofString(body));
        if (token != null) {
            builder.header("Authorization", "Bearer " + token);
        }

        return httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }

    private String base() {
        return "http://localhost:" + port;
    }

    private enum HttpMethod {
        POST,
        DELETE
    }
}
