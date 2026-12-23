package st.ana.accounts;

import com.fasterxml.jackson.databind.JsonNode;
import com.fasterxml.jackson.databind.ObjectMapper;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.ActiveProfiles;
import st.ana.accounts.permission.bootstrap.repository.BootstrapLockRepository;
import st.ana.accounts.permission.repository.RelationTupleRepository;
import st.ana.accounts.permission.service.AnamericanoService;
import st.ana.accounts.service.repository.RegisteredServiceRepository;
import st.ana.accounts.service.service.ServiceCredentialService;
import st.ana.accounts.service.service.ServiceCredentialService.IssuedService;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.util.ArrayList;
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
    private static final String NAMESPACE = "announcement";

    @LocalServerPort
    private int port;

    @Autowired
    private ObjectMapper objectMapper;

    @Autowired
    private ServiceCredentialService credentialService;

    @Autowired
    private RegisteredServiceRepository serviceRepository;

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
        serviceRepository.deleteAll();
    }

    @Test
    void bootstrapRegistersFirstOwner() throws Exception {
        IssuedService issued = registerService(true, Set.of(NAMESPACE));

        HttpResponse<String> response = bootstrap(
                issued.credential(),
                NAMESPACE,
                "123",
                "user",
                "alice");

        assertThat(response.statusCode()).isEqualTo(201);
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
    void bootstrapRejectsMissingOrInvalidCredential() throws Exception {
        registerService(true, Set.of(NAMESPACE));

        HttpResponse<String> missing = bootstrap(null, NAMESPACE, "123", "user", "alice");
        HttpResponse<String> invalid = bootstrap("not-a-valid-token", NAMESPACE, "123", "user", "alice");

        assertThat(missing.statusCode()).isEqualTo(401);
        assertThat(invalid.statusCode()).isEqualTo(401);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void bootstrapRejectsDisabledService() throws Exception {
        IssuedService issued = registerService(false, Set.of(NAMESPACE));

        HttpResponse<String> response = bootstrap(
                issued.credential(),
                NAMESPACE,
                "123",
                "user",
                "alice");

        assertThat(response.statusCode()).isEqualTo(401);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void bootstrapRejectsUnauthorizedNamespace() throws Exception {
        IssuedService issued = registerService(true, Set.of(NAMESPACE));

        HttpResponse<String> response = bootstrap(
                issued.credential(),
                "assignment",
                "123",
                "user",
                "alice");

        assertThat(response.statusCode()).isEqualTo(403);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void bootstrapRejectsInvalidOwnerInformation() throws Exception {
        IssuedService issued = registerService(true, Set.of(NAMESPACE));

        HttpResponse<String> blankSubject = bootstrap(
                issued.credential(),
                NAMESPACE,
                "123",
                "user",
                " ");
        HttpResponse<String> invalidSubjectType = bootstrap(
                issued.credential(),
                NAMESPACE,
                "123",
                "user!",
                "alice");

        assertThat(blankSubject.statusCode()).isEqualTo(400);
        assertThat(invalidSubjectType.statusCode()).isEqualTo(400);
        assertThat(tupleRepository.findAll()).isEmpty();
    }

    @Test
    void bootstrapIsIdempotentForSameOwnerAndConflictsForDifferentOwner() throws Exception {
        IssuedService issued = registerService(true, Set.of(NAMESPACE));

        HttpResponse<String> first = bootstrap(
                issued.credential(), NAMESPACE, "123", "user", "alice");
        HttpResponse<String> retry = bootstrap(
                issued.credential(), NAMESPACE, "123", "user", "alice");
        HttpResponse<String> conflict = bootstrap(
                issued.credential(), NAMESPACE, "123", "user", "bob");

        assertThat(first.statusCode()).isEqualTo(201);
        assertThat(retry.statusCode()).isEqualTo(200);
        assertThat(conflict.statusCode()).isEqualTo(409);
        assertThat(tupleRepository.findByObjectNamespaceAndObjectId(NAMESPACE, "123")).hasSize(1);
    }

    @Test
    void credentialRotationBlocksPreviousCredential() throws Exception {
        IssuedService issued = registerService(true, Set.of(NAMESPACE));
        String oldCredential = issued.credential();

        String newCredential = credentialService.rotateCredential(SERVICE_ID).credential();

        HttpResponse<String> oldResponse = bootstrap(
                oldCredential, NAMESPACE, "123", "user", "alice");
        HttpResponse<String> newResponse = bootstrap(
                newCredential, NAMESPACE, "123", "user", "alice");

        assertThat(oldResponse.statusCode()).isEqualTo(401);
        assertThat(newResponse.statusCode()).isEqualTo(201);
        assertThat(tupleRepository.findAll()).hasSize(1);
    }

    @Test
    void concurrentBootstrapRequestsCreateOnlyOneOwner() throws Exception {
        IssuedService issued = registerService(true, Set.of(NAMESPACE));
        int requestCount = 4;
        ExecutorService executor = Executors.newFixedThreadPool(requestCount);
        CountDownLatch start = new CountDownLatch(1);
        List<Future<HttpResponse<String>>> futures = new ArrayList<>();

        try {
            for (int i = 0; i < requestCount; i++) {
                String subjectId = "user-" + i;
                futures.add(executor.submit(() -> {
                    start.await(5, TimeUnit.SECONDS);
                    return bootstrap(issued.credential(), NAMESPACE, "123", "user", subjectId);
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

    private IssuedService registerService(boolean enabled, Set<String> namespaces) {
        return credentialService.registerService(SERVICE_ID, "AnAnnouncement", namespaces, enabled);
    }

    private HttpResponse<String> bootstrap(
            String credential,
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
                        URI.create("http://localhost:" + port + "/api/anamericano/bootstrap"))
                .header("Content-Type", "application/json")
                .header("Accept", "application/json")
                .POST(HttpRequest.BodyPublishers.ofString(body));
        if (credential != null) {
            builder.header("Authorization", "Bearer " + credential);
        }

        return httpClient.send(builder.build(), HttpResponse.BodyHandlers.ofString());
    }
}
