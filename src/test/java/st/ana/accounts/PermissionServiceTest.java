package st.ana.accounts;

import static org.assertj.core.api.Assertions.assertThat;

import java.util.Set;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.test.context.ActiveProfiles;
import st.ana.accounts.permission.repository.RelationTupleRepository;
import st.ana.accounts.permission.service.AnamericanoService;

@SpringBootTest
@ActiveProfiles("local")
class PermissionServiceTest {

    @Autowired
    private AnamericanoService service;

    @Autowired
    private RelationTupleRepository tupleRepository;

    @BeforeEach
    void setUp() {
        tupleRepository.deleteAll();
    }

    @Test
    void directRelationIsGranted() {
        service.write("doc", "1", "viewer", "user", "alice", null);

        assertThat(service.check("user", "alice", "viewer", "doc", "1")).isTrue();
        assertThat(service.check("user", "bob", "viewer", "doc", "1")).isFalse();
    }

    @Test
    void relationThroughUsersetIsGranted() {
        service.write("doc", "1", "viewer", "group", "eng", "member");
        service.write("group", "eng", "member", "user", "alice", null);

        assertThat(service.check("user", "alice", "viewer", "doc", "1")).isTrue();
        assertThat(service.check("user", "bob", "viewer", "doc", "1")).isFalse();
    }

    @Test
    void nestedUsersetsAreGranted() {
        service.write("doc", "1", "viewer", "group", "eng", "member");
        service.write("group", "eng", "member", "group", "backend", "member");
        service.write("group", "backend", "member", "user", "alice", null);

        assertThat(service.check("user", "alice", "viewer", "doc", "1")).isTrue();
    }

    @Test
    void expandResolvesDirectSubjects() {
        service.write("doc", "1", "viewer", "group", "eng", "member");
        service.write("group", "eng", "member", "user", "alice", null);

        Set<String> subjects = service.expand("doc", "1", "viewer");

        assertThat(subjects).containsExactly("user:alice");
    }

    @Test
    void listReturnsObjectsForSubject() {
        service.write("doc", "1", "viewer", "user", "alice", null);
        service.write("doc", "2", "viewer", "user", "alice", null);
        service.write("doc", "3", "editor", "user", "alice", null);

        assertThat(service.list("user", "alice", "viewer", "doc")).containsExactlyInAnyOrder("1", "2");
    }

    @Test
    void deleteRevokesPermission() {
        service.write("doc", "1", "viewer", "user", "alice", null);
        assertThat(service.check("user", "alice", "viewer", "doc", "1")).isTrue();

        service.delete("doc", "1", "viewer", "user", "alice");

        assertThat(service.check("user", "alice", "viewer", "doc", "1")).isFalse();
    }

    @Test
    void writeEvictsCachedCheck() {
        service.write("doc", "1", "viewer", "user", "alice", null);
        assertThat(service.check("user", "bob", "viewer", "doc", "1")).isFalse();

        service.write("doc", "1", "viewer", "user", "bob", null);

        assertThat(service.check("user", "bob", "viewer", "doc", "1")).isTrue();
    }

    @Test
    void writeEvictsCachedExpansion() {
        service.write("doc", "1", "viewer", "user", "alice", null);
        assertThat(service.expand("doc", "1", "viewer")).containsExactly("user:alice");

        service.write("doc", "1", "viewer", "user", "bob", null);

        assertThat(service.expand("doc", "1", "viewer"))
                .containsExactlyInAnyOrder("user:alice", "user:bob");
    }
}
