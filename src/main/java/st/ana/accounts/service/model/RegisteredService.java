package st.ana.accounts.service.model;

import jakarta.persistence.CollectionTable;
import jakarta.persistence.Column;
import jakarta.persistence.ElementCollection;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.Id;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;
import java.util.HashSet;
import java.util.Set;

/**
 * Anamericano에 bootstrap 요청을 보낼 수 있는 도메인 서비스의 등록 정보.
 *
 * <p>Credential 원문은 저장하지 않고 SHA-256 해시만 보관한다.
 */
@Entity
@Table(name = "anamericano_services")
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class RegisteredService {

    @Id
    @Column(name = "service_id", length = 100, nullable = false)
    private String serviceId;

    @Column(name = "service_name", length = 200, nullable = false)
    private String serviceName;

    @Column(name = "credential_hash", length = 64, nullable = false, unique = true)
    private String credentialHash;

    @ElementCollection(fetch = FetchType.EAGER)
    @CollectionTable(
            name = "anamericano_service_namespaces",
            joinColumns = @JoinColumn(name = "service_id"))
    @Column(name = "namespace", length = 100, nullable = false)
    @Builder.Default
    private Set<String> namespaces = new HashSet<>();

    @Column(nullable = false)
    private boolean enabled;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @Column(name = "updated_at", nullable = false)
    private Instant updatedAt;

    @PrePersist
    protected void onCreate() {
        Instant now = Instant.now();
        createdAt = now;
        updatedAt = now;
    }

    @PreUpdate
    protected void onUpdate() {
        updatedAt = Instant.now();
    }
}
