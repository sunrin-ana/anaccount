package st.ana.accounts.permission.bootstrap.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.PrePersist;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

/**
 * 동일 Object에 대한 bootstrap 요청을 직렬화하기 위한 잠금 행.
 *
 * <p>owner relation이 아직 없는 상태에서도 동시 요청을 막을 수 있도록
 * (objectNamespace, objectId, relation) 유니크 키로 행을 먼저 생성한 뒤
 * {@code SELECT ... FOR UPDATE}로 잠근다.
 */
@Entity
@Table(
        name = "bootstrap_locks",
        uniqueConstraints = {
            @UniqueConstraint(
                    name = "uk_bootstrap_lock",
                    columnNames = {"object_namespace", "object_id", "relation"})
        })
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class BootstrapLock {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "object_namespace", nullable = false)
    private String objectNamespace;

    @Column(name = "object_id", nullable = false)
    private String objectId;

    @Column(nullable = false)
    private String relation;

    @Column(name = "created_at", nullable = false)
    private Instant createdAt;

    @PrePersist
    protected void onCreate() {
        createdAt = Instant.now();
    }
}
