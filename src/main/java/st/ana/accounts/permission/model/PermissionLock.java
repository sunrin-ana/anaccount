package st.ana.accounts.permission.model;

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
 * 동일 Object의 특정 Relation 변경 요청을 직렬화하기 위한 잠금 행.
 *
 * <p>owner relation처럼 "없을 때만 생성" 또는 삭제와 생성이 경쟁하는 경우
 * (objectNamespace, objectId, relation) 단위로 행을 먼저 생성한 뒤
 * {@code SELECT ... FOR UPDATE}로 접근한다.
 */
@Entity
@Table(
        name = "permission_locks",
        uniqueConstraints = {
            @UniqueConstraint(
                    name = "uk_permission_lock",
                    columnNames = {"object_namespace", "object_id", "relation"})
        })
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class PermissionLock {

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
