package st.ana.accounts.permission.model;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.PrePersist;
import jakarta.persistence.PreUpdate;
import jakarta.persistence.Table;
import jakarta.persistence.UniqueConstraint;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;

import java.time.Instant;

@Entity
@Table(
        name = "relation_tuples",
        indexes = {
            @Index(name = "idx_object", columnList = "object_namespace,object_id"),
            @Index(name = "idx_subject", columnList = "subject_type,subject_id"),
            @Index(name = "idx_relation", columnList = "relation"),
            @Index(
                    name = "idx_check_direct",
                    columnList = "object_namespace,object_id,relation,subject_type,subject_id"),
            @Index(name = "idx_check_indirect", columnList = "object_namespace,object_id,relation"),
            @Index(name = "idx_expand", columnList = "subject_type,subject_id,subject_relation")
        },
        uniqueConstraints = {
            @UniqueConstraint(
                    name = "uk_tuple",
                    columnNames = {
                        "object_namespace",
                        "object_id",
                        "relation",
                        "subject_type",
                        "subject_id",
                        "subject_relation"
                    })
        })
@Getter
@Setter
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class RelationTuple {

    @Id
    @GeneratedValue(strategy = GenerationType.IDENTITY)
    private Long id;

    @Column(name = "object_namespace", nullable = false)
    private String objectNamespace;

    @Column(name = "object_id", nullable = false)
    private String objectId;

    @Column(nullable = false)
    private String relation;

    @Column(name = "subject_type", nullable = false)
    private String subjectType;

    @Column(name = "subject_id", nullable = false)
    private String subjectId;

    @Column(name = "subject_relation")
    private String subjectRelation;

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

    public String getFullObject() {
        return objectNamespace + ":" + objectId;
    }

    public String getFullSubject() {
        String subject = subjectType + ":" + subjectId;
        if (subjectRelation != null && !subjectRelation.isEmpty()) {
            subject += "#" + subjectRelation;
        }
        return subject;
    }
}
