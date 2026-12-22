package st.ana.accounts.permission.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import st.ana.accounts.permission.model.RelationTuple;

import java.util.List;

@Repository
public interface RelationTupleRepository extends JpaRepository<RelationTuple, Long> {

    List<RelationTuple> findByObjectNamespaceAndObjectId(String objectNamespace, String objectId);

    List<RelationTuple> findByObjectNamespaceAndObjectIdAndRelation(
            String objectNamespace, String objectId, String relation);

    List<RelationTuple> findBySubjectTypeAndSubjectIdAndObjectNamespaceAndRelation(
            String subjectType, String subjectId, String objectNamespace, String relation);

    void deleteByObjectNamespaceAndObjectIdAndRelationAndSubjectTypeAndSubjectId(
            String objectNamespace, String objectId, String relation, String subjectType, String subjectId);

    /**
     * Zanzibar-style recursive check: starts from the requested object/relation and
     * walks userset references ({@code subject_relation}) until the target subject
     * is reached, either directly or through intermediate groups/usersets.
     */
    @Query(
            value = "WITH RECURSIVE permission_check("
                    + "  object_namespace, object_id, relation, subject_type, subject_id, subject_relation"
                    + ") AS ( "
                    + "  SELECT rt.object_namespace, rt.object_id, rt.relation, "
                    + "         rt.subject_type, rt.subject_id, rt.subject_relation "
                    + "  FROM relation_tuples rt "
                    + "  WHERE rt.object_namespace = :objectNamespace "
                    + "    AND rt.object_id = :objectId "
                    + "    AND rt.relation = :relation "
                    + "  UNION "
                    + "  SELECT rt.object_namespace, rt.object_id, rt.relation, "
                    + "         rt.subject_type, rt.subject_id, rt.subject_relation "
                    + "  FROM relation_tuples rt "
                    + "  INNER JOIN permission_check pc "
                    + "    ON rt.object_namespace = pc.subject_type "
                    + "    AND rt.object_id = pc.subject_id "
                    + "    AND rt.relation = pc.subject_relation "
                    + "  WHERE pc.subject_relation IS NOT NULL "
                    + ") "
                    + "SELECT EXISTS (SELECT 1 FROM permission_check pc "
                    + "  WHERE pc.subject_type = :subjectType "
                    + "    AND pc.subject_id = :subjectId "
                    + "    AND pc.subject_relation IS NULL)",
            nativeQuery = true)
    boolean checkPermissionRecursive(
            @Param("objectNamespace") String objectNamespace,
            @Param("objectId") String objectId,
            @Param("relation") String relation,
            @Param("subjectType") String subjectType,
            @Param("subjectId") String subjectId);
}
