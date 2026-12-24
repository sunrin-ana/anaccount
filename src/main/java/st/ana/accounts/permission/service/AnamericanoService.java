package st.ana.accounts.permission.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.cache.annotation.CacheEvict;
import org.springframework.cache.annotation.Cacheable;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import st.ana.accounts.permission.model.RelationTuple;
import st.ana.accounts.permission.repository.RelationTupleRepository;

import java.util.ArrayDeque;
import java.util.HashSet;
import java.util.List;
import java.util.Queue;
import java.util.Set;
import java.util.regex.Pattern;

@Service
@RequiredArgsConstructor
@Slf4j
public class AnamericanoService {

    public static final String OWNER_RELATION = "owner";

    private static final Pattern VALID_INPUT = Pattern.compile("^[a-zA-Z0-9@._:-]+$");
    private static final int MAX_INPUT_LENGTH = 255;

    private final RelationTupleRepository tupleRepository;

    @Transactional(readOnly = true)
    @Cacheable(
            value = "permissions",
            key = "#subjectType + ':' + #subjectId + '#' + #relation + '@' + #objectNamespace + ':' + #objectId")
    public boolean check(
            String subjectType, String subjectId, String relation, String objectNamespace, String objectId) {
        validatePermissionInput(subjectType, "subjectType");
        validatePermissionInput(subjectId, "subjectId");
        validatePermissionInput(relation, "relation");
        validatePermissionInput(objectNamespace, "objectNamespace");
        validatePermissionInput(objectId, "objectId");

        log.debug("Checking permission: {}:{} {} {}:{}", subjectType, subjectId, relation, objectNamespace, objectId);

        boolean hasPermission =
                tupleRepository.checkPermissionRecursive(objectNamespace, objectId, relation, subjectType, subjectId);

        if (!hasPermission) {
            hasPermission = checkWithBulkFetch(subjectType, subjectId, relation, objectNamespace, objectId);
        }

        log.debug("Permission result: {}", hasPermission);
        return hasPermission;
    }

    /**
     * Portable fallback for databases that do not support the recursive CTE, and
     * safety net for recursive checks. Walks the userset graph breadth-first.
     */
    private boolean checkWithBulkFetch(
            String subjectType, String subjectId, String relation, String objectNamespace, String objectId) {
        Queue<GraphNode> queue = new ArrayDeque<>();
        Set<String> visited = new HashSet<>();

        queue.offer(new GraphNode(objectNamespace, objectId, relation));

        while (!queue.isEmpty()) {
            GraphNode node = queue.poll();
            if (!visited.add(node.key())) {
                continue;
            }

            List<RelationTuple> nodeTuples = tupleRepository
                    .findByObjectNamespaceAndObjectIdAndRelation(
                            node.namespace(), node.objectId(), node.relation());

            for (RelationTuple tuple : nodeTuples) {
                // 직접 연결
                if (tuple.getSubjectType().equals(subjectType)
                        && tuple.getSubjectId().equals(subjectId)
                        && tuple.getSubjectRelation() == null) {
                    return true;
                }

                // 간접 연결 - subject relation 확인 필요
                if (tuple.getSubjectRelation() != null) {
                    queue.offer(new GraphNode(
                            tuple.getSubjectType(),
                            tuple.getSubjectId(),
                            tuple.getSubjectRelation()));
                }
            }
        }

        return false;
    }

    @Transactional
    @CacheEvict(value = {"permissions", "expansions"}, allEntries = true)
    public RelationTuple write(
            String objectNamespace,
            String objectId,
            String relation,
            String subjectType,
            String subjectId,
            String subjectRelation) {
        validatePermissionInput(objectNamespace, "objectNamespace");
        validatePermissionInput(objectId, "objectId");
        validatePermissionInput(relation, "relation");
        validatePermissionInput(subjectType, "subjectType");
        validatePermissionInput(subjectId, "subjectId");
        String normalizedSubjectRelation = subjectRelation;
        if (normalizedSubjectRelation == null || normalizedSubjectRelation.isEmpty()) {
            normalizedSubjectRelation = null;
        } else {
            validatePermissionInput(normalizedSubjectRelation, "subjectRelation");
        }

        log.info(
                "Writing tuple: {}:{} <- {} {}:{}#{}",
                objectNamespace,
                objectId,
                relation,
                subjectType,
                subjectId,
                normalizedSubjectRelation != null ? normalizedSubjectRelation : "");

        RelationTuple tuple = RelationTuple.builder()
                .objectNamespace(objectNamespace)
                .objectId(objectId)
                .relation(relation)
                .subjectType(subjectType)
                .subjectId(subjectId)
                .subjectRelation(normalizedSubjectRelation)
                .build();

        return tupleRepository.save(tuple);
    }

    @Transactional
    @CacheEvict(value = {"permissions", "expansions"}, allEntries = true)
    public void delete(String objectNamespace, String objectId, String relation, String subjectType, String subjectId) {
        validatePermissionInput(objectNamespace, "objectNamespace");
        validatePermissionInput(objectId, "objectId");
        validatePermissionInput(relation, "relation");
        validatePermissionInput(subjectType, "subjectType");
        validatePermissionInput(subjectId, "subjectId");

        log.info("Deleting tuple: {}:{} <- {} {}:{}", objectNamespace, objectId, relation, subjectType, subjectId);

        tupleRepository.deleteByObjectNamespaceAndObjectIdAndRelationAndSubjectTypeAndSubjectId(
                objectNamespace, objectId, relation, subjectType, subjectId);
    }

    @Transactional(readOnly = true)
    public List<RelationTuple> read(String objectNamespace, String objectId) {
        validatePermissionInput(objectNamespace, "objectNamespace");
        validatePermissionInput(objectId, "objectId");
        return tupleRepository.findByObjectNamespaceAndObjectId(objectNamespace, objectId);
    }

    @Transactional(readOnly = true)
    @Cacheable(value = "expansions", key = "#objectNamespace + ':' + #objectId + '#' + #relation")
    public Set<String> expand(String objectNamespace, String objectId, String relation) {
        validatePermissionInput(objectNamespace, "objectNamespace");
        validatePermissionInput(objectId, "objectId");
        validatePermissionInput(relation, "relation");

        log.debug("Expanding: {}:{}#{}", objectNamespace, objectId, relation);

        Set<String> subjects = new HashSet<>();
        Set<String> visited = new HashSet<>();
        Queue<GraphNode> queue = new ArrayDeque<>();

        queue.offer(new GraphNode(objectNamespace, objectId, relation));

        while (!queue.isEmpty()) {
            GraphNode node = queue.poll();
            if (!visited.add(node.key())) {
                continue;
            }

            List<RelationTuple> tuples = tupleRepository
                    .findByObjectNamespaceAndObjectIdAndRelation(
                            node.namespace(), node.objectId(), node.relation());

            for (RelationTuple tuple : tuples) {
                if (tuple.getSubjectRelation() == null) {
                    // 직접 연결
                    subjects.add(tuple.getSubjectType() + ":" + tuple.getSubjectId());
                } else {
                    // 더 찾아보기
                    queue.offer(new GraphNode(
                            tuple.getSubjectType(), tuple.getSubjectId(), tuple.getSubjectRelation()));
                }
            }
        }

        log.debug("Expansion found {} subjects", subjects.size());
        return subjects;
    }

    @Transactional(readOnly = true)
    public List<String> list(String subjectType, String subjectId, String relation, String objectNamespace) {
        validatePermissionInput(subjectType, "subjectType");
        validatePermissionInput(subjectId, "subjectId");
        validatePermissionInput(relation, "relation");
        validatePermissionInput(objectNamespace, "objectNamespace");

        return tupleRepository
                .findBySubjectTypeAndSubjectIdAndObjectNamespaceAndRelation(
                        subjectType, subjectId, objectNamespace, relation)
                .stream()
                .map(RelationTuple::getObjectId)
                .distinct()
                .toList();
    }

    private record GraphNode(String namespace, String objectId, String relation) {
        String key() {
            return namespace + ":" + objectId + "#" + relation;
        }
    }

    private static void validatePermissionInput(String value, String paramName) {
        if (value == null || value.isEmpty()) {
            throw new IllegalArgumentException(paramName + " cannot be null or empty");
        }
        if (value.length() > MAX_INPUT_LENGTH) {
            throw new IllegalArgumentException(paramName + " cannot exceed 255 characters");
        }
        if (!VALID_INPUT.matcher(value).matches()) {
            throw new IllegalArgumentException(paramName + " contains invalid characters");
        }
    }
}
