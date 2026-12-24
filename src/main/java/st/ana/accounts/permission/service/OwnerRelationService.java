package st.ana.accounts.permission.service;

import lombok.extern.slf4j.Slf4j;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import org.springframework.transaction.PlatformTransactionManager;
import org.springframework.transaction.TransactionDefinition;
import org.springframework.transaction.annotation.Transactional;
import org.springframework.transaction.support.TransactionTemplate;
import st.ana.accounts.oauth.server.token.AccessTokenClaims;
import st.ana.accounts.permission.dto.OwnerRelationResult;
import st.ana.accounts.permission.dto.RelationTupleRequest;
import st.ana.accounts.permission.exception.NamespaceAccessDeniedException;
import st.ana.accounts.permission.exception.OwnerRelationConflictException;
import st.ana.accounts.permission.model.PermissionLock;
import st.ana.accounts.permission.model.RelationTuple;
import st.ana.accounts.permission.repository.PermissionLockRepository;
import st.ana.accounts.permission.repository.RelationTupleRepository;

import java.util.List;
import java.util.Set;

@Service
@Slf4j
public class OwnerRelationService {

    private final PermissionLockRepository lockRepository;
    private final RelationTupleRepository tupleRepository;
    private final AnamericanoService anamericanoService;
    private final TransactionTemplate lockTransactionTemplate;

    public OwnerRelationService(
            PermissionLockRepository lockRepository,
            RelationTupleRepository tupleRepository,
            AnamericanoService anamericanoService,
            PlatformTransactionManager transactionManager) {
        this.lockRepository = lockRepository;
        this.tupleRepository = tupleRepository;
        this.anamericanoService = anamericanoService;
        this.lockTransactionTemplate = new TransactionTemplate(transactionManager);
        this.lockTransactionTemplate.setPropagationBehavior(TransactionDefinition.PROPAGATION_REQUIRES_NEW);
    }

    @Transactional
    public OwnerRelationResult bootstrap(Set<String> scopes, RelationTupleRequest request) {
        validateOwnerManagement(scopes, request);
        prepareLock(request);

        List<RelationTuple> existingOwners = findOwners(request);
        if (!existingOwners.isEmpty()) {
            return existingOwners.stream()
                    .filter(existing -> matches(existing, request))
                    .findFirst()
                    .map(existing -> {
                        log.info(
                                "Idempotent owner bootstrap retry for {}:{} owner {}:{}",
                                request.getObjectNamespace(),
                                request.getObjectId(),
                                request.getSubjectType(),
                                request.getSubjectId());
                        return new OwnerRelationResult(existing, false);
                    })
                    .orElseThrow(() -> new OwnerRelationConflictException("Owner already exists for this object"));
        }

        RelationTuple created = anamericanoService.write(
                request.getObjectNamespace(),
                request.getObjectId(),
                AnamericanoService.OWNER_RELATION,
                request.getSubjectType(),
                request.getSubjectId(),
                null);
        return new OwnerRelationResult(created, true);
    }

    @Transactional
    public void delete(Set<String> scopes, RelationTupleRequest request) {
        validateOwnerManagement(scopes, request);
        prepareLock(request);

        List<RelationTuple> existingOwners = findOwners(request);
        boolean matches = existingOwners.stream()
                .anyMatch(existing -> matches(existing, request));
        if (!matches) {
            log.info(
                    "No matching owner relation to delete for {}:{} owner {}:{}",
                    request.getObjectNamespace(),
                    request.getObjectId(),
                    request.getSubjectType(),
                    request.getSubjectId());
            return;
        }

        anamericanoService.delete(
                request.getObjectNamespace(),
                request.getObjectId(),
                AnamericanoService.OWNER_RELATION,
                request.getSubjectType(),
                request.getSubjectId());
        log.info(
                "Deleted owner relation for {}:{} owner {}:{}",
                request.getObjectNamespace(),
                request.getObjectId(),
                request.getSubjectType(),
                request.getSubjectId());
    }

    private void validateOwnerManagement(Set<String> scopes, RelationTupleRequest request) {
        String namespace = request.getObjectNamespace();
        // 서비스 토큰의 scope로 Owner 관리 권한과 Namespace 허용 여부를 함께 검증한다.
        if (!AccessTokenClaims.hasOwnerScope(scopes, namespace)) {
            throw new NamespaceAccessDeniedException(
                    "Service is not allowed to manage owner relation in namespace: " + namespace);
        }

        String relation = request.getRelation();
        if (relation != null
                && !relation.isBlank()
                && !AnamericanoService.OWNER_RELATION.equals(relation)) {
            throw new IllegalArgumentException("Owner API only supports relation 'owner'");
        }
        if (request.getSubjectRelation() != null && !request.getSubjectRelation().isBlank()) {
            throw new IllegalArgumentException("Owner relation cannot have a subject relation");
        }
    }

    private void prepareLock(RelationTupleRequest request) {
        String namespace = request.getObjectNamespace();
        String objectId = request.getObjectId();
        try {
            lockTransactionTemplate.executeWithoutResult(status -> {
                if (lockRepository.findByObjectNamespaceAndObjectIdAndRelation(
                        namespace, objectId, AnamericanoService.OWNER_RELATION).isPresent()) {
                    return;
                }
                lockRepository.saveAndFlush(PermissionLock.builder()
                        .objectNamespace(namespace)
                        .objectId(objectId)
                        .relation(AnamericanoService.OWNER_RELATION)
                        .build());
            });
        } catch (DataIntegrityViolationException ignored) {
            // 동시 요청이 먼저 잠금 행을 만든 경우. 아래에서 해당 행을 잠근다.
        }

        // 행 잠금으로 동일 Object의 owner 변경 요청을 직렬화한다.
        lockRepository.findByKeyForUpdate(namespace, objectId, AnamericanoService.OWNER_RELATION)
                .orElseThrow(() -> new IllegalStateException("Permission lock row is missing"));
    }

    private List<RelationTuple> findOwners(RelationTupleRequest request) {
        return tupleRepository.findByObjectNamespaceAndObjectIdAndRelation(
                request.getObjectNamespace(), request.getObjectId(), AnamericanoService.OWNER_RELATION);
    }

    private static boolean matches(RelationTuple tuple, RelationTupleRequest request) {
        return request.getSubjectType().equals(tuple.getSubjectType())
                && request.getSubjectId().equals(tuple.getSubjectId())
                && tuple.getSubjectRelation() == null;
    }
}
