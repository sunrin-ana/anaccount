package st.ana.accounts.permission.bootstrap.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import st.ana.accounts.permission.bootstrap.dto.BootstrapRequest;
import st.ana.accounts.permission.bootstrap.exception.BootstrapConflictException;
import st.ana.accounts.permission.bootstrap.repository.BootstrapLockRepository;
import st.ana.accounts.permission.model.RelationTuple;
import st.ana.accounts.permission.repository.RelationTupleRepository;
import st.ana.accounts.permission.service.AnamericanoService;

import java.util.List;

@Service
@RequiredArgsConstructor
@Slf4j
public class BootstrapTransactionService {

    private static final String OWNER_RELATION = "owner";

    private final BootstrapLockRepository lockRepository;
    private final RelationTupleRepository tupleRepository;
    private final AnamericanoService anamericanoService;

    @Transactional
    public BootstrapResult bootstrap(BootstrapRequest request) {
        // 행 잠금으로 동일 Object의 bootstrap 요청을 직렬화한다.
        lockRepository.findByKeyForUpdate(request.getObjectNamespace(), request.getObjectId(), OWNER_RELATION)
                .orElseThrow(() -> new IllegalStateException("Bootstrap lock row is missing"));

        List<RelationTuple> existingOwners = tupleRepository.findByObjectNamespaceAndObjectIdAndRelation(
                request.getObjectNamespace(), request.getObjectId(), OWNER_RELATION);

        if (!existingOwners.isEmpty()) {
            return existingOwners.stream()
                    .filter(existing -> matches(existing, request))
                    .findFirst()
                    .map(existing -> {
                        log.info(
                                "Idempotent bootstrap retry for {}:{} owner {}:{}",
                                request.getObjectNamespace(),
                                request.getObjectId(),
                                request.getSubjectType(),
                                request.getSubjectId());
                        return new BootstrapResult(existing, false);
                    })
                    .orElseThrow(() -> new BootstrapConflictException("Owner already exists for this object"));
        }

        RelationTuple created = anamericanoService.write(
                request.getObjectNamespace(),
                request.getObjectId(),
                OWNER_RELATION,
                request.getSubjectType(),
                request.getSubjectId(),
                null);
        return new BootstrapResult(created, true);
    }

    private static boolean matches(RelationTuple tuple, BootstrapRequest request) {
        return request.getSubjectType().equals(tuple.getSubjectType())
                && request.getSubjectId().equals(tuple.getSubjectId())
                && tuple.getSubjectRelation() == null;
    }
}
