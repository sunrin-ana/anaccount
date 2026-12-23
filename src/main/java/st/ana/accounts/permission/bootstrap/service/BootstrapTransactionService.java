package st.ana.accounts.permission.bootstrap.service;

import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Transactional;
import st.ana.accounts.permission.bootstrap.dto.BootstrapRequest;
import st.ana.accounts.permission.bootstrap.dto.OwnerSubject;
import st.ana.accounts.permission.bootstrap.exception.BootstrapConflictException;
import st.ana.accounts.permission.bootstrap.repository.BootstrapLockRepository;
import st.ana.accounts.permission.model.RelationTuple;
import st.ana.accounts.permission.repository.RelationTupleRepository;
import st.ana.accounts.permission.service.AnamericanoService;
import st.ana.accounts.service.exception.NamespaceAccessDeniedException;
import st.ana.accounts.service.exception.ServiceAuthenticationException;
import st.ana.accounts.service.model.RegisteredService;
import st.ana.accounts.service.repository.RegisteredServiceRepository;

import java.util.List;

@Service
@RequiredArgsConstructor
@Slf4j
public class BootstrapTransactionService {

    private static final String OWNER_RELATION = "owner";

    private final RegisteredServiceRepository serviceRepository;
    private final BootstrapLockRepository lockRepository;
    private final RelationTupleRepository tupleRepository;
    private final AnamericanoService anamericanoService;

    @Transactional
    public BootstrapResult bootstrap(String serviceId, BootstrapRequest request) {
        RegisteredService service = serviceRepository.findById(serviceId)
                .orElseThrow(() -> new ServiceAuthenticationException("Unknown service"));
        if (!service.isEnabled()) {
            throw new ServiceAuthenticationException("Service is disabled");
        }
        if (!service.getNamespaces().contains(request.objectNamespace())) {
            throw new NamespaceAccessDeniedException(
                    "Service is not allowed to manage namespace: " + request.objectNamespace());
        }

        // 행 잠금으로 동일 Object의 bootstrap 요청을 직렬화한다.
        lockRepository.findByKeyForUpdate(request.objectNamespace(), request.objectId(), OWNER_RELATION)
                .orElseThrow(() -> new IllegalStateException("Bootstrap lock row is missing"));

        List<RelationTuple> existingOwners = tupleRepository.findByObjectNamespaceAndObjectIdAndRelation(
                request.objectNamespace(), request.objectId(), OWNER_RELATION);

        if (!existingOwners.isEmpty()) {
            return existingOwners.stream()
                    .filter(existing -> matches(existing, request.owner()))
                    .findFirst()
                    .map(existing -> {
                        log.info(
                                "Idempotent bootstrap retry for {}:{} owner {}:{}",
                                request.objectNamespace(),
                                request.objectId(),
                                request.owner().subjectType(),
                                request.owner().subjectId());
                        return new BootstrapResult(existing, false);
                    })
                    .orElseThrow(() -> new BootstrapConflictException("Owner already exists for this object"));
        }

        RelationTuple created = anamericanoService.write(
                request.objectNamespace(),
                request.objectId(),
                OWNER_RELATION,
                request.owner().subjectType(),
                request.owner().subjectId(),
                null);
        return new BootstrapResult(created, true);
    }

    private static boolean matches(RelationTuple tuple, OwnerSubject owner) {
        return owner.subjectType().equals(tuple.getSubjectType())
                && owner.subjectId().equals(tuple.getSubjectId())
                && tuple.getSubjectRelation() == null;
    }
}
