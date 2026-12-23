package st.ana.accounts.permission.bootstrap.service;

import lombok.RequiredArgsConstructor;
import org.springframework.stereotype.Service;
import org.springframework.transaction.annotation.Propagation;
import org.springframework.transaction.annotation.Transactional;
import st.ana.accounts.permission.bootstrap.model.BootstrapLock;
import st.ana.accounts.permission.bootstrap.repository.BootstrapLockRepository;

@Service
@RequiredArgsConstructor
public class BootstrapLockService {

    private final BootstrapLockRepository lockRepository;

    /**
     * 잠금 행이 없을 때만 새로 생성한다. 동시에 여러 요청이 생성하면
     * 유니크 제약 위반({@code DataIntegrityViolationException})이 발생할 수 있으며,
     * 호출자가 이를 무시하고 기존 행을 잠가 사용하도록 둔다.
     */
    @Transactional(propagation = Propagation.REQUIRES_NEW)
    public void createLockIfAbsent(String objectNamespace, String objectId, String relation) {
        if (lockRepository.findByObjectNamespaceAndObjectIdAndRelation(
                objectNamespace, objectId, relation).isPresent()) {
            return;
        }
        lockRepository.saveAndFlush(BootstrapLock.builder()
                .objectNamespace(objectNamespace)
                .objectId(objectId)
                .relation(relation)
                .build());
    }
}
