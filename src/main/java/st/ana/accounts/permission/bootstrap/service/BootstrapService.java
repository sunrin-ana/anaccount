package st.ana.accounts.permission.bootstrap.service;

import lombok.RequiredArgsConstructor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import st.ana.accounts.permission.bootstrap.dto.BootstrapRequest;
import st.ana.accounts.service.exception.NamespaceAccessDeniedException;
import st.ana.accounts.service.exception.ServiceAuthenticationException;
import st.ana.accounts.service.model.RegisteredService;
import st.ana.accounts.service.repository.RegisteredServiceRepository;

@Service
@RequiredArgsConstructor
public class BootstrapService {

    private static final String OWNER_RELATION = "owner";

    private final RegisteredServiceRepository serviceRepository;
    private final BootstrapLockService lockService;
    private final BootstrapTransactionService transactionService;

    public BootstrapResult bootstrap(String serviceId, BootstrapRequest request) {
        // 잠금 행을 만들기 전에 서비스 인증/Namespace 권한을 먼저 검사한다.
        RegisteredService service = serviceRepository.findById(serviceId)
                .orElseThrow(() -> new ServiceAuthenticationException("Unknown service"));
        if (!service.isEnabled()) {
            throw new ServiceAuthenticationException("Service is disabled");
        }
        if (!service.getNamespaces().contains(request.objectNamespace())) {
            throw new NamespaceAccessDeniedException(
                    "Service is not allowed to manage namespace: " + request.objectNamespace());
        }

        try {
            lockService.createLockIfAbsent(request.objectNamespace(), request.objectId(), OWNER_RELATION);
        } catch (DataIntegrityViolationException ignored) {
            // 동시 요청이 먼저 잠금 행을 만든 경우. 아래 트랜잭션에서 해당 행을 잠근다.
        }

        return transactionService.bootstrap(serviceId, request);
    }
}
