package st.ana.accounts.permission.bootstrap.service;

import lombok.RequiredArgsConstructor;
import org.springframework.dao.DataIntegrityViolationException;
import org.springframework.stereotype.Service;
import st.ana.accounts.oauth.server.token.AccessTokenClaims;
import st.ana.accounts.permission.bootstrap.dto.BootstrapRequest;
import st.ana.accounts.permission.bootstrap.exception.NamespaceAccessDeniedException;

import java.util.Set;

@Service
@RequiredArgsConstructor
public class BootstrapService {

    private static final String OWNER_RELATION = "owner";

    private final BootstrapLockService lockService;
    private final BootstrapTransactionService transactionService;

    public BootstrapResult bootstrap(Set<String> scopes, BootstrapRequest request) {
        // 서비스 토큰의 scope로 Bootstrap 권한과 Namespace 허용 여부를 함께 검증한다.
        String requiredScope = AccessTokenClaims.bootstrapScope(request.getObjectNamespace());
        if (!scopes.contains(requiredScope)) {
            throw new NamespaceAccessDeniedException(
                    "Service is not allowed to bootstrap namespace: " + request.getObjectNamespace());
        }

        try {
            lockService.createLockIfAbsent(request.getObjectNamespace(), request.getObjectId(), OWNER_RELATION);
        } catch (DataIntegrityViolationException ignored) {
            // 동시 요청이 먼저 잠금 행을 만든 경우. 아래 트랜잭션에서 해당 행을 잠근다.
        }

        return transactionService.bootstrap(request);
    }
}
