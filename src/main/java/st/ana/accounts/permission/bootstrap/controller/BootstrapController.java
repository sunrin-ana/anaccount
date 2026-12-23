package st.ana.accounts.permission.bootstrap.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import st.ana.accounts.oauth.server.token.AccessTokenClaims;
import st.ana.accounts.permission.bootstrap.dto.BootstrapRequest;
import st.ana.accounts.permission.bootstrap.dto.BootstrapResponse;
import st.ana.accounts.permission.bootstrap.service.BootstrapResult;
import st.ana.accounts.permission.bootstrap.service.BootstrapService;
import st.ana.accounts.permission.model.RelationTuple;

import java.util.Set;

@RestController
@RequestMapping("/api/anamericano")
@RequiredArgsConstructor
@Slf4j
public class BootstrapController {

    private final BootstrapService bootstrapService;

    @PostMapping("/bootstrap")
    @PreAuthorize("hasAuthority('SERVICE')")
    public ResponseEntity<BootstrapResponse> bootstrap(
            @Valid @RequestBody BootstrapRequest request,
            Authentication authentication) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        String serviceId = jwt.getClaimAsString(AccessTokenClaims.CLAIM_CLIENT_ID);
        Set<String> scopes = AccessTokenClaims.extractScopes(jwt);

        log.info(
                "Bootstrap requested by service {}: {}:{} owner {}:{}",
                serviceId,
                sanitizeForLog(request.getObjectNamespace()),
                sanitizeForLog(request.getObjectId()),
                sanitizeForLog(request.getSubjectType()),
                sanitizeForLog(request.getSubjectId()));

        BootstrapResult result = bootstrapService.bootstrap(scopes, request);
        RelationTuple tuple = result.tuple();
        BootstrapResponse response = BootstrapResponse.builder()
                .objectNamespace(tuple.getObjectNamespace())
                .objectId(tuple.getObjectId())
                .relation(tuple.getRelation())
                .subjectType(tuple.getSubjectType())
                .subjectId(tuple.getSubjectId())
                .build();

        HttpStatus status = result.created() ? HttpStatus.CREATED : HttpStatus.OK;
        return ResponseEntity.status(status).body(response);
    }

    private static String sanitizeForLog(String input) {
        if (input == null) {
            return "null";
        }
        return input.replaceAll("[\\r\\n\\t]", "_").replaceAll("[\\p{Cntrl}]", "");
    }
}
