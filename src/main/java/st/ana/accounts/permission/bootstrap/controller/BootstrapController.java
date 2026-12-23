package st.ana.accounts.permission.bootstrap.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import st.ana.accounts.permission.bootstrap.dto.BootstrapRequest;
import st.ana.accounts.permission.bootstrap.dto.BootstrapResponse;
import st.ana.accounts.permission.bootstrap.service.BootstrapResult;
import st.ana.accounts.permission.bootstrap.service.BootstrapService;
import st.ana.accounts.permission.model.RelationTuple;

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
        log.info(
                "Bootstrap requested by service {}: {}:{} owner {}:{}",
                authentication.getName(),
                sanitizeForLog(request.objectNamespace()),
                sanitizeForLog(request.objectId()),
                sanitizeForLog(request.owner().subjectType()),
                sanitizeForLog(request.owner().subjectId()));

        BootstrapResult result = bootstrapService.bootstrap(authentication.getName(), request);
        RelationTuple tuple = result.tuple();
        BootstrapResponse response = new BootstrapResponse(
                tuple.getObjectNamespace(),
                tuple.getObjectId(),
                tuple.getRelation(),
                tuple.getSubjectType(),
                tuple.getSubjectId());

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
