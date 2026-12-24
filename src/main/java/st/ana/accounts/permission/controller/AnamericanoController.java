package st.ana.accounts.permission.controller;

import jakarta.validation.Valid;
import lombok.RequiredArgsConstructor;
import lombok.extern.slf4j.Slf4j;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.security.core.Authentication;
import org.springframework.security.core.GrantedAuthority;
import org.springframework.security.oauth2.jwt.Jwt;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import st.ana.accounts.oauth.client.OIDCUserPrincipal;
import st.ana.accounts.oauth.server.token.AccessTokenClaims;
import st.ana.accounts.permission.dto.OwnerRelationResult;
import st.ana.accounts.permission.dto.PermissionCheckDto;
import st.ana.accounts.permission.dto.RelationTupleRequest;
import st.ana.accounts.permission.model.RelationTuple;
import st.ana.accounts.permission.service.AnamericanoService;
import st.ana.accounts.permission.service.OwnerRelationService;
import st.ana.accounts.user.model.User;

import java.util.List;
import java.util.Optional;
import java.util.Set;
import java.util.regex.Pattern;

@RestController
@RequestMapping("/api/anamericano")
@RequiredArgsConstructor
@Slf4j
@PreAuthorize("isAuthenticated()")
public class AnamericanoController {

    private static final String OWNER_RELATION = AnamericanoService.OWNER_RELATION;
    private static final String MASTERCODE_AUTHORITY = "MASTERCODE";
    private static final Pattern IDENTIFIER_PATTERN = Pattern.compile("^[a-zA-Z0-9_-]{1,100}$");

    private final AnamericanoService anamericanoService;
    private final OwnerRelationService ownerRelationService;

    // ========== Service Owner Relation Operations ==========

    @PostMapping("/owner")
    @PreAuthorize("hasAuthority('SERVICE')")
    public ResponseEntity<RelationTuple> bootstrapOwner(
            @Valid @RequestBody RelationTupleRequest request, Authentication authentication) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        String serviceId = jwt.getClaimAsString(AccessTokenClaims.CLAIM_CLIENT_ID);
        Set<String> scopes = AccessTokenClaims.extractScopes(jwt);

        log.info(
                "Owner bootstrap requested by service {}: {}:{} owner {}:{}",
                serviceId,
                sanitizeForLog(request.getObjectNamespace()),
                sanitizeForLog(request.getObjectId()),
                sanitizeForLog(request.getSubjectType()),
                sanitizeForLog(request.getSubjectId()));

        OwnerRelationResult result = ownerRelationService.bootstrap(scopes, request);
        HttpStatus status = result.created() ? HttpStatus.CREATED : HttpStatus.OK;
        return ResponseEntity.status(status).body(result.tuple());
    }

    @DeleteMapping("/owner")
    @PreAuthorize("hasAuthority('SERVICE')")
    public ResponseEntity<Void> deleteOwner(
            @Valid @RequestBody RelationTupleRequest request, Authentication authentication) {
        Jwt jwt = (Jwt) authentication.getPrincipal();
        String serviceId = jwt.getClaimAsString(AccessTokenClaims.CLAIM_CLIENT_ID);
        Set<String> scopes = AccessTokenClaims.extractScopes(jwt);

        log.info(
                "Owner delete requested by service {}: {}:{} owner {}:{}",
                serviceId,
                sanitizeForLog(request.getObjectNamespace()),
                sanitizeForLog(request.getObjectId()),
                sanitizeForLog(request.getSubjectType()),
                sanitizeForLog(request.getSubjectId()));

        ownerRelationService.delete(scopes, request);
        return ResponseEntity.noContent().build();
    }

    // ========== Permission Check Operations ==========

    @PostMapping("/check")
    public ResponseEntity<PermissionCheckDto.Response> checkPermission(
            @Valid @RequestBody PermissionCheckDto.Request request) {
        log.info(
                "Permission check: {}:{} {} {}:{}",
                request.getSubjectType(),
                request.getSubjectId(),
                request.getRelation(),
                request.getObjectNamespace(),
                request.getObjectId());

        boolean allowed = anamericanoService.check(
                request.getSubjectType(),
                request.getSubjectId(),
                request.getRelation(),
                request.getObjectNamespace(),
                request.getObjectId());

        return ResponseEntity.ok(PermissionCheckDto.Response.builder()
                .allowed(allowed)
                .message(allowed ? "Permission granted" : "Permission denied")
                .build());
    }

    // ========== Permission Write/Delete Operations ==========

    @PostMapping("/write")
    public ResponseEntity<RelationTuple> writePermission(
            @Valid @RequestBody RelationTupleRequest request, Authentication authentication) {
        log.info(
                "Writing permission: {}:{} <- {} {}:{}#{}",
                request.getObjectNamespace(),
                request.getObjectId(),
                request.getRelation(),
                request.getSubjectType(),
                request.getSubjectId(),
                request.getSubjectRelation() != null ? request.getSubjectRelation() : "");

        if (!canManagePermission(authentication, request)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, "You don't have permission to write to this object");
        }

        RelationTuple tuple = anamericanoService.write(
                request.getObjectNamespace(),
                request.getObjectId(),
                request.getRelation(),
                request.getSubjectType(),
                request.getSubjectId(),
                request.getSubjectRelation());

        return ResponseEntity.ok(tuple);
    }

    @DeleteMapping("/delete")
    public ResponseEntity<Void> deletePermission(
            @Valid @RequestBody RelationTupleRequest request, Authentication authentication) {
        log.info(
                "Deleting permission: {}:{} <- {} {}:{}",
                request.getObjectNamespace(),
                request.getObjectId(),
                request.getRelation(),
                request.getSubjectType(),
                request.getSubjectId());

        // owner 관계는 사용자 스스로 삭제할 수 없고 서비스 관리자(MASTERCODE)만 삭제할 수 있다.
        if (OWNER_RELATION.equals(request.getRelation()) && !isMasterCode(authentication)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, "Only service administrators can delete owner relations");
        }

        if (!canManagePermission(authentication, request)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, "You don't have permission to delete from this object");
        }

        anamericanoService.delete(
                request.getObjectNamespace(),
                request.getObjectId(),
                request.getRelation(),
                request.getSubjectType(),
                request.getSubjectId());

        return ResponseEntity.ok().build();
    }

    // ========== Permission Query Operations ==========

    @GetMapping("/read/{namespace}/{objectId}")
    public ResponseEntity<List<RelationTuple>> readPermissions(
            @PathVariable String namespace,
            @PathVariable String objectId) {
        validateIdentifier(namespace, "namespace");
        validateObjectId(objectId, "objectId");
        log.info("Reading permissions for {}:{}", sanitizeForLog(namespace), sanitizeForLog(objectId));

        return ResponseEntity.ok(anamericanoService.read(namespace, objectId));
    }

    @GetMapping("/expand/{namespace}/{objectId}/{relation}")
    public ResponseEntity<Set<String>> expandPermissions(
            @PathVariable String namespace,
            @PathVariable String objectId,
            @PathVariable String relation,
            Authentication authentication) {
        validateIdentifier(namespace, "namespace");
        validateObjectId(objectId, "objectId");
        validateIdentifier(relation, "relation");
        log.info(
                "Expanding permissions for {}:{} relation {}",
                sanitizeForLog(namespace),
                sanitizeForLog(objectId),
                sanitizeForLog(relation));

        // OAuth/JWT 사용자는 객체에 대한 관계가 있을 때만 확장할 수 있다.
        if (!canReadPermission(authentication, namespace, objectId)) {
            throw new ResponseStatusException(
                    HttpStatus.FORBIDDEN, "You don't have permission to expand permissions for this object");
        }

        return ResponseEntity.ok(anamericanoService.expand(namespace, objectId, relation));
    }

    @GetMapping("/list/{subjectType}/{subjectId}/{relation}/{namespace}")
    public ResponseEntity<List<String>> listPermissions(
            @PathVariable String subjectType,
            @PathVariable String subjectId,
            @PathVariable String relation,
            @PathVariable String namespace) {
        validateIdentifier(subjectType, "subjectType");
        validateObjectId(subjectId, "subjectId");
        validateIdentifier(relation, "relation");
        validateIdentifier(namespace, "namespace");
        log.info(
                "Listing objects for {}:{} with relation {} in namespace {}",
                sanitizeForLog(subjectType),
                sanitizeForLog(subjectId),
                sanitizeForLog(relation),
                sanitizeForLog(namespace));

        return ResponseEntity.ok(anamericanoService.list(subjectType, subjectId, relation, namespace));
    }

    // ========== Authorization Helper Methods ==========

    /**
     * Consolidated permission check for both write and delete operations.
     * MASTERCODE has full access, OAuth/JWT users must be owners of the object.
     */
    private boolean canManagePermission(Authentication authentication, RelationTupleRequest request) {
        if (isMasterCode(authentication)) {
            return true;
        }

        return resolveUserSubject(authentication)
                .map(subject -> anamericanoService.check(
                        subject.type(), subject.id(), OWNER_RELATION,
                        request.getObjectNamespace(), request.getObjectId()))
                .orElse(false);
    }

    /**
     * Permission check for read operations.
     * MASTERCODE can read anything; users can read if they have any relation to the object.
     */
    private boolean canReadPermission(Authentication authentication, String namespace, String objectId) {
        if (isMasterCode(authentication)) {
            return true;
        }

        return resolveUserSubject(authentication)
                .map(subject -> anamericanoService.read(namespace, objectId).stream()
                        .anyMatch(tuple -> subject.type().equals(tuple.getSubjectType())
                                && subject.id().equals(tuple.getSubjectId())))
                .orElse(false);
    }

    private boolean isMasterCode(Authentication authentication) {
        if (authentication == null) {
            return false;
        }
        return authentication.getAuthorities().stream()
                .map(GrantedAuthority::getAuthority)
                .anyMatch(MASTERCODE_AUTHORITY::equals);
    }

    /**
     * Resolves the Zanzibar subject ("user:<handle>") from the current authentication.
     * Supports both session OAuth logins ({@link OIDCUserPrincipal}) and JWT resource
     * server requests.
     */
    private Optional<Subject> resolveUserSubject(Authentication authentication) {
        if (authentication == null) {
            return Optional.empty();
        }

        Object principal = authentication.getPrincipal();
        if (principal instanceof OIDCUserPrincipal oidcUser) {
            User user = oidcUser.getUser();
            String id = user.getHandle() != null
                    ? user.getHandle()
                    : user.getEmail() != null ? user.getEmail() : String.valueOf(user.getId());
            return Optional.of(new Subject("user", id));
        }

        if (principal instanceof Jwt jwt) {
            if (!AccessTokenClaims.TOKEN_TYPE_USER.equals(jwt.getClaimAsString(AccessTokenClaims.CLAIM_TOKEN_TYPE))) {
                return Optional.empty();
            }
            String handle = jwt.getClaimAsString("user_handle");
            String id = handle != null ? handle : jwt.getSubject();
            if (id != null) {
                return Optional.of(new Subject("user", id));
            }
        }

        return Optional.empty();
    }

    private record Subject(String type, String id) {}

    // ========== Validation Helper Methods ==========

    private static void validateIdentifier(String value, String paramName) {
        if (value == null || !IDENTIFIER_PATTERN.matcher(value).matches()) {
            throw badRequest(paramName + " must be 1-100 characters of letters, digits, '_' or '-'");
        }
    }

    private static void validateObjectId(String value, String paramName) {
        if (value == null || value.isEmpty()) {
            throw badRequest(paramName + " cannot be null or empty");
        }
        if (value.length() > 255) {
            throw badRequest(paramName + " cannot exceed 255 characters");
        }
        if (value.contains("..") || value.contains("/") || value.contains("\\")) {
            throw badRequest(paramName + " contains invalid characters");
        }
    }

    private static ResponseStatusException badRequest(String message) {
        return new ResponseStatusException(HttpStatus.BAD_REQUEST, message);
    }

    /**
     * Sanitizes input for secure logging by removing control characters.
     */
    private static String sanitizeForLog(String input) {
        if (input == null) {
            return "null";
        }
        return input.replaceAll("[\\r\\n\\t]", "_").replaceAll("[\\p{Cntrl}]", "");
    }
}
