package st.ana.accounts.oauth.server.controller;

import com.fasterxml.jackson.core.JsonProcessingException;
import com.fasterxml.jackson.core.type.TypeReference;
import com.fasterxml.jackson.databind.ObjectMapper;
import lombok.RequiredArgsConstructor;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.security.access.prepost.PreAuthorize;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.RequestMapping;
import org.springframework.web.bind.annotation.ResponseStatus;
import org.springframework.web.bind.annotation.RestController;
import org.springframework.web.server.ResponseStatusException;
import st.ana.accounts.oauth.server.dto.OAuthRequests;
import st.ana.accounts.oauth.server.dto.OAuthResponses;
import st.ana.accounts.oauth.server.model.OAuthClient;
import st.ana.accounts.oauth.server.repository.OAuthClientRepository;
import st.ana.accounts.oauth.server.service.OAuthClientService;

import java.util.List;
import java.util.Map;
import java.util.Set;

@RestController
@RequestMapping("/api/mgnt/oauth/clients")
@PreAuthorize("hasAuthority('MASTERCODE')")
@RequiredArgsConstructor
public class OAuthManagementController {

    private final OAuthClientRepository clientRepository;
    private final OAuthClientService clientService;
    private final ObjectMapper objectMapper;

    @GetMapping
    public List<OAuthResponses.OAuthClientResponse> getClients() {
        return clientRepository.findAll()
                .stream()
                .map(client -> toResponse(client, false))
                .toList();
    }

    @GetMapping("/{id}")
    public OAuthResponses.OAuthClientResponse getClient(@PathVariable String id) {
        return clientRepository.findById(id)
                .map(client -> toResponse(client, false))
                .orElseThrow(() -> new ResponseStatusException(HttpStatus.NOT_FOUND));
    }

    @PostMapping
    public ResponseEntity<OAuthResponses.OAuthClientResponse> createClient(
            @RequestBody OAuthRequests.CreateClientRequest request) {
        String id = clientService.generateClientId();
        OAuthClient saved = clientService.upsertClient(id, buildFromCreate(id, request));
        return ResponseEntity.status(HttpStatus.CREATED).body(toResponse(saved, true));
    }

    @PutMapping("/{id}")
    public OAuthResponses.OAuthClientResponse updateClient(
            @PathVariable String id, @RequestBody OAuthRequests.UpdateClientRequest request) {
        try {
            OAuthClient saved = clientService.updateClient(id, buildFromUpdate(request));
            return toResponse(saved, false);
        } catch (IllegalArgumentException e) {
            throw notFound(e);
        }
    }

    @DeleteMapping("/{id}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteClient(@PathVariable String id) {
        try {
            clientService.deleteClient(id);
        } catch (IllegalArgumentException e) {
            throw notFound(e);
        }
    }

    @PostMapping("/{id}/rotate-secret")
    public OAuthResponses.OAuthClientResponse rotateSecret(@PathVariable String id) {
        try {
            return toResponse(clientService.rotateSecret(id), true);
        } catch (IllegalArgumentException e) {
            throw notFound(e);
        }
    }

    private static ResponseStatusException notFound(IllegalArgumentException e) {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage(), e);
    }

    private OAuthClient buildFromCreate(String id, OAuthRequests.CreateClientRequest request) {
        return baseBuilder(
                request.name(),
                request.scopes(),
                request.redirectUris(),
                request.postLogoutRedirectUris(),
                request.authenticationMethods(),
                request.authorizationGrantTypes(),
                request.allowedRoles(),
                request.amsRefer(),
                request.clientSettings(),
                request.tokenSettings())
                .id(id)
                .build();
    }

    private OAuthClient buildFromUpdate(OAuthRequests.UpdateClientRequest request) {
        return baseBuilder(
                request.name(),
                request.scopes(),
                request.redirectUris(),
                request.postLogoutRedirectUris(),
                request.authenticationMethods(),
                request.authorizationGrantTypes(),
                request.allowedRoles(),
                request.amsRefer(),
                request.clientSettings(),
                request.tokenSettings())
                .build();
    }

    private OAuthClient.OAuthClientBuilder baseBuilder(
            String name,
            Set<String> scopes,
            Set<String> redirectUris,
            Set<String> postLogoutRedirectUris,
            Set<String> authenticationMethods,
            Set<String> authorizationGrantTypes,
            Set<String> allowedRoles,
            String amsRefer,
            Map<String, Object> clientSettings,
            Map<String, Object> tokenSettings) {
        return OAuthClient.builder()
                .name(name)
                .scopes(scopes)
                .redirectUris(redirectUris)
                .postLogoutRedirectUris(postLogoutRedirectUris)
                .authenticationMethods(authenticationMethods)
                .authorizationGrantTypes(authorizationGrantTypes)
                .allowedRoles(allowedRoles)
                .amsRefer(amsRefer)
                .clientSettings(toJson(clientSettings))
                .tokenSettings(toJson(tokenSettings));
    }

    private String toJson(Map<String, Object> settings) {
        try {
            return objectMapper.writeValueAsString(settings != null ? settings : Map.of());
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to serialize OAuth client settings", e);
        }
    }

    private Map<String, Object> fromJson(String json) {
        if (json == null || json.isBlank()) {
            return Map.of();
        }
        try {
            return objectMapper.readValue(json, new TypeReference<Map<String, Object>>() {});
        } catch (JsonProcessingException e) {
            throw new IllegalStateException("Failed to deserialize OAuth client settings", e);
        }
    }

    private OAuthResponses.OAuthClientResponse toResponse(OAuthClient client, boolean includeSecret) {
        return new OAuthResponses.OAuthClientResponse(
                client.getId(),
                client.getName(),
                includeSecret ? client.getSecret() : null,
                client.getScopes(),
                client.getRedirectUris(),
                client.getPostLogoutRedirectUris(),
                client.getAuthenticationMethods(),
                client.getAuthorizationGrantTypes(),
                client.getAllowedRoles(),
                client.getAmsRefer(),
                fromJson(client.getClientSettings()),
                fromJson(client.getTokenSettings()));
    }
}
