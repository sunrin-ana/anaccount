package st.ana.accounts.service.controller;

import jakarta.validation.Valid;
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
import st.ana.accounts.service.dto.ServiceDtos.CreateServiceRequest;
import st.ana.accounts.service.dto.ServiceDtos.ServiceCredentialResponse;
import st.ana.accounts.service.dto.ServiceDtos.ServiceResponse;
import st.ana.accounts.service.dto.ServiceDtos.UpdateServiceRequest;
import st.ana.accounts.service.service.ServiceCredentialService;

import java.util.List;

/**
 * 서비스 등록/회전/비활성화를 위한 MASTERCODE 전용 관리 API.
 *
 * <p>Credential 원문은 생성/회전 응답에서만 한 번 노출되고 DB에는 해시만 저장된다.
 */
@RestController
@RequestMapping("/api/mgnt/anamericano/services")
@PreAuthorize("hasAuthority('MASTERCODE')")
@RequiredArgsConstructor
public class ServiceManagementController {

    private final ServiceCredentialService credentialService;

    @GetMapping
    public List<ServiceResponse> listServices() {
        return credentialService.listServices().stream()
                .map(ServiceResponse::from)
                .toList();
    }

    @GetMapping("/{serviceId}")
    public ServiceResponse getService(@PathVariable String serviceId) {
        try {
            return ServiceResponse.from(credentialService.getService(serviceId));
        } catch (IllegalArgumentException e) {
            throw notFound(e);
        }
    }

    @PostMapping
    public ResponseEntity<ServiceCredentialResponse> registerService(
            @Valid @RequestBody CreateServiceRequest request) {
        try {
            boolean enabled = request.enabled() == null || request.enabled();
            ServiceCredentialService.IssuedService issued = credentialService.registerService(
                    request.serviceId(),
                    request.serviceName(),
                    request.namespaces(),
                    enabled);
            return ResponseEntity.status(HttpStatus.CREATED).body(ServiceCredentialResponse.from(issued));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage(), e);
        }
    }

    @PutMapping("/{serviceId}")
    public ServiceResponse updateService(
            @PathVariable String serviceId,
            @Valid @RequestBody UpdateServiceRequest request) {
        try {
            credentialService.getService(serviceId);
        } catch (IllegalArgumentException e) {
            throw notFound(e);
        }
        try {
            return ServiceResponse.from(credentialService.updateService(
                    serviceId,
                    request.serviceName(),
                    request.namespaces(),
                    request.enabled()));
        } catch (IllegalArgumentException e) {
            throw new ResponseStatusException(HttpStatus.BAD_REQUEST, e.getMessage(), e);
        }
    }

    @PostMapping("/{serviceId}/rotate-credential")
    public ServiceCredentialResponse rotateCredential(@PathVariable String serviceId) {
        try {
            return ServiceCredentialResponse.from(credentialService.rotateCredential(serviceId));
        } catch (IllegalArgumentException e) {
            throw notFound(e);
        }
    }

    @DeleteMapping("/{serviceId}")
    @ResponseStatus(HttpStatus.NO_CONTENT)
    public void deleteService(@PathVariable String serviceId) {
        try {
            credentialService.deleteService(serviceId);
        } catch (IllegalArgumentException e) {
            throw notFound(e);
        }
    }

    private static ResponseStatusException notFound(IllegalArgumentException e) {
        return new ResponseStatusException(HttpStatus.NOT_FOUND, e.getMessage(), e);
    }
}
