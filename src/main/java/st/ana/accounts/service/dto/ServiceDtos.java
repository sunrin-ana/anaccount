package st.ana.accounts.service.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import st.ana.accounts.service.model.RegisteredService;
import st.ana.accounts.service.service.ServiceCredentialService.IssuedService;

import java.time.Instant;
import java.util.Set;

public final class ServiceDtos {

    private ServiceDtos() {
    }

    public record CreateServiceRequest(
            @NotBlank(message = "Service ID is required")
            @Size(max = 100, message = "Service ID cannot exceed 100 characters")
            @Pattern(
                    regexp = "^[a-zA-Z0-9_-]+$",
                    message = "Service ID can only contain alphanumeric characters, hyphens, and underscores")
            String serviceId,

            @NotBlank(message = "Service name is required")
            @Size(max = 200, message = "Service name cannot exceed 200 characters")
            String serviceName,

            @NotNull(message = "Namespaces are required")
            Set<
                    @NotBlank(message = "Namespace cannot be blank")
                    @Size(max = 100, message = "Namespace cannot exceed 100 characters")
                    @Pattern(
                            regexp = "^[a-zA-Z0-9_-]+$",
                            message = "Namespace can only contain alphanumeric characters, hyphens, and underscores")
                    String> namespaces,

            Boolean enabled) {
    }

    public record UpdateServiceRequest(
            @NotBlank(message = "Service name is required")
            @Size(max = 200, message = "Service name cannot exceed 200 characters")
            String serviceName,

            @NotNull(message = "Namespaces are required")
            Set<
                    @NotBlank(message = "Namespace cannot be blank")
                    @Size(max = 100, message = "Namespace cannot exceed 100 characters")
                    @Pattern(
                            regexp = "^[a-zA-Z0-9_-]+$",
                            message = "Namespace can only contain alphanumeric characters, hyphens, and underscores")
                    String> namespaces,

            Boolean enabled) {
    }

    public record ServiceResponse(
            String serviceId,
            String serviceName,
            Set<String> namespaces,
            boolean enabled,
            Instant createdAt) {

        public static ServiceResponse from(RegisteredService service) {
            return new ServiceResponse(
                    service.getServiceId(),
                    service.getServiceName(),
                    Set.copyOf(service.getNamespaces()),
                    service.isEnabled(),
                    service.getCreatedAt());
        }
    }

    public record ServiceCredentialResponse(
            String serviceId,
            String serviceName,
            Set<String> namespaces,
            boolean enabled,
            Instant createdAt,
            String credential) {

        public static ServiceCredentialResponse from(IssuedService issued) {
            RegisteredService service = issued.service();
            return new ServiceCredentialResponse(
                    service.getServiceId(),
                    service.getServiceName(),
                    Set.copyOf(service.getNamespaces()),
                    service.isEnabled(),
                    service.getCreatedAt(),
                    issued.credential());
        }
    }
}
