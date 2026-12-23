package st.ana.accounts.permission.bootstrap.dto;

import jakarta.validation.Valid;
import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.NotNull;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record BootstrapRequest(
        @NotBlank(message = "Object namespace is required")
        @Size(max = 100, message = "Object namespace cannot exceed 100 characters")
        @Pattern(
                regexp = "^[a-zA-Z0-9_-]+$",
                message = "Object namespace can only contain alphanumeric characters, hyphens, and underscores")
        String objectNamespace,

        @NotBlank(message = "Object ID is required")
        @Size(max = 255, message = "Object ID cannot exceed 255 characters")
        @Pattern(
                regexp = "^[a-zA-Z0-9@._:-]+$",
                message = "Object ID contains invalid characters")
        String objectId,

        @NotNull(message = "Owner is required")
        @Valid
        OwnerSubject owner) {
}
