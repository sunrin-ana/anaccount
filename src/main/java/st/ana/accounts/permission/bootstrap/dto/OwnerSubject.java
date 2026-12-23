package st.ana.accounts.permission.bootstrap.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;

public record OwnerSubject(
        @NotBlank(message = "Owner subject type is required")
        @Size(max = 100, message = "Owner subject type cannot exceed 100 characters")
        @Pattern(
                regexp = "^[a-zA-Z0-9_-]+$",
                message = "Owner subject type can only contain alphanumeric characters, hyphens, and underscores")
        String subjectType,

        @NotBlank(message = "Owner subject ID is required")
        @Size(max = 255, message = "Owner subject ID cannot exceed 255 characters")
        @Pattern(
                regexp = "^[a-zA-Z0-9@._:-]+$",
                message = "Owner subject ID contains invalid characters")
        String subjectId) {
}
