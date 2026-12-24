package st.ana.accounts.permission.dto;

import jakarta.validation.constraints.NotBlank;
import jakarta.validation.constraints.Pattern;
import jakarta.validation.constraints.Size;
import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class RelationTupleRequest {
    @NotBlank(message = "Object namespace is required")
    @Size(max = 100, message = "Object namespace cannot exceed 100 characters")
    @Pattern(
            regexp = "^[a-zA-Z0-9_-]+$",
            message = "Object namespace can only contain alphanumeric characters, hyphens, and underscores")
    private String objectNamespace;

    @NotBlank(message = "Object ID is required")
    @Size(max = 255, message = "Object ID cannot exceed 255 characters")
    private String objectId;

    // Owner 전용 API에서는 생략 가능하며, 일반 API에서는 서비스 계층에서 필수 검증한다.
    @Size(max = 100, message = "Relation cannot exceed 100 characters")
    @Pattern(
            regexp = "^[a-zA-Z0-9_-]+$",
            message = "Relation can only contain alphanumeric characters, hyphens, and underscores")
    private String relation;

    @NotBlank(message = "Subject type is required")
    @Size(max = 100, message = "Subject type cannot exceed 100 characters")
    @Pattern(
            regexp = "^[a-zA-Z0-9_-]+$",
            message = "Subject type can only contain alphanumeric characters, hyphens, and underscores")
    private String subjectType;

    @NotBlank(message = "Subject ID is required")
    @Size(max = 255, message = "Subject ID cannot exceed 255 characters")
    private String subjectId;

    @Size(max = 100, message = "Subject relation cannot exceed 100 characters")
    @Pattern(
            regexp = "^[a-zA-Z0-9_-]*$",
            message = "Subject relation can only contain alphanumeric characters, hyphens, and underscores")
    private String subjectRelation;
}
