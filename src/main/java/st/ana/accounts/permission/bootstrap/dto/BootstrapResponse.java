package st.ana.accounts.permission.bootstrap.dto;

import lombok.AllArgsConstructor;
import lombok.Builder;
import lombok.Data;
import lombok.NoArgsConstructor;

@Data
@Builder
@NoArgsConstructor
@AllArgsConstructor
public class BootstrapResponse {
    private String objectNamespace;
    private String objectId;
    private String relation;
    private String subjectType;
    private String subjectId;
}
