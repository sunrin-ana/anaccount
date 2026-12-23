package st.ana.accounts.permission.bootstrap.dto;

public record BootstrapResponse(
        String objectNamespace,
        String objectId,
        String relation,
        String subjectType,
        String subjectId) {
}
