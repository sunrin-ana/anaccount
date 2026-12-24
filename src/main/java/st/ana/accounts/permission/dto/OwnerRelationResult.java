package st.ana.accounts.permission.dto;

import st.ana.accounts.permission.model.RelationTuple;

public record OwnerRelationResult(RelationTuple tuple, boolean created) {
}
