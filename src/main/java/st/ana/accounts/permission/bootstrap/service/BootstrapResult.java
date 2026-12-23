package st.ana.accounts.permission.bootstrap.service;

import st.ana.accounts.permission.model.RelationTuple;

public record BootstrapResult(RelationTuple tuple, boolean created) {
}
