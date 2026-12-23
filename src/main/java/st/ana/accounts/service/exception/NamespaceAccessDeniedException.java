package st.ana.accounts.service.exception;

public class NamespaceAccessDeniedException extends RuntimeException {

    public NamespaceAccessDeniedException(String message) {
        super(message);
    }
}
