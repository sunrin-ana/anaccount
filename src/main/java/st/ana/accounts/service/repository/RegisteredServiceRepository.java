package st.ana.accounts.service.repository;

import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.stereotype.Repository;
import st.ana.accounts.service.model.RegisteredService;

import java.util.Optional;

@Repository
public interface RegisteredServiceRepository extends JpaRepository<RegisteredService, String> {

    Optional<RegisteredService> findByCredentialHash(String credentialHash);
}
