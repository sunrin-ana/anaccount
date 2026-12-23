package st.ana.accounts.permission.bootstrap.repository;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import st.ana.accounts.permission.bootstrap.model.BootstrapLock;

import java.util.Optional;

@Repository
public interface BootstrapLockRepository extends JpaRepository<BootstrapLock, Long> {

    Optional<BootstrapLock> findByObjectNamespaceAndObjectIdAndRelation(
            String objectNamespace, String objectId, String relation);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query(
            "select l from BootstrapLock l "
                    + "where l.objectNamespace = :objectNamespace "
                    + "and l.objectId = :objectId "
                    + "and l.relation = :relation")
    Optional<BootstrapLock> findByKeyForUpdate(
            @Param("objectNamespace") String objectNamespace,
            @Param("objectId") String objectId,
            @Param("relation") String relation);
}
