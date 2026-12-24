package st.ana.accounts.permission.repository;

import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;
import org.springframework.stereotype.Repository;
import st.ana.accounts.permission.model.PermissionLock;

import java.util.Optional;

@Repository
public interface PermissionLockRepository extends JpaRepository<PermissionLock, Long> {

    Optional<PermissionLock> findByObjectNamespaceAndObjectIdAndRelation(
            String objectNamespace, String objectId, String relation);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    @Query(
            "select l from PermissionLock l "
                    + "where l.objectNamespace = :objectNamespace "
                    + "and l.objectId = :objectId "
                    + "and l.relation = :relation")
    Optional<PermissionLock> findByKeyForUpdate(
            @Param("objectNamespace") String objectNamespace,
            @Param("objectId") String objectId,
            @Param("relation") String relation);
}
