package com.accart.auth.repository;

import com.accart.auth.entity.UserSession;
import jakarta.persistence.LockModeType;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Lock;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface UserSessionRepository extends JpaRepository<UserSession, UUID> {
    @EntityGraph(attributePaths = "user")
    Optional<UserSession> findWithUserById(UUID id);

    @Query("select s.user.id from UserSession s where s.tokenHash = :hash")
    Optional<UUID> findOwner(byte[] hash);

    @Lock(LockModeType.PESSIMISTIC_WRITE)
    Optional<UserSession> findLockedByTokenHash(byte[] hash);

    @Modifying
    @Query("update UserSession s set s.revokedAt = :now where s.user.id = :userId and s.revokedAt is null")
    int revokeAll(UUID userId, Instant now);

    @Modifying
    @Query("update UserSession s set s.revokedAt = :now where s.familyId = :familyId and s.revokedAt is null")
    int revokeFamily(UUID familyId, Instant now);
}
