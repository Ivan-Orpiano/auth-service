package com.accart.auth.repository;

import com.accart.auth.entity.PasswordResetToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface PasswordResetTokenRepository extends JpaRepository<PasswordResetToken, UUID> {

    boolean existsByUserIdAndCreatedAtAfter(UUID userId, Instant since);

    @Query("select t.user.id from PasswordResetToken t where t.tokenHash = :hash")
    Optional<UUID> findOwner(byte[] hash);

    @Modifying
    @Query("""
            update PasswordResetToken t set t.consumedAt = :now
            where t.user.id = :userId and t.consumedAt is null
              and t.tokenHash = :hash and t.expiresAt > :now
            """)
    int consume(UUID userId, byte[] hash, Instant now);

    @Modifying
    @Query("""
            update PasswordResetToken t set t.consumedAt = :now
            where t.user.id = :userId and t.consumedAt is null
            """)
    void invalidateAll(UUID userId, Instant now);
}
