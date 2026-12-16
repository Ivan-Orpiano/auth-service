package com.accart.auth.repository;

import com.accart.auth.entity.PasswordResetToken;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface PasswordResetTokenRepository extends JpaRepository<PasswordResetToken, UUID> {

    @EntityGraph(attributePaths = "user")
    Optional<PasswordResetToken> findByTokenHash(byte[] tokenHash);

    @Modifying(flushAutomatically = true)
    @Query("""
            update PasswordResetToken t set t.consumedAt = :now
             where t.id = :id and t.consumedAt is null and t.expiresAt > :now
            """)
    int consumeIfUsable(@Param("id") UUID id, @Param("now") Instant now);

    /** Only the newest reset link should work: call before issuing a new one, and after a successful reset. */
    @Modifying(flushAutomatically = true)
    @Query("""
            update PasswordResetToken t set t.consumedAt = :now
             where t.user.id = :userId and t.consumedAt is null
            """)
    int invalidatePendingTokens(@Param("userId") UUID userId, @Param("now") Instant now);

    /** Throttle "forgot password" requests. */
    long countByUser_IdAndCreatedAtAfter(UUID userId, Instant since);

    @Modifying(flushAutomatically = true)
    @Query("delete from PasswordResetToken t where t.expiresAt < :cutoff or t.consumedAt < :cutoff")
    int deleteStale(@Param("cutoff") Instant cutoff);
}