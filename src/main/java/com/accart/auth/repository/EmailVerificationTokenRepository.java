package com.accart.auth.repository;

import com.accart.auth.entity.EmailVerificationToken;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface EmailVerificationTokenRepository extends JpaRepository<EmailVerificationToken, UUID> {

    @EntityGraph(attributePaths = "user")
    Optional<EmailVerificationToken> findByTokenHash(byte[] tokenHash);

    /** Single-use guarantee: returns 1 only for the one caller that consumes a still-usable token. */
    @Modifying(flushAutomatically = true)
    @Query("""
            update EmailVerificationToken t set t.consumedAt = :now
             where t.id = :id and t.consumedAt is null and t.expiresAt > :now
            """)
    int consumeIfUsable(@Param("id") UUID id, @Param("now") Instant now);

    /** Before issuing a new signup verification token (resend). */
    @Modifying(flushAutomatically = true)
    @Query("""
            update EmailVerificationToken t set t.consumedAt = :now
             where t.user.id = :userId and t.newEmail is null and t.consumedAt is null
            """)
    int invalidatePendingSignupTokens(@Param("userId") UUID userId, @Param("now") Instant now);

    /** Before issuing a new email-change token. */
    @Modifying(flushAutomatically = true)
    @Query("""
            update EmailVerificationToken t set t.consumedAt = :now
             where t.user.id = :userId and t.newEmail is not null and t.consumedAt is null
            """)
    int invalidatePendingEmailChangeTokens(@Param("userId") UUID userId, @Param("now") Instant now);

    /** Throttle "resend verification" requests. */
    long countByUser_IdAndCreatedAtAfter(UUID userId, Instant since);

    @Modifying(flushAutomatically = true)
    @Query("delete from EmailVerificationToken t where t.expiresAt < :cutoff or t.consumedAt < :cutoff")
    int deleteStale(@Param("cutoff") Instant cutoff);
}