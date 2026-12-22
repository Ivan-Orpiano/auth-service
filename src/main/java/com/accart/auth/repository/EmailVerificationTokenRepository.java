package com.accart.auth.repository;

import com.accart.auth.entity.EmailVerificationToken;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;

import java.time.Instant;
import java.util.Optional;
import java.util.UUID;

public interface EmailVerificationTokenRepository extends JpaRepository<EmailVerificationToken, UUID> {

    boolean existsByUserIdAndNewEmailIsNullAndCreatedAtAfter(UUID userId, Instant since);

    @Query("select t.user.id from EmailVerificationToken t where t.tokenHash = :hash and t.newEmail is null")
    Optional<UUID> findOwner(byte[] hash);

    @Modifying
    @Query("""
            update EmailVerificationToken t set t.consumedAt = :now
            where t.user.id = :userId and t.newEmail is null and t.consumedAt is null
              and t.tokenHash = :hash and t.expiresAt > :now
            """)
    int consume(UUID userId, byte[] hash, Instant now);

    @Modifying
    @Query("""
            update EmailVerificationToken t set t.consumedAt = :now
            where t.user.id = :userId and t.newEmail is null and t.consumedAt is null
            """)
    void invalidateAll(UUID userId, Instant now);
}
