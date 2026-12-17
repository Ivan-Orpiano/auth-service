package com.accart.auth.repository;

import com.accart.auth.entity.UserSession;
import org.springframework.data.jpa.repository.EntityGraph;
import org.springframework.data.jpa.repository.JpaRepository;
import org.springframework.data.jpa.repository.Modifying;
import org.springframework.data.jpa.repository.Query;
import org.springframework.data.repository.query.Param;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.UUID;

public interface UserSessionRepository extends JpaRepository<UserSession, UUID> {

    @EntityGraph(attributePaths = "user")
    Optional<UserSession> findByTokenHash(byte[] tokenHash);

    @Query("""
            select s from UserSession s
             where s.user.id = :userId
               and s.revokedAt is null
               and s.expiresAt > :now
             order by s.createdAt desc
            """)
    List<UserSession> findActiveByUserId(@Param("userId") UUID userId, @Param("now") Instant now);

    /** Refresh rotation: returns 1 only for the single caller that revokes a still-active session. */
    @Modifying(flushAutomatically = true)
    @Query("""
            update UserSession s set s.revokedAt = :now
             where s.id = :id and s.revokedAt is null and s.expiresAt > :now
            """)
    int revokeIfActive(@Param("id") UUID id, @Param("now") Instant now);

    /** Revoke one session only if it belongs to the user (prevents revoking someone else's session). */
    @Modifying(flushAutomatically = true)
    @Query("""
            update UserSession s set s.revokedAt = :now
             where s.id = :id and s.user.id = :userId and s.revokedAt is null
            """)
    int revokeOwnedSession(@Param("id") UUID id, @Param("userId") UUID userId, @Param("now") Instant now);

    /** Logout everywhere, and token-reuse response. */
    @Modifying(flushAutomatically = true)
    @Query("""
            update UserSession s set s.revokedAt = :now
             where s.user.id = :userId and s.revokedAt is null
            """)
    int revokeAllByUserId(@Param("userId") UUID userId, @Param("now") Instant now);

    /** After a password change: keep the current device signed in, drop the rest. */
    @Modifying(flushAutomatically = true)
    @Query("""
            update UserSession s set s.revokedAt = :now
             where s.user.id = :userId and s.id <> :keepSessionId and s.revokedAt is null
            """)
    int revokeAllByUserIdExcept(@Param("userId") UUID userId,
                                @Param("keepSessionId") UUID keepSessionId,
                                @Param("now") Instant now);

    /** For a scheduled cleanup job; the cutoff keeps recent history for auditing. */
    @Modifying(flushAutomatically = true)
    @Query("delete from UserSession s where s.expiresAt < :cutoff or s.revokedAt < :cutoff")
    int deleteStale(@Param("cutoff") Instant cutoff);


    /** Check the seesion still active **/
    @Query("""
        select count(s) > 0 from UserSession s
         where s.id = :id and s.user.id = :userId
           and s.revokedAt is null and s.expiresAt > :now
        """)
    boolean existsActive(@Param("id") UUID id, @Param("userId") UUID userId, @Param("now") Instant now);

}