package com.accart.auth.entity;

import jakarta.persistence.Column;
import jakarta.persistence.Entity;
import jakarta.persistence.FetchType;
import jakarta.persistence.ForeignKey;
import jakarta.persistence.GeneratedValue;
import jakarta.persistence.GenerationType;
import jakarta.persistence.Id;
import jakarta.persistence.Index;
import jakarta.persistence.JoinColumn;
import jakarta.persistence.ManyToOne;
import jakarta.persistence.Table;
import jakarta.persistence.Transient;
import jakarta.persistence.UniqueConstraint;
import lombok.Getter;
import lombok.NoArgsConstructor;
import lombok.Setter;
import org.hibernate.annotations.CreationTimestamp;
import org.hibernate.annotations.JdbcTypeCode;
import org.hibernate.annotations.OnDelete;
import org.hibernate.annotations.OnDeleteAction;
import org.hibernate.type.SqlTypes;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.time.Instant;
import java.util.UUID;

@Entity
@Table(
        name = "user_sessions",
        uniqueConstraints = @UniqueConstraint(name = "uq_sessions_token", columnNames = "token_hash"),
        indexes = {
                @Index(name = "idx_sessions_active", columnList = "user_id, revoked_at, expires_at"),
                @Index(name = "idx_sessions_family", columnList = "family_id")
        }
)
@Getter
@Setter
@NoArgsConstructor
public class UserSession {

    // CHAR(36) in MySQL. Without @JdbcTypeCode, Hibernate 6 maps UUID to BINARY(16).
    @Id
    @GeneratedValue(strategy = GenerationType.UUID)
    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "id", length = 36, nullable = false, updatable = false, columnDefinition = "CHAR(36)")
    private UUID id;

    // Shared by every rotation of the same login.
    @JdbcTypeCode(SqlTypes.CHAR)
    @Column(name = "family_id", length = 36, nullable = false, updatable = false, columnDefinition = "CHAR(36)")
    private UUID familyId;

    @ManyToOne(fetch = FetchType.LAZY, optional = false)
    @JoinColumn(
            name = "user_id",
            nullable = false,
            columnDefinition = "CHAR(36)",
            foreignKey = @ForeignKey(name = "fk_sessions_user")
    )
    @OnDelete(action = OnDeleteAction.CASCADE)
    private User user;

    // Raw SHA-256 digest (32 bytes) of the opaque session token
    @Column(name = "token_hash", nullable = false, length = 32, columnDefinition = "BINARY(32)")
    private byte[] tokenHash;

    @Column(name = "user_agent", columnDefinition = "TEXT")
    private String userAgent;

    // Same format as MySQL INET6_ATON(): 4 bytes for IPv4, 16 bytes for IPv6
    @Column(name = "ip_address", length = 16, columnDefinition = "VARBINARY(16)")
    private byte[] ipAddress;

    @Column(name = "expires_at", nullable = false)
    private Instant expiresAt;

    @Column(name = "revoked_at")
    private Instant revokedAt;

    @CreationTimestamp
    @Column(name = "created_at", nullable = false, updatable = false)
    private Instant createdAt;

    @Transient
    public String getIpAddressText() {
        if (ipAddress == null) {
            return null;
        }
        try {
            return InetAddress.getByAddress(ipAddress).getHostAddress();
        } catch (UnknownHostException e) {
            return null;
        }
    }

    public void setIpAddressText(String ip) {
        if (ip == null || ip.isBlank()) {
            this.ipAddress = null;
            return;
        }
        try {
            this.ipAddress = InetAddress.getByName(ip.trim()).getAddress();
        } catch (UnknownHostException e) {
            throw new IllegalArgumentException("Invalid IP address: " + ip, e);
        }
    }

    public boolean isRevoked() {
        return revokedAt != null;
    }

    public boolean isExpired() {
        return Instant.now().isAfter(expiresAt);
    }

    public boolean isActive() {
        return !isRevoked() && !isExpired();
    }

    public void revoke() {
        if (revokedAt == null) {
            revokedAt = Instant.now();
        }
    }
}
