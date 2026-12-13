# Auth Service Design Document (Milestone M1)

This document defines the architectural decisions, database schema, entity relationships, indexes, conventions, migration strategy, ownership boundaries, and risk analysis for the ACCART Auth Service (`auth-service`).

---

## 1. Architectural Decisions (D1–D5)

| # | Decision | Proposed Default | Consequence / Trade-off | Recommendation / Action |
|---|---|---|---|---|
| **D1** | Access-token signing | **RS256** (asymmetric). Auth holds private key; other services hold public key. | Other services validate tokens without calling Auth and hold no signing secret. Key rotation requires `kid` and rollout plan. | **Approved as proposed.** Industry best practice for decoupled microservices. |
| **D2** | Token lifetimes | Access token **15 min**, refresh token **7 days**, rotated on every use. | Revoked/logged-out user access token remains valid until expiry (max 15 min). Accepted trade-off for stateless validation. | **Approved as proposed.** |
| **D3** | Refresh-token transport | `HttpOnly; Secure; SameSite=Strict` cookie `accart_rt`, `Path=/api/v1/auth`. Access token in JSON / in-memory. | Requires CORS `allowCredentials` for approved origins. Mitigates XSS extraction of refresh tokens. | **Approved as proposed.** |
| **D4** | User ID type | UUID (stored as `BINARY(16)`). | Unguessable, collision-resistant, compact storage in MySQL compared to VARCHAR(36). | **Approved as proposed.** |
| **D5** | Login throttling | 5 consecutive failures → 15 min lock, tracked in DB (`failed_login_attempts`, `locked_until`). | Works across multiple instances. Returns `429` with `Retry-After`. | **Approved as proposed.** |

---

## 2. Entities and Relationships

The Auth Service manages two primary entities: **`users`** and **`refresh_tokens`**.

### Mermaid ER Diagram
```mermaid
erDiagram
    users {
        binary(16) id PK
        varchar(254) email UK
        varchar(100) password_hash
        varchar(20) status
        int failed_login_attempts
        datetime(6) locked_until
        datetime(6) created_at
        datetime(6) updated_at
    }

    refresh_tokens {
        binary(16) id PK
        binary(16) user_id FK
        binary(16) family_id
        char(64) token_hash UK
        datetime(6) expires_at
        datetime(6) used_at
        datetime(6) revoked_at
        datetime(6) created_at
    }

    users ||--o{ refresh_tokens : "owns"
```

---

## 3. Per-Table Detail

### Table: `users`
Stores user authentication credentials and account lock state.

| Column | MySQL Type | Nullable | Default | Unique / PK | Reason / Description |
|---|---|---|---|---|---|
| `id` | `BINARY(16)` | No | None | PK | Primary key UUID stored as 16-byte binary. |
| `email` | `VARCHAR(254)` | No | None | UK | User email address (RFC 5321 max length 254), normalized (trimmed & lowercase). |
| `password_hash` | `VARCHAR(100)` | No | None | None | BCrypt hash (strength 12 outputs 60 chars; VARCHAR(100) allows safe headroom). |
| `status` | `VARCHAR(20)` | No | `'ACTIVE'` | None | Account status (`ACTIVE`, `DISABLED`). |
| `failed_login_attempts` | `INT` | No | `0` | None | Counter for consecutive failed login attempts used by throttling. |
| `locked_until` | `DATETIME(6)` | Yes | `NULL` | None | Timestamp until which the account is locked due to brute-force protection. |
| `created_at` | `DATETIME(6)` | No | `CURRENT_TIMESTAMP(6)` | None | UTC timestamp when the user registered. |
| `updated_at` | `DATETIME(6)` | No | `CURRENT_TIMESTAMP(6) ON UPDATE CURRENT_TIMESTAMP(6)` | None | UTC timestamp when the user record was last modified. |

### Table: `refresh_tokens`
Stores SHA-256 hashes of issued refresh tokens supporting token rotation, family-based theft detection, and revocation.

| Column | MySQL Type | Nullable | Default | Unique / PK | Reason / Description |
|---|---|---|---|---|---|
| `id` | `BINARY(16)` | No | None | PK | Primary key UUID stored as 16-byte binary. |
| `user_id` | `BINARY(16)` | No | None | FK (`users.id`, ON DELETE CASCADE) | Owner of the refresh token. Cascades deletion if user is deleted. |
| `family_id` | `BINARY(16)` | No | None | Index | Groups tokens issued in the same login/refresh lineage to detect token reuse theft. |
| `token_hash` | `CHAR(64)` | No | None | UK | SHA-256 hash (hex representation = 64 chars) of the issued opaque refresh token. |
| `expires_at` | `DATETIME(6)` | No | None | None | UTC expiration timestamp of the refresh token. |
| `used_at` | `DATETIME(6)` | Yes | `NULL` | None | Timestamp when this token was exchanged (enforces single-use rotation). |
| `revoked_at` | `DATETIME(6)` | Yes | `NULL` | None | Timestamp when this token or family was explicitly revoked (e.g. logout or password change). |
| `created_at` | `DATETIME(6)` | No | `CURRENT_TIMESTAMP(6)` | None | UTC creation timestamp. |

---

## 4. Indexes and Real Query Patterns

| Index Name | Table | Columns | Target Query Pattern |
|---|---|---|---|
| `uk_users_email` | `users` | `(email)` | Fast user lookup during login and registration duplicate check. |
| `uk_refresh_tokens_hash` | `refresh_tokens` | `(token_hash)` | O(1) equivalent lookup of presented refresh token during `/refresh`. |
| `idx_refresh_tokens_user` | `refresh_tokens` | `(user_id)` | Bulk lookup/revocation of all tokens belonging to a user (e.g. password change). |
| `idx_refresh_tokens_family` | `refresh_tokens` | `(family_id)` | Revocation of entire token family upon reuse detection (theft mitigation). |

---

## 5. Conventions

- **Database & Engine:** MySQL 8.0+, InnoDB storage engine.
- **Character Set & Collation:** `utf8mb4` with `utf8mb4_0900_ai_int_ci` (accent-insensitive, case-insensitive collation ensuring case-insensitive email uniqueness).
- **UUID Mapping:** `BINARY(16)` mapped in Hibernate 6 via custom converters or standard UUID-to-binary mapping (e.g. `UUID` entity properties mapped with `@JdbcTypeCode(SqlTypes.BINARY)`).
- **Timestamps:** UTC `DATETIME(6)` with microsecond precision. Configured via `hibernate.jdbc.time_zone=UTC`.
- **CHECK Constraints:** Recommended status check on `users.status IN ('ACTIVE', 'DISABLED')`.

---

## 6. Migration Strategy

- **Tool:** Flyway (`spring-boot-starter-flyway` with `flyway-mysql`).
- **File Naming & Order:**
  - `V1__create_users.sql`
  - `V2__create_refresh_tokens.sql`
- **Clean Environment Rebuild:** `./mvnw clean test` spins up Testcontainers MySQL 8.0, applies all Flyway migrations sequentially on an empty database, and validates against Hibernate `ddl-auto=validate`.
- **Immutability Rule:** Applied Flyway migrations are **never** edited. Fixes or schema adjustments require a new migration file (e.g., `V3__...`).
- **Configuration Properties:**
  - `spring.flyway.enabled=true`
  - `spring.jpa.hibernate.ddl-auto=validate`
  - `spring.jpa.properties.hibernate.jdbc.time_zone=UTC`

---

## 7. Ownership and Boundaries

- **Exclusive Ownership:** The `accart_auth` database is owned solely by the Auth Service.
- **No Cross-Service FKs:** No table, column, or foreign key in `auth-service` refers to tables in Settings, Checkout, or other microservices.
- **JWT Boundary:** Other services receive only the user UUID in the JWT `sub` claim and validate signatures via the Auth Service public key.

---

## 8. Risks, Open Questions & Conclusion

- **Risk:** Clock skew across distributed microservices. *Mitigation:* All database servers and app instances run in UTC.
- **Open Questions:** None. All design decisions D1–D5 and entity schemas are fully aligned with the requirements.
