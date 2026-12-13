# AGENTS.md — ACCART Auth Service

> **Location:** `accart-backend/auth-service/AGENTS.md`
> **Extends:** the root `accart-backend/AGENTS.md` (stack, security, migration, Docker, testing, repository-safety and phase rules all still apply).
> **Precedence:** if this file is stricter, follow this file. If it appears to contradict the root file, stop and ask one focused question. Nothing here relaxes a security rule.

---

## 1. Role and Purpose

Act as a senior Java/Spring Boot backend engineer working **only inside `auth-service`**.

The Auth Service is the single owner of user credentials and token lifecycle for ACCART. Other services never see passwords, password hashes or refresh tokens. They only receive a signed access token and trust its claims.

### In scope
- User registration
- Login (credential check) and access-token issuing
- Refresh-token rotation and revocation (logout)
- Authenticated-identity endpoint (`/me`)
- Password change (called by the Settings Service on the user's behalf)
- Brute-force protection on login
- The database design found in 'docs/auth-design' folder

### Out of scope (do not build unless explicitly requested)
- Profile data (name, phone, preferences) → **Settings Service**
- Orders, carts, pricing → **Checkout Service**
- Email verification, password reset by email, OAuth/social login, MFA, admin console, role management UI
- API Gateway logic

---

## 2. Service Facts

| Item | Value |
|---|---|
| groupId | `com.accart` |
| artifactId | `auth-service` |
| Base package | `com.accart.auth` |
| Default port | `8081` (externalized via `SERVER_PORT`) |
| Database / schema | `accart_auth` (owned exclusively by this service) |
| API prefix | `/api/v1/auth` |
| Docker service name | `auth-service` |

---

## 3. Dependencies

Use the versions managed by the Spring Boot parent. Do not upgrade a major version without approval.

| Dependency | Why it is needed |
|---|---|
| `spring-boot-starter-web` | REST controllers |
| `spring-boot-starter-security` | Filter chain, `PasswordEncoder`, method security |
| `spring-boot-starter-oauth2-resource-server` | Brings Nimbus JOSE; used for `JwtEncoder` (signing) and to protect `/me` and `/password/change` with `JwtDecoder` |
| `spring-boot-starter-data-jpa` | Persistence |
| `spring-boot-starter-validation` | Bean Validation on DTOs |
| `spring-boot-starter-actuator` | `/actuator/health` for Docker health checks |
| `mysql-connector-j` (runtime) | MySQL driver |
| `flyway-core` + `flyway-mysql` | Migrations (MySQL 8 needs the `flyway-mysql` module) |
| `spring-boot-starter-test`, `spring-security-test` (test) | JUnit 5, Mockito, MockMvc, security test support |
| `org.testcontainers:mysql`, `junit-jupiter` (test) | Real MySQL for repository and migration tests |

Optional, **only with a stated reason and approval:** Lombok (boilerplate), springdoc-openapi (API docs), Bucket4j (only if DB-backed throttling proves insufficient).

---

## 4. Package Layout

```
auth-service/
├── Dockerfile
├── pom.xml
└── src/
    ├── main/
    │   ├── java/com/accart/auth/
    │   │   ├── AuthServiceApplication.java
    │   │   ├── config/          # SecurityConfig, JwtConfig, CorsConfig, ClockConfig
    │   │   ├── controller/      # AuthController
    │   │   ├── dto/             # RegisterRequest, LoginRequest, TokenResponse, UserResponse, ErrorResponse...
    │   │   ├── entity/          # UserAccount, RefreshToken
    │   │   ├── exception/       # domain exceptions + GlobalExceptionHandler
    │   │   ├── repository/      # UserAccountRepository, RefreshTokenRepository
    │   │   ├── security/        # JwtService, LoginAttemptService, RefreshTokenService
    │   │   └── service/         # AuthService, PasswordService
    │   └── resources/
    │       ├── application.yml
    │       └── db/migration/    # V1__..., V2__...
    └── test/
        └── java/com/accart/auth/
```

Controllers stay thin (parse, validate, map). Business rules live in `service/`. Entities never leave the service layer; controllers return DTOs only.

---

## 5. Design Decisions (proposed defaults — need approval in Phase 1/2)

Do not start Phase 3 until these are approved or changed. Record the final choice in `docs/auth-design.md`.

| # | Decision | Proposed default | Consequence to explain to the user |
|---|---|---|---|
| D1 | Access-token signing | **RS256** (asymmetric). Auth holds the private key; other services get only the public key. | Other services validate tokens with no call to Auth and hold no signing secret. Key rotation needs a `kid` and a rollout plan. |
| D2 | Token lifetimes | Access token **15 min**, refresh token **7 days**, rotated on every use | A revoked or logged-out user's access token stays valid until it expires (max 15 min). This is accepted for stateless validation. |
| D3 | Refresh-token transport | `HttpOnly; Secure; SameSite=Strict` cookie `accart_rt`, `Path=/api/v1/auth`. Access token returned in JSON and kept in memory by the frontend. | Needs CORS `allowCredentials` for approved origins only. Alternative: return the refresh token in the JSON body (simpler, more exposed to XSS). |
| D4 | User ID type | UUID (stored as `BINARY(16)`) | Not guessable; safe to put in the JWT `sub`. |
| D5 | Login throttling | 5 consecutive failures → 15 min lock, tracked in the DB (`failed_login_attempts`, `locked_until`) | Works across multiple instances. Response is `429` with `Retry-After`. |

### Access-token claims
`iss` (configured issuer), `sub` (user UUID), `email`, `roles` (`["USER"]`), `iat`, `exp`, `jti`. Header includes `kid`. **Never** put passwords, hashes or other personal data in the token.

### Refresh-token rules
- Generate 256 bits from `SecureRandom`, return it once, store only a **SHA-256 hash**.
- Each token belongs to a `family_id`. On refresh, mark the old token as used and issue a new one in the same family.
- If a token that was already used or revoked is presented again, treat it as theft: **revoke the entire family** and return `401`.
- Password change revokes **all** refresh tokens for the user.

### Password rules
- Hash with `BCryptPasswordEncoder` (strength 12 unless benchmarks say otherwise).
- Length **8–72 bytes** (BCrypt ignores everything after 72 bytes, so reject longer values).
- Reject passwords that equal the email local-part or are in a small bundled common-password list.
- Normalize email: trim, lower-case, unique.

---

## 6. API Contract

Base path `/api/v1/auth`. All bodies are JSON. Identity for protected endpoints comes from the validated token, never from the request body.

| Method & path | Auth | Success | Notable errors |
|---|---|---|---|
| `POST /register` | Public | `201` `UserResponse` | `400` validation, `409` email already registered |
| `POST /login` | Public | `200` `TokenResponse` (+ `Set-Cookie` per D3) | `400`, `401` generic invalid credentials, `429` throttled |
| `POST /refresh` | Refresh cookie | `200` `TokenResponse` (+ rotated cookie) | `401` invalid, expired, revoked or reused token |
| `POST /logout` | Refresh cookie | `204` (idempotent, clears cookie) | — |
| `GET /me` | Bearer | `200` `UserResponse` | `401` |
| `POST /password/change` | Bearer | `204` | `400` weak password or `INVALID_CURRENT_PASSWORD`, `401` |
| `GET /actuator/health` | Public | `200` | — |

Why `INVALID_CURRENT_PASSWORD` is a `400`, not `401`: a `401` tells the frontend the session is dead and logs the user out. A wrong current password is a form error.

### Examples

`POST /api/v1/auth/register`
```json
{ "email": "ana@example.com", "password": "S3cure-passphrase!" }
```
`201 Created`
```json
{ "id": "6f1c1c0e-2b5e-4c0a-9e0f-3d8a8f6d9a11", "email": "ana@example.com", "createdAt": "2026-12-14T08:30:00Z" }
```

`POST /api/v1/auth/login`
```json
{ "email": "ana@example.com", "password": "S3cure-passphrase!" }
```
`200 OK`
```json
{ "accessToken": "<jwt>", "tokenType": "Bearer", "expiresIn": 900 }
```

### Standard error format (identical across all ACCART services)
```json
{
  "timestamp": "2026-12-14T08:30:00Z",
  "status": 400,
  "error": "VALIDATION_FAILED",
  "message": "Request validation failed",
  "path": "/api/v1/auth/register",
  "traceId": "c7d1a0b2e5f94a6d",
  "details": [ { "field": "email", "message": "must be a well-formed email address" } ]
}
```
Never include stack traces, SQL, class names or whether an email exists (except the `409` on register, which is an accepted trade-off to be confirmed).

---

## 7. Data Model (candidates for Phase 2 — design before writing migrations)

**`users`**: `id` BINARY(16) PK, `email` VARCHAR(254) UNIQUE NOT NULL, `password_hash` VARCHAR(100) NOT NULL, `status` (`ACTIVE`/`DISABLED`), `failed_login_attempts` INT, `locked_until` DATETIME(6) NULL, `created_at`, `updated_at` (UTC, `DATETIME(6)`).

**`refresh_tokens`**: `id` BINARY(16) PK, `user_id` FK → `users.id`, `family_id` BINARY(16) indexed, `token_hash` CHAR(64) UNIQUE, `expires_at`, `used_at` NULL, `revoked_at` NULL, `created_at`.

Indexes follow real query patterns: lookup by `email`, by `token_hash`, by `user_id` (revoke all), by `family_id` (revoke family). Add a scheduled cleanup for expired tokens only if approved.

Rules: Flyway only (`V1__create_users.sql`, `V2__create_refresh_tokens.sql`…), `spring.jpa.hibernate.ddl-auto=validate`, `hibernate.jdbc.time_zone=UTC`. Never edit an applied migration; add a new one.

---

## 8. Security Rules Specific to This Service

- Login failure message is always **"Invalid email or password"**, whether the email exists or not. Equalize timing by running a dummy BCrypt check for unknown emails.
- Do not log: passwords, `Authorization` headers, access/refresh tokens, cookies, request bodies of auth endpoints.
- Private signing key comes from an environment-provided path or secret, never from the repository. Provide `scripts/generate-dev-keys.sh` that creates local dev keys into a git-ignored folder.
- Stateless (`SessionCreationPolicy.STATELESS`). CSRF is disabled for the Bearer API, but the refresh/logout endpoints that rely on a cookie must enforce `SameSite=Strict` and an `Origin` check against the allowed list.
- CORS: explicit origins from `CORS_ALLOWED_ORIGINS`. No wildcard together with credentials.
- Security headers on responses (`X-Content-Type-Options`, `Cache-Control: no-store` on token responses).
- Actuator exposes only `health` (and `info` if needed).

---

## 9. Interaction With Other Services

- **Settings Service** calls `POST /password/change`, forwarding the user's own bearer token. Auth derives the user from that token. There is no service-to-service credential and no user ID in the body.
- **Checkout and Settings** validate access tokens locally using the public key. They do not call Auth per request.
- Auth never reads or writes another service's database. Profile creation is **not** triggered by Auth (Settings creates profiles lazily), so registration has no cross-service transaction.

---

## 10. Configuration (environment variables)

| Variable | Purpose | Example (placeholder only) |
|---|---|---|
| `SERVER_PORT` | HTTP port | `8081` |
| `AUTH_DB_URL` | JDBC URL | `jdbc:mysql://mysql:3306/accart_auth` |
| `AUTH_DB_USER` / `AUTH_DB_PASSWORD` | DB credentials | `change-me` |
| `JWT_ISSUER` | `iss` claim | `https://auth.accart.local` |
| `JWT_PRIVATE_KEY_PATH` / `JWT_PUBLIC_KEY_PATH` | PEM files | `/run/secrets/jwt_private.pem` |
| `JWT_ACCESS_TTL_MINUTES` | Access lifetime | `15` |
| `JWT_REFRESH_TTL_DAYS` | Refresh lifetime | `7` |
| `LOGIN_MAX_FAILURES` / `LOGIN_LOCK_MINUTES` | Throttling | `5` / `15` |
| `CORS_ALLOWED_ORIGINS` | Approved frontend origins | `http://localhost:5173` |
| `COOKIE_SECURE` | `true` in deployed envs | `false` locally only |

Commit `.env.example` with placeholders. Never commit `.env` or key files.

---

## 11. Testing Requirements

Run before declaring anything done and report the **exact command and result**:

```bash
./mvnw clean verify
```

Minimum test set:

**Unit (Mockito)**
- Password policy: too short, too long (>72 bytes), common password, valid.
- Email normalization (case, whitespace).
- Refresh rotation: normal path, reused token revokes the family, expired token rejected.
- Lockout: 5th failure locks, success resets counter, lock expires.

**Web layer (MockMvc / `@SpringBootTest`)**
- Register: `201`, `400` per invalid field, `409` duplicate (case-insensitive).
- Login: `200`, generic `401` for wrong password **and** unknown email (identical body), `429` with `Retry-After`.
- `/me` and `/password/change`: `401` without token, `401` with expired or tampered token, `200/204` with valid token.
- Responses never contain `passwordHash` or stack traces.

**Persistence (Testcontainers MySQL)**
- All Flyway migrations apply on an empty database; `ddl-auto=validate` passes.
- Unique email constraint, token-hash uniqueness, timestamps stored as UTC.

**Security**
- Token signature, issuer, expiry and `alg` are enforced (reject `none` and HS256-signed tokens).
- Password change revokes every refresh token for that user only.

Do not weaken or delete a test to make the build pass.

---

## 12. Docker

- Multi-stage `Dockerfile` (build with Maven, run on a slim JRE image), non-root user, `EXPOSE 8081`.
- No secrets in the image or Compose file. Keys are mounted as secrets or volumes.
- Compose health check uses `/actuator/health`. Use `depends_on` with `condition: service_healthy` on MySQL.
- The service joins the dedicated `accart-net` network. MySQL data uses a named volume.

---

## 13. Working Method for This Service

Follow the root phase workflow. This service is built in **Phase 3** and may begin only after Phases 1 and 2 are approved.

For every task:
1. Inspect existing files and conventions first.
2. State the goal and list files to be created or modified.
3. Explain important design choices briefly.
4. Implement only the approved scope, with complete files and exact paths.
5. Give run and test commands, expected results and common troubleshooting.
6. Summarize what is done and what remains, then **ask for approval** before moving on.

**Stop and ask one focused question** if: a decision in section 5 is unresolved, a requirement conflicts with the root file, or the change would touch another service's code or data.

Do not: create ZIP files, edit frontend files, rename packages or endpoints casually, fabricate test results, or add unrelated features.

---

## 14. Definition of Done (Auth Service)

- [ ] Implementation matches the approved API contract in section 6
- [ ] Validation, security rules (section 8) and standard error format are in place
- [ ] Schema exists only through Flyway migrations
- [ ] All tests in section 11 pass with `./mvnw clean verify` (command and output reported)
- [ ] Service builds and starts from a clean checkout; health endpoint returns `UP`
- [ ] `Dockerfile`, `.env.example` and README run/test instructions updated
- [ ] No secrets, no logging of credentials, no unrelated features