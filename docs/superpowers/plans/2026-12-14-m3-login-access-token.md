# M3 Login + Access Token Implementation Plan — **BLOCKED: prerequisites missing**

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development (recommended) or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.
>
> **STATUS: DO NOT EXECUTE.** Per the M3 task's own Prerequisites clause ("If anything is missing or the build is red, report exactly what and stop"), this plan is written but parked. It documents what was found and what M3 would need once M0–M2 actually exist.

**Goal:** (Parked) RS256 dev keys, `JwtService`, `POST /api/v1/auth/login` with generic 401, DB-backed login lockout — for ACCART `auth-service`.

**Architecture:** Nimbus `JwtEncoder` behind a small `JwtService`; lockout as an atomic conditional `UPDATE` on `users` plus a `Clock`-driven check; all behavior under the existing `GlobalExceptionHandler` error contract.

**Tech Stack:** Spring Boot 4.2.0 (this pom actually uses the new modular starters, e.g. `spring-boot-starter-webmvc`), `spring-boot-starter-oauth2-resource-server` (to add), Flyway + MySQL 8, Testcontainers.

**Spec:** the M3 task brief (pasted instructions) + `auth-service/CLAUDE.md` §5/6/8/10/11 + `docs/auth-design.md`

## Global Constraints

- Access token: RS256, claims exactly `iss`, `sub`, `email`, `roles=["USER"]`, `iat`, `exp`, `jti`; header has `kid`.
- 401 body identical for wrong password / unknown email / disabled account: error `INVALID_CREDENTIALS`, message exactly `Invalid email or password`.
- Lockout: 5 failures → 15 min; failure #5 also locks; attempt #6 → `429 TOO_MANY_ATTEMPTS` + `Retry-After` (remaining seconds, ≥1).
- Never log passwords, hashes, tokens, Authorization headers, request bodies, or emails.
- Keys live in `auth-service/keys/` (git-ignored); fail fast at startup with messages containing no key material.
- No schema change without asking; never edit an applied migration.

## Review Focus

- Timing equality of the unknown-email path (dummy-hash BCrypt match — verified by Mockito interaction test, never by timing asserts).
- Concurrency on the failure counter (parallel 401s must not lose increments — atomic UPDATE, not read-modify-write).
- `Retry-After` must be ≥1 even when the lock is about to expire.
- Clock skews: every lock/expire comparison goes through the injected `Clock` bean, never `Instant.now()` directly.
- Register stays public and unchanged after security config grows.

---

## Why this plan is parked — verification record (2026-12-14)

The task says M3 may start only if M0/M1/M2 are complete and `./mvnw clean verify` passes. I inspected the repo and ran the build. Findings, each verified with a command:

| Prerequisite | Required | Found | Evidence |
|---|---|---|---|
| M1 migrations | `V1__create_users.sql` (+ `failed_login_attempts`, `locked_until`), `V2` | **Missing** — no `db/migration` directory at all | `Glob src/main/resources/**` → only `application.properties`; `git ls-files` → 13 files |
| M1 design doc updates | `docs/auth-design.md` with approved M1 decisions | Present but M1-era only (D1–D5 table, schema) | read `docs/auth-design.md` |
| M2 `UserAccount` entity + repository | `entity/UserAccount.java`, `repository/UserAccountRepository.java` | **Missing** — only `AuthServiceApplication.java` exists | `Glob src/**/*.java` → 2 files |
| M2 `PasswordEncoder` bean, `SecurityConfig` | BCrypt bean, public register | **Missing** — no config package; log shows Spring's generated in-memory password | verify log line: "Using generated security password" |
| M2 `POST /register` + `GlobalExceptionHandler` | standard error format | **Missing** — no controller/dto/exception packages | `Glob src/**/*.java` |
| Build green | `./mvnw clean verify` passes | Technically green but vacuous: **1 test (`contextLoads`), exit 0**; no Flyway, no Testcontainers in build | ran `./mvnw clean verify` → exit 0; surefire: `Tests run: 1, Failures: 0` |
| Testcontainers MySQL | present as test dep | **Missing** from pom | read `pom.xml` |
| `.env.example` | placeholders committed | **Missing** (a real `.env` exists, correctly git-ignored) | `git ls-files`, `.gitignore` |
| Docker daemon (needed by Testcontainers in M3's tests) | running | **Not running** | `docker info` → "cannot find the file specified" |

Cross-checks I also ran: `git fetch origin` → local `main` == `origin/main` (no unpulled M2); no stashes, no other branches; the parent-folder `auth-service.zip` contains only the same empty scaffold; sibling projects `project-auth/` and `log-auth/` are unrelated personal experiments with different package names (`com.personal.project_auth`, `com.logauth.log_auth`) — nothing to import as-is.

Also noted: `auth-service/CLAUDE.md` says it extends a root `accart-backend/AGENTS.md`, but no such file exists in this monorepo — worth knowing, not blocking.

**Conclusion:** M0–M2 were never implemented in this repository. The only reachable history is `initial commit → hide secrets → database design (doc) → docker config → agent command`. M3 cannot start. This is a STOP, not a plan to execute.

## If M2 is restored, what M3 still needs decided (Step A answers, kept for when we resume)

1. **Files M3 would create/modify:** `scripts/generate-dev-keys.sh` + `.ps1`, `config/JwtKeyProperties.java` (`@ConfigurationProperties`), `security/JwtService.java`, `security/LoginAttemptService.java` (or folded into `AuthService`), `controller/AuthController.java` (login), `dto/LoginRequest.java` + `dto/TokenResponse.java`, `exception/InvalidCredentialsException.java` + `TooManyAttemptsException.java` (+ handler entries), `config/SecurityConfig.java` (permit `/login`), `config/ClockConfig.java`, `application.yml` (migrate from `.properties`), `.env.example`, `.gitignore` (`keys/`, `*.pem`), `README.md`, `docs/auth-design.md`, tests under `src/test/...` (unit: JwtService, lockout, key-loading; web+persistence: login contract, 429/Retry-After, concurrency, register-still-public).
2. **Dependency:** add `spring-boot-starter-oauth2-resource-server` for Nimbus `JwtEncoder`. Register's publicity is unchanged — it's a permitAll in the security chain, and M3 adds no `JwtDecoder`-gated endpoints.
3. **Recommendations when we resume:** the pom is on Spring Boot 4.2.0's modular starters; the resource-server starter name/coordinates must be checked against Boot 4 (and CLAUDE.md's stack list is written for Boot 2/3 starter names — flag, don't silently mix). `application.properties` → `application.yml` migration should happen in the M2-restore step, not inside M3. The missing `.env.example` belongs to M0 and must land first.
4. **One focused question (for when we resume):** should I first implement M0→M2 as a catch-up milestone, or do you have M2 code elsewhere to paste in?
