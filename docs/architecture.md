# ACCART System Architecture Document

> **Scope:** High-level topology and boundaries for the ACCART backend microservices suite.  
> **Status:** Phase 1 Architecture baseline.

---

## 1. Overview and Services Map

ACCART is structured as a lightweight microservices system. Each service owns its domain, credentials, business logic, and database exclusively.

```
                  +-----------------------+
                  |    Frontend / Client  |
                  +-----------+-----------+
                              |
       +----------------------+----------------------+
       | (Bearer JWT)         | (Bearer JWT)         | (HttpOnly cookie / JSON)
       v                      v                      v
+--------------+       +--------------+       +--------------+
| Settings     |       | Checkout     |       | Auth         |
| Service      |       | Service      |       | Service      |
| Port: 8083   |       | Port: 8082   |       | Port: 8081   |
+------+-------+       +------+-------+       +------+-------+
       |                      |                      |
       v                      v                      v
+--------------+       +--------------+       +--------------+
| DB:          |       | DB:          |       | DB:          |
| accart_setting|      | accart_check |       | accart_auth  |
+--------------+       +--------------+       +--------------+
```

### Services Summary

| Service | Port | Database Schema | Primary Responsibility |
|---|---|---|---|
| **Auth Service** (`auth-service`) | `8081` | `accart_auth` | User credentials, password hashing, access/refresh token issuing & rotation, brute-force protection. |
| **Checkout Service** (`checkout-service`) | `8082` | `accart_checkout` | Carts, pricing, orders, payment integration. |
| **Settings Service** (`setting-service`) | `8083` | `accart_settings` | User profile details, preferences, addresses, triggering password changes via Auth API. |

---

## 2. Decoupled Identity Validation (RS256)

To maintain performance and resilience without introducing direct inter-service runtime dependencies:

- **Auth Service** holds the **RS256 Private Key** used to sign JWT access tokens.
- **Checkout Service** and **Settings Service** load only the **RS256 Public Key**.
- Downstream services validate access tokens statelessly in-process using Nimbus / Spring Resource Server.
- Downstream services **never** call Auth Service on every incoming HTTP request.

---

## 3. Strict Boundary Rules

1. **No Shared Databases:** No service may connect to or read another service's database schema.
2. **No Cross-Service Foreign Keys:** References between services use invariant User UUIDs (`BINARY(16)`) passed in claims or request DTOs.
3. **No Password Exposure:** Downstream services never process, store, or receive plain passwords or password hashes.
4. **Direct Inter-Service Calls:** Kept to an absolute minimum. Password change calls from Settings Service to Auth Service use `POST /api/v1/auth/password/change` with the user's forwarded Bearer token.
5. **No API Gateway (Current Phase):** Clients communicate directly with service ports (`8081`, `8082`, `8083`). An API Gateway will be considered only after explicit design approval.

---

## 4. Docker Topology and Networking

All services join the dedicated Docker bridge network **`accart-net`**.

- Database containers run isolated on `accart-net`.
- External ports are mapped via environment variables (`AUTH_DB_URL`, `SERVER_PORT`).
- Healthchecks use `/actuator/health` for Spring Boot containers and `mysqladmin ping` for MySQL containers.
