# `vs-api` — VerifyStack Control Plane API (`W04`–`W05` Identity, Auth, RBAC, PostgreSQL Persistence & Job Queue)

`vs-api` (`apps/api`) implements VerifyStack's W04 authentication/RBAC and W05 PostgreSQL persistence, Row-Level Security (`FORCE ROW LEVEL SECURITY`), transactional job queue, fencing, sweeper recovery, and atomic `vs_core::evaluate` result commits without depending on `vs-transport`.

## Security Boundaries & Responsibilities

1. **Strict Principal Separation (`src/principal.rs`):**
   - `HumanPrincipal` (Cognito access token)
   - `CiPrincipal` (project-scoped CI automation token)
   - `RunnerPrincipal` (internal execution runner identity)
   - Target actor credentials (`synthetic-local-*`) are intentionally unrepresentable in `AuthenticatedPrincipal` and rejected with `401 Unauthorized` across all public and internal routes.
2. **Amazon Cognito Access Token & Bounded JWKS Validation (`src/cognito.rs`):**
   - Validates `Bearer` syntax, `MAX_BEARER_TOKEN_BYTES` (`8,192`), `max_token_bytes`, allowed algorithms (`ES256`/`RS256`, forbidding `alg: none` and `jku`/`x5u`/`jwk` header key injection), `token_use == "access"` (rejecting `id` tokens), exact `iss`, `client_id`, optional `aud`, `exp`/`nbf`/`iat`, and required scopes prior to trust.
   - `HttpsJwksSource` retrieves JWKS exclusively from the trusted HTTPS Cognito issuer host using `rustls` TLS `>= 1.2` + SNI, disabled redirects/proxies/auto-decompression, `65,536`-byte body cap, duplicate-key and duplicate-`kid` rejection, `MAX_JWKS_KEYS` (`32`), singleflight refresh synchronization, and bounded unknown-`kid` cooldown tracking (`128` entries).
3. **CI & Runner Opaque Credentials (`src/ci_auth.rs`, `src/runner_auth.rs`, `src/pg_auth.rs`):**
   - High-entropy opaque credentials (`vs_ci_<id>.<secret>`, `vs_run_<id>.<secret>`) generated via OS CSPRNG (`getrandom`).
   - PostgreSQL (`ci_tokens`, `runner_principals`) stores only 32-byte domain-separated SHA-256 digests (`subtle::ConstantTimeEq`) with zero plaintext retention after issuance (`ZeroizeOnDrop` + redacted `Debug`).
4. **PostgreSQL Persistence, RLS & Separated Roles (`src/db.rs`, `src/pg_auth.rs`, `database/migrations/`):**
   - Interchangeable profiles (`DbProfile::{Local, Supabase, Rds}`) enforce `DB_SSL_MODE=verify-full` for remote/hosted connections and reject URL query `?sslmode=` downgrades and password leaks via `SecretDbUrl`.
   - `PgTxContext` installs transaction-local (`set_config(..., true)`) principal context (`auth_lookup`, `tenant_op`, `worker_claim`, `sweeper`) on every SQLx transaction against `FORCE ROW LEVEL SECURITY` tables. `vs_api_runtime` possesses zero DDL/bypass privileges.
5. **Transactional Queue, Fencing, Sweeper & Atomic Completion (`src/queue.rs`, `src/sweeper.rs`, `src/pg_router.rs`):**
   - Enforces transactional idempotency (`idempotency_key` + request hash conflict `409`), `MAX_QUEUED = 50` (`429`), `MAX_ACTIVE_RUNS = 2` (`execution_slots`), `MAX_ACTIVE_PER_TARGET = 1` (`active_target_slots`), deadlock-free lock ordering, fenced `attempt_id` (`409`), `15 s` leases, `45 s` run deadline, `vs_scheduler` sweeper recovery, and atomic terminal `run_results` commit via `vs_core::evaluate` + `vs_evidence::canonicalize_json_value` / `sha256_hex`.
   - `build_pg_public_router` (`/healthz`, `/readyz` real DB ping, `/v1/projects/{project_id}/runs`, `/v1/runs/{run_id}`) and `build_pg_internal_router` (`/internal/v1/jobs/{claim,heartbeat,complete}`) strictly isolate principals and fail closed (`503`) on DB outage without leaking SQL or credentials.
6. **Hosted Startup Fail-Closed Gate (`src/config.rs`, `src/db.rs`, `src/main.rs`):**
   - `ApiFullStartupConfig::from_lookup` fails closed (`exit 13`) in `ApiAppEnv::{Demo, Pilot}` if `local_auth_bypass_enabled` is true, Cognito/runner references are missing/placeholder/non-HTTPS, `DATABASE_URL` is missing/insecure, or `DB_PROFILE=local` / `AuthPersistenceMode::InMemoryTestOnly` is selected.

## Non-Claims & Pending Phases

- Evidence manifest export/verification and KMS envelope signing belong to **W06** / **W11**; AWS RDS provisioning and Cognito/IAM deployment belong to **W09**.
- Cognito offline access-token revocation relies on PostgreSQL `revoked_tokens` + `users`/`memberships`/`project_members` active status rechecks, bounded token lifetimes, and short JWKS cache TTLs.
- `vs-api` must never import `vs-transport` or execute HTTP probes against verification targets.
