# `vs-api` — VerifyStack Control Plane API (W04 Identity, Auth & RBAC)

`vs-api` (`apps/api`) implements VerifyStack's W04 authentication, authorization, and startup fail-closed configuration layers without depending on `vs-transport`.

## Security Boundaries & Responsibilities

1. **Strict Principal Separation (`src/principal.rs`):**
   - `HumanPrincipal` (Cognito access token)
   - `CiPrincipal` (project-scoped CI automation token)
   - `RunnerPrincipal` (internal execution runner identity)
   - Target actor credentials (`synthetic-local-*`) are intentionally unrepresentable in `AuthenticatedPrincipal` and rejected with `401 Unauthorized` across all public and internal routes.
2. **Amazon Cognito Access Token & Bounded JWKS Validation (`src/cognito.rs`):**
   - Validates `Bearer` syntax, `MAX_BEARER_TOKEN_BYTES` (`8,192`), `max_token_bytes`, allowed algorithms (`ES256`/`RS256`, forbidding `alg: none` and `jku`/`x5u`/`jwk` header key injection), `token_use == "access"` (rejecting `id` tokens), exact `iss`, `client_id`, optional `aud`, `exp`/`nbf`/`iat`, and required scopes prior to trust.
   - `HttpsJwksSource` retrieves JWKS exclusively from the trusted HTTPS Cognito issuer host using `rustls` TLS `>= 1.2` + SNI, disabled redirects/proxies/auto-decompression, `65,536`-byte body cap, duplicate-key and duplicate-`kid` rejection, `MAX_JWKS_KEYS` (`32`), singleflight refresh synchronization, and bounded unknown-`kid` cooldown tracking (`128` entries).
3. **CI & Runner Credentials (`src/ci_auth.rs`, `src/runner_auth.rs`):**
   - High-entropy opaque credentials (`vs_ci_<id>.<secret>`, `vs_run_<id>.<secret>`) generated via OS CSPRNG (`getrandom`).
   - Server-side storage retains only domain-separated SHA-256 digests (`subtle::ConstantTimeEq`) with zero plaintext retention after issuance (`ZeroizeOnDrop` + redacted `Debug`).
4. **Project-Scoped RBAC & Service Guards (`src/rbac.rs`):**
   - Deny-by-default permission evaluation across `Role::{Admin, Developer, Viewer}`, `Ci`, and `Runner` over `AuthorizationRepository` (`InMemoryAuthRepository` for W04 tests/local; W05 PostgreSQL/SQLx target).
   - Verifies active user/target/CI/runner status, org + project membership, resource ownership, and expiry on every authorized operation.
5. **Separated Public & Internal Axum Routers & Hosted Startup Gate (`src/axum_app.rs`, `src/config.rs`):**
   - `build_public_router` (`/healthz`, `/readyz`, `/v1/*`) accepts `HumanOnly` / `HumanOrCi`; `build_internal_router` (`/internal/v1/*`) accepts `RunnerOnly`.
   - `ApiStartupConfig::validate()` fails closed in `ApiAppEnv::{Demo, Pilot}` if `local_auth_bypass_enabled` is true, Cognito/runner references are missing/placeholder/non-HTTPS, or `AuthPersistenceMode::InMemoryTestOnly` is selected.

## Non-Claims & Pending Phases

- Durable PostgreSQL membership tables, CI/runner secret revocation storage, and job queues belong to **W05**.
- Cognito offline access-token revocation depends on active server-side revocation checks (`AuthorizationRepository`), bounded token lifetimes, and short JWKS cache TTLs; external Cognito sign-out cannot be instantaneously detected from stateless JWT verification alone.
- `vs-api` must never import `vs-transport` or execute HTTP probes against verification targets.
