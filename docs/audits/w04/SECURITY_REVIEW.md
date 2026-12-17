# VerifyStack W04 Security Review

- **Audit Scope:** VerifyStack `W04.1`–`W04.3` (`FR-02`, `FR-09`, `NFR-01`, `NFR-03`, `F25`–`F34`, `T05`–`T06`, `T19`–`T23`, `T31`, `T46`)
- **Commit Reviewed:** `d9be3cf4a0c526370f17c648cddce82a7c372967` + audited W04 implementation & remediation diffs
- **Host & Toolchain:** `Microsoft Windows NT 10.0.26300.0` (`X64`), pinned `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
- **Authoritative Spec Status:** [VerifyStack_SDE_v2.0.md](file:///c:/Users/user/Desktop/Verify-Stack/VerifyStack-/docs/VerifyStack_SDE_v2.0.md) verified unmodified (`0` diff lines)

---

## 1. Executive Security Summary

`W04` implements VerifyStack's identity separation, authentication, authorization, and scoped credential management across `vs-api` (`apps/api`) and `vs-runner` (`apps/runner`), integrated cleanly with W02 evaluation and W03 centralized transport:

1. **Four-Domain Identity Isolation (`apps/api/src/principal.rs`):** `AuthenticatedPrincipal` represents strictly `HumanPrincipal` (Cognito access token), `CiPrincipal` (`vs_ci_<id>.<secret>`), and `RunnerPrincipal` (`vs_run_<id>.<secret>`). Target actor tokens (`synthetic-local-*`) have zero representation in `AuthenticatedPrincipal` and are explicitly rejected with `401 Unauthorized` across public (`/v1/*`) and internal (`/internal/v1/*`) routers (`apps/api/src/axum_app.rs`).
2. **Amazon Cognito Access-Token & Bounded JWKS Verification (`apps/api/src/cognito.rs`):** Enforces strict single-header `Bearer` extraction (`<= 8,192` B, no control chars or internal whitespace), validates `alg` against configured asymmetric algorithms (`ES256`/`RS256`, rejecting `alg: none` and header `jku`/`x5u`/`jwk` injection), verifies cryptographic signatures against cached JWKS keys *before* trusting claims, enforces `token_use == "access"` (rejecting `id` tokens), exact `iss`, `client_id`, optional configured `aud`, `exp`/`nbf`/`iat`, and `required_scopes`. JWKS retrieval via `HttpsJwksSource` uses `rustls` TLS `>= 1.2` + SNI, disables redirects/proxies/auto-decompression, caps body size at `65,536` B, rejects duplicate keys and duplicate `kid`s, caps cache at `32` keys, serializes refreshes via Mutex, and limits unknown-`kid` refresh tracking (`128` entries).
3. **CI & Runner Opaque Credentials and Project RBAC (`apps/api/src/{ci_auth.rs, runner_auth.rs, rbac.rs}`):** High-entropy CSPRNG tokens (`getrandom`), domain-separated SHA-256 digests (`subtle::ConstantTimeEq`), zero post-issuance plaintext retention (`ZeroizeOnDrop`), bounded rate-limiting, and service-boundary `Authorizer` enforcing deny-by-default RBAC (`Admin`, `Developer`, `Viewer`, `Ci`, `Runner`), active user/org/project membership, resource ownership, and active target/runner expiry on every direct call.
4. **Scoped Credential Providers & Binding (`apps/runner/src/` & `crates/transport/src/client.rs`):** Closed `ApprovedLocalEnvSlot` enum (`local` only), validated `AwsSecretsManager` ARN/account/region/prefix (`validate_aws_sm_arn`), `5 s` SM timeout, `16,384` B secret JSON cap, duplicate-key/depth check via `vs_core::parse_strict_json_value`, explicit `version_id` / `AWSCURRENT` check (zero `AWSPREVIOUS` fallback), `ExpectedIdentityPair` pre-probe binding in `ProbeTransport::execute_verified_run_bound`, and post-run `revalidate_snapshot` preventing `PASS` on mid-run credential rotation while retaining observed `P3` violations.
5. **Fail-Closed Hosted Startup Gate (`T23`, `apps/api/src/config.rs`, `src/main.rs`):** Hosted startup (`APP_ENV=demo|pilot`) rejects `ALLOW_LOCAL_AUTH_BYPASS=true`, placeholder/non-HTTPS Cognito configuration, dummy runner secret references, and `AuthPersistenceMode::InMemoryTestOnly`, exiting `13`.

**Boundary Disclosures:** Durable PostgreSQL persistence and revocation tables belong to **W05**. Offline JWT verification alone cannot instantaneously detect external Cognito revocations prior to W05 durable revocation storage. Live AWS Secrets Manager IAM policies and VPC egress boundaries belong to **W09**/**W11**.

---

## 2. Architecture, Dependency & Workspace Hygiene Audit

- **Layering Preserved (`cargo tree --workspace --locked --depth 1`):** `vs-core` retains zero network/database/SDK dependencies; `vs-api` depends on `vs-core` + `vs-evidence` (never `vs-transport`); `vs-runner` depends on `vs-core` + `vs-transport` (never SQLx/PostgreSQL).
- **Minimal Dependency Additions & Supply-Chain Audit:** Added `jsonwebtoken 12.0.0` (`default-features = false`, `["aws_lc_rs", "use_pem"]`), `aws-sdk-secretsmanager 1.133.0` (`["behavior-version-latest"]`), and `aws-config 1.15.0` (`default-features = false`, `["default-https-client", "rt-tokio", "behavior-version-latest"]` — explicitly excluding `sso` and `credentials-process`). `cargo audit` (`1,659` advisories, `285` lockfile deps) = **0 advisories**; `cargo deny` (`advisories sources`, `bans`) = **ok** (inherited `syn` & `untrusted` minor version duplicate warnings reviewed and harmless).
- **Safety Lints & Panic Audit (`unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "warn"`):** Clean under `cargo clippy --workspace --all-targets --locked -- -D warnings`. Zero `unsafe` blocks, zero `.unwrap()` in non-test code, and poisoned `Mutex`/`RwLock` handling recovers via `.into_inner()` rather than panicking.

---

## 3. Credential Exposure & Canary Audit

- **Redaction Wrappers:** `SecretValue`, `OpaqueApiSecret`, `IssuedCiToken`, `IssuedRunnerToken`, `ActorCredentialSnapshot` (no `Serialize`), and `RawSecretResponse` redact secret strings (`"[REDACTED]"`) in `Debug`/`Display` and apply `ZeroizeOnDrop` (with documented OS/allocator copy limitations).
- **Sanitized API Errors (`ApiError::into_response`):** Returns canonical error codes only (`401`/`403`/`404`/`429`/`503`) with zero JWT claims, signature internals, stack traces, or secret values echoed.
- **Verified Zero-Leakage:** Tested with synthetic canaries across unit/integration suites (`rbac_ci_runner_axum`, `cognito_and_jwks`, `credential_providers`, `scoped_execution_and_reliability`), `30x+30x` live `verifystack.exe` (`leaks=0`), and `git grep` across tracked repository files (`0` hits).
