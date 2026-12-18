# VerifyStack W04 Findings Register

- **Audit Scope:** VerifyStack `W04.1`–`W04.3` (`FR-02`, `FR-09`, `NFR-01`, `NFR-03`, `F25`–`F34`, `T05`–`T06`, `T19`–`T23`, `T31`, `T46`)
- **Commit Reviewed:** `d9be3cf4a0c526370f17c648cddce82a7c372967` + W04 implementation & remediation diffs
- **Host & Toolchain:** `Microsoft Windows NT 10.0.26300.0` (`X64`), pinned `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`

---

## Summary Table

| ID | Severity | Classification | Source Location | Status |
|---|---|---|---|---|
| `FND-W04-001` | Medium | Confirmed Bug (Bearer Token 3-Segment Reject Blocked CI/Runner Tokens) | `apps/api/src/cognito.rs` (`extract_bearer_token`), `axum_app.rs` | Remediated & Retested |
| `FND-W04-002` | Medium | Confirmed Design/Contract Bug (Optional `aud` on Cognito Access Tokens vs Default Validation) | `apps/api/src/cognito.rs` (`verify_access_token`) | Remediated & Retested |
| `FND-W04-003` | Low | Confirmed Test-Harness Defect (Multi-Step Rotation Mock Queue Ordering) | `apps/runner/src/mock_provider.rs`, `apps/api/tests/common/mod.rs` | Remediated & Retested |
| `FND-W04-004` | Medium | Confirmed Boundary & Defense-in-Depth Test Gaps Exposed by `cargo-mutants` | `apps/api/src/{cognito,ci_auth,runner_auth,config,rbac}.rs`, `apps/runner/src/credentials.rs` | Remediated & Retested |
| `FND-W04-005` | Informational | Later-Phase & Platform Boundaries (`W05` DB Revocation/Persistence, `W08` Linux `libFuzzer`, `W09` Live AWS IAM/VPC) | `apps/api/src/config.rs`, `apps/runner/src/aws_sm_provider.rs`, Workspace Tooling | Documented (`ApiStartupConfig` fails closed on `InMemoryTestOnly`) |

---

## Detailed Findings

### `FND-W04-001` — Bearer Extractor Rejected Valid 2-Segment CI and Runner Tokens
- **Severity:** Medium
- **Status:** Remediated & Retested
- **Source File & Line:** `apps/api/src/cognito.rs` (`extract_bearer_token` & `verify_access_token`, lines `294–328`), `apps/api/src/axum_app.rs`
- **Affected Requirements:** `FR-02`, `FR-09`, `F28`, `T21`
- **Description:** The initial implementation of `CognitoJwtVerifier::extract_bearer_token` required three `.`-separated segments (`split('.').count() != 3`), which blocked valid two-segment opaque CI (`vs_ci_<id>.<secret>`) and internal runner (`vs_run_<id>.<secret>`) tokens when extracted by shared Axum bearer parsing.
- **Root Cause:** JWT structural segment validation was placed in the generic HTTP `Authorization: Bearer` header parser rather than inside JWT-specific verification.
- **Security/Engineering Impact:** Valid CI automation runs and internal runner callbacks returned `401 Unauthorized` before reaching `CiTokenAuthenticator` or `RunnerAuthenticator`.
- **Controlled Reproduction:** Submitting `vs_ci_<id>.<secret>` to `/v1/...` or `vs_run_<id>.<secret>` to `/internal/v1/runner/claim` initially failed extraction with `MalformedCredentials`.
- **Recommended Remediation:** Keep `extract_bearer_token` strict on single header presence, `"Bearer "` prefix, trimming/internal-whitespace, control characters, and `MAX_BEARER_TOKEN_BYTES` (`8,192`), and enforce `token.split('.').count() != 3` inside `verify_access_token`.
- **Implemented Correction:** Moved 3-segment validation into `CognitoJwtVerifier::verify_access_token` (`cognito.rs:325`).
- **Regression Test:** `apps/api/tests/rbac_ci_runner_axum.rs`, `apps/api/tests/coverage_and_security_edges.rs::cognito_bearer_and_token_boundary_assertions`.
- **Retest Result:** **PASS** — Two-segment CI/runner credentials authenticate cleanly on their respective routes while non-3-segment tokens still return `InvalidToken` in `verify_access_token`.
- **Remaining Risk:** None.

---

### `FND-W04-002` — Cognito Access Token Audience Enforcement Must Match Configured Resource Contract
- **Severity:** Medium
- **Status:** Remediated & Retested
- **Source File & Line:** `apps/api/src/cognito.rs` (`verify_access_token`)
- **Affected Requirements:** `FR-02`, `F25`, `F26`, `T19`
- **Description:** `jsonwebtoken::Validation::default()` enforces `validate_aud = true`, which unconditionally rejects standard Amazon Cognito access tokens that carry `token_use: "access"` + `client_id` without an `aud` claim unless resource-server binding is explicitly configured.
- **Root Cause:** Default `aud` requirement did not distinguish between Cognito ID tokens (`aud`-bearing, always rejected at API boundaries) and Cognito access tokens (where `client_id` and `token_use == "access"` are mandatory, and `aud` is optional per configured `expected_audience`).
- **Security/Engineering Impact:** Valid Cognito user-pool access tokens would fail authentication if no `expected_audience` was configured, whereas setting `aud` without `token_use` checks risks accepting ID tokens.
- **Controlled Reproduction:** Verifying a signed ECDSA P-256 `token_use: "access"` claim without `aud` failed until `expected_audience` gating was aligned; tokens with `token_use: "id"` must still fail regardless of `aud`.
- **Recommended Remediation:** Validate `token_use == "access"`, `iss`, and `client_id` unconditionally, and enable `validation.validate_aud = true` only when `expected_audience` is configured.
- **Implemented Correction:** Configured `CognitoJwtVerifier::verify_access_token` to toggle `validate_aud` strictly on `self.config.expected_audience` while enforcing `token_use == "access"` and `client_id` against all tokens.
- **Regression Test:** `apps/api/tests/cognito_and_jwks.rs` (covers both `id`-token rejection, `access` without `aud` when unconfigured, and strict `aud` enforcement when configured).
- **Retest Result:** **PASS**.
- **Remaining Risk:** None.

---

### `FND-W04-003` — Multi-Step Rotation Test Mocks Needed FIFO Response Queue Ordering
- **Severity:** Low
- **Status:** Remediated & Retested
- **Source File & Line:** `apps/runner/src/mock_provider.rs` (`MockSecretsManagerBackend`), `apps/api/tests/common/mod.rs` (`MockJwksSource`)
- **Affected Requirements:** `F27`, `F33`, `T19`, `T46`
- **Description:** Test harnesses simulating JWKS key rotation and mid-run AWS Secrets Manager rotation require deterministic FIFO response queues (`VecDeque::pop_front()`) plus sticky fallback state so sequence-dependent calls observe pre-run vs mid-run vs post-run states accurately.
- **Root Cause:** Early mock queue logic required explicit FIFO `pop_front` consumption separated from persistent sticky state.
- **Security/Engineering Impact:** Confined to test infrastructure; without FIFO ordering, rotation retests would either repeat or exhaust responses prematurely.
- **Recommended Remediation:** Store queued transient errors/responses in `Mutex<VecDeque<...>>` popped via `pop_front()` before falling back to sticky state.
- **Implemented Correction:** Implemented FIFO `VecDeque::pop_front()` + sticky fallback in `MockSecretsManagerBackend` and `MockJwksSource`.
- **Regression Test:** `apps/api/tests/cognito_and_jwks.rs`, `apps/runner/tests/credential_providers.rs`, `apps/runner/tests/scoped_execution_and_reliability.rs`.
- **Retest Result:** **PASS**.
- **Remaining Risk:** None.

---

### `FND-W04-004` — Mutation-Exposed Exact Boundary & Defense-in-Depth Test Gaps
- **Severity:** Medium
- **Status:** Remediated & Retested
- **Source File & Line:** `apps/api/src/{cognito.rs, ci_auth.rs, runner_auth.rs, config.rs, rbac.rs}`, `apps/runner/src/credentials.rs`
- **Affected Requirements:** `FR-02`, `FR-09`, `NFR-01`, `T19`–`T23`
- **Description:** Initial `cargo-mutants` sweeps identified uncovered boundary operators (`>` vs `>=`/`==`, `<` vs `<=`) and same-organization cross-project / principal-vs-repository divergence paths:
  - `cognito.rs`: `"Bearer "` empty rest, `"Bearer alpha beta"` internal whitespace, exact `MAX_BEARER_TOKEN_BYTES`, exact `max_token_bytes`, `nbf == now + leeway`, and `parse_and_validate_jwks` exact byte/key/`kid` boundaries.
  - `ci_auth.rs` / `runner_auth.rs`: exact `secret_part.len() == 16` vs `15` and `512`-byte ceiling checks.
  - `config.rs`: non-loopback `internal_bind` under `Local`, `client_id` `"PLACEHOLDER"` / whitespace checks under `Demo`.
  - `rbac.rs`: `Permission::CreateProject` vs project-org mismatch (`490`), same-project wrong-org resource (`506`), same-org wrong-project target (`518`), revoked `CreateProject` membership (`553`), expired-but-Active CI repo record (`577`), CI & Runner repo-vs-principal scope narrowing (`581..637`).
  - `credentials.rs::validate_aws_sm_arn`: exact `512`-byte ARN cap, `32`-char region limit, and individual segment/wildcard rejections.
- **Root Cause:** Early integration suites tested clear invalid categories rather than off-by-one boundaries and split-brain principal vs repository states.
- **Implemented Correction:** Added `cognito_bearer_and_token_boundary_assertions` and `api_mutation_boundary_assertions` (`apps/api/tests/coverage_and_security_edges.rs`) plus `validate_aws_sm_arn_boundary_assertions` (`apps/runner/tests/coverage_and_security_edges.rs`).
- **Retest Result:** **PASS** — Rechecks caught the previously missed `max_token_bytes`, `nbf`, `parse_and_validate_jwks` bounds, `config.rs` (`0` non-equivalent survivors), `rbac.rs` org/project/expiry/scope checks, and reduced `validate_aws_sm_arn` misses from `18` to `3` defense-in-depth equivalents (`36/39` caught). All `15` remaining `vs-api` recheck misses and `3` `validate_aws_sm_arn` misses were reviewed and classified as equivalent/defense-in-depth guards.
- **Remaining Risk:** None within W04 scope.

---

### `FND-W04-005` — Documented Platform, Database & Cloud Provisioning Boundaries (`W05` / `W08` / `W09` / `W11`)
- **Severity:** Informational
- **Status:** Documented (Fail-Closed Gates Preserved)
- **Source File & Line:** `apps/api/src/config.rs`, `apps/runner/src/aws_sm_provider.rs`, `apps/api/tests/property_and_fuzz.rs`, `apps/runner/tests/property_and_fuzz.rs`
- **Affected Requirements:** `F29`, `F31`, `F35`–`F46`, `T22`, `T23`
- **Description:**
  1. **Persistent Revocation & Membership Storage (`W05`):** W04 defines `AuthorizationRepository` over `InMemoryAuthRepository` for tests and local validation. `ApiStartupConfig::validate()` rejects `AuthPersistenceMode::InMemoryTestOnly` when `APP_ENV` is `demo` or `pilot` (verified live with `vs-api.exe` returning exit `13`). Cognito offline JWT validation alone cannot instantaneously detect Cognito-side revocation prior to W05 persistent revocation tables, short access-token TTLs, and JWKS cache expiry.
  2. **AWS Secrets Manager & IAM Isolation (`W09` / `W11`):** W04 integrates `aws-sdk-secretsmanager 1.133.0` + `aws-config 1.15.0` (verified compiled without `sso`/`credentials-process`), validates response size/JSON/versioning/metadata against `MockSecretsManagerBackend`, and does not provision AWS secrets or verify live IAM policies prior to W09/W11.
  3. **Memory Zeroization Limitation:** `ZeroizeOnDrop` clears Rust-managed secret wrappers (`SecretValue`, `OpaqueApiSecret`, `IssuedCiToken`, `IssuedRunnerToken`), but cannot guarantee erasure of temporary allocator/kernel/TLS buffers outside those wrappers.
  4. **Windows MSVC `libFuzzer` Incompatibility (`DL-015`):** `x86_64-pc-windows-msvc` cannot execute LLVM `libFuzzer`; `10,000`-iteration deterministic pure-Rust fuzz harnesses ran cleanly in `vs-api` and `vs-runner` (`cargo-fuzz` CI scheduled in W08).
- **Remaining Risk:** Tracked explicitly in W04 Go/No-Go conditions; cannot be bypassed without violating hosted fail-closed startup validation.
