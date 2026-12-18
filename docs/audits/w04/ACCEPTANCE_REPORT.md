# VerifyStack W04 Engineering Acceptance Report

- **Package:** `W04` — Identity, Authentication, Authorization, Scoped Credential Providers, Revocation & Secret Isolation (`W04.1`–`W04.3`)
- **Commit Reviewed:** `d9be3cf4a0c526370f17c648cddce82a7c372967` + audited W04 workspace diffs
- **Toolchain & Host:** `Microsoft Windows NT 10.0.26300.0` (`X64`), `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`

---

## 1. W04 Gate Checklist

| Category | Gate Criterion | Status | Verified Evidence |
|---|---|---|---|
| **Architecture & Boundaries** | `W04.1`–`W04.3` complete within locked 6-crate Rust workspace | **PASS** | `apps/api`, `apps/runner`, `crates/transport` binding hook; zero extra crates |
| | `vs-core` zero-I/O, `vs-api` no `vs-transport`, `vs-runner` no SQLx/DB | **PASS** | `cargo tree --workspace --locked --depth 1` |
| | Sole verdict authority retained in `vs_core::evaluate` | **PASS** | `apps/runner/src/execution.rs` delegates P1–P5 observations cleanly |
| **Identity & Auth** | Four strictly separated principal domains; target actor tokens rejected `401` | **PASS** | `principal.rs`, `axum_app.rs` (`synthetic-local-*` -> `401`) |
| | Cognito `token_use=access`, `iss`, `client_id`, optional `aud`, `exp`/`nbf`/`iat`, scopes, no header injection | **PASS** | `cognito_and_jwks.rs`, `coverage_and_security_edges.rs`, `property_and_fuzz.rs` (`30k` cases) |
| | Bounded `rustls` JWKS cache (`65,536` B, `32` keys, `128`-cap unknown-`kid` cooldown, singleflight) | **PASS** | `cognito.rs`, `cognito_and_jwks.rs` |
| | High-entropy CSPRNG CI & runner credentials (`SHA-256` digest only, `ct_eq`, rate-limit, rotation) | **PASS** | `ci_auth.rs`, `runner_auth.rs`, `rbac_ci_runner_axum.rs` |
| | Project-scoped RBAC deny-by-default across all 60 cells & direct `ProjectService` boundary | **PASS** | `rbac.rs` (`96.46%` lines, `100%` functions), `rbac_ci_runner_axum.rs`, `coverage_and_security_edges.rs` |
| **Credentials & Rotation** | Closed local env slots + validated AWS SM ARNs, `5s` timeout, `16,384` B JSON cap, `AWSCURRENT`/version binding | **PASS** | `credential_providers.rs`, `coverage_and_security_edges.rs` *(mock SM backend)* |
| | Pre-probe identity binding + mid-run rotation invalidates `PASS` while preserving P3 violation (`T46`) | **PASS** | `execution.rs`, `client.rs::execute_verified_run_bound`, `scoped_execution_and_reliability.rs` |
| | Hosted `demo`/`pilot` fails closed on `ALLOW_LOCAL_AUTH_BYPASS=true`, placeholder Cognito, or `InMemoryTestOnly` (`T23`) | **PASS** | `config.rs`, live `vs-api.exe` (exit `13`) & `verifystack.exe` (exit `13`) |
| | Secret canary isolation (`0` leaks across stdout/stderr/API errors/`Debug`/repo, `T31`) | **PASS** | `Error`/`Debug` redaction suites, live `verifystack.exe` (`leaks=0`), `git grep` |
| **Quality & Regressions** | `fmt`, `check`, `clippy -- -D warnings`, debug (`111/111`), release (`111/111`), `30x+30x` live CLI repeats | **PASS** | All checks exit `0`; `30/30` PASS (`0`), `30/30` FAIL (`10`), negative exits `11/12/13` |
| | Coverage (`89.47%` workspace; `89.06%` `vs-api`; `84.04%` `vs-runner`) & Mutation (`0` unexplained survivors) | **PASS / NOTED** | `vs-runner` AWS SDK client wrapper awaits `W09`; all `15` `vs-api` + `3` ARN recheck misses classified equivalent |
| | Supply chain (`cargo-audit` / `cargo-deny`) | **PASS** | `0` advisories (`285` `Cargo.lock` entries); inherited `syn` & `untrusted` duplicate notes |
| | Fuzzing (`cargo-fuzz` Windows MSVC gap `DL-015`) | **CONDITIONAL (MSVC)** | `10k` W04 `vs-api` + `10k` W04 `vs-runner` pure-Rust fuzz harnesses pass (`66k` total) |

---

## 2. Final W04 Go / No-Go Decision

### **Decision: CONDITIONAL (APPROVED FOR W05 PROGRESSION WITH FAIL-CLOSED HOSTED PERSISTENCE & AWS GATES)**

- **Meaning:** All **W04.1–W04.3** authentication, authorization, four-domain principal separation, Cognito access-token & JWKS verification, CI/runner digest auth, scoped credential snapshot & rotation handling, secret canary protection, and `T05`, `T06`, `T19`–`T23`, `T31`, `T46` acceptance tests pass cleanly without any unresolved Critical or High W04 defects. **W05** (PostgreSQL 17 persistence & queue) is unblocked upon human review.
- **Explicit Conditions Carried Forward (Non-Production Safeguards):**
  1. **`DL-020` (`W05` Mandatory Persistence Gate):** `vs-api` intentionally exits `13` (`hosted startup requires persistent authorization and revocation backends`) in `demo`/`pilot` until W05 replaces `InMemoryAuthRepository` with PostgreSQL durable membership, CI/runner digest storage, and revocation tables. Cognito offline JWT verification cannot detect external Cognito revocations instantaneously before W05 durable revocation storage.
  2. **`FND-W04-005` (`W09`/`W11` Live AWS Validation):** AWS Secrets Manager SDK calls were verified via `aws-sdk-secretsmanager 1.133.0` + `MockSecretsManagerBackend`; real IAM least-privilege policies, live Cognito user pool integration, and VPC egress isolation await `W09` & `W11`.
  3. **Carried Forward from W03 (`UD-07` & `DL-015`):** `ExecutionProfile::ControlledPilot` stays fail-closed disabled until HTTP/1.1 pre-parse `16,384`-byte header enforcement is resolved (`UD-07`), and continuous LLVM `cargo-fuzz` executes in Linux CI during `W08` (`DL-015`).

---

## 3. Recommended Next Action

1. Review the W04 diff, `docs/audits/w04/*`, `apps/api/README.md`, and `apps/runner/README.md` before committing or opening a PR (`feat(W04): implement and harden identity, authorization and credential management`).
2. Proceed to **W05** only upon explicit user approval (PostgreSQL 17 schema/migrations, composite `(project_id, id)` FKs, `SKIP LOCKED` job claim/lease/fencing, durable `AuthorizationRepository` backing `vs-api`).
