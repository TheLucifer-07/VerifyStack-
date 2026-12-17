# VerifyStack W04 Test Report

- **Audit Scope:** VerifyStack `W04.1`–`W04.3` (`FR-02`, `FR-09`, `NFR-01`, `NFR-03`, `F25`–`F34`, `T05`–`T06`, `T19`–`T23`, `T31`, `T46`, plus W02/W03 regressions)
- **Commit Reviewed:** `d9be3cf4a0c526370f17c648cddce82a7c372967` + final audited W04 workspace diffs
- **Host & Toolchain:**
  - OS: `Microsoft Windows NT 10.0.26300.0` (`X64`)
  - Rust / Cargo: `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
  - Tools: `cargo-audit 0.23.0`, `cargo-deny 0.22.3`, `cargo-llvm-cov 0.9.4`, `cargo-mutants 27.1.0`
- **Explicit Disclosures:**
  - Cognito/JWKS and AWS Secrets Manager tests executed against in-memory generated ECDSA P-256 keys (`MockJwksSource`), controlled `MockSecretsManagerBackend`, and loopback `demo-api.exe`. Zero external AWS/Cognito calls were performed.
  - Coverage-guided `cargo-fuzz` (`libFuzzer`) could not run natively on Windows MSVC (`DL-015`); deterministic `SplitMix64` pure-Rust fuzz harnesses executed `10,000` iterations each in `vs-api` and `vs-runner` alongside the existing W02 (`30,500`) and W03 (`15,500`) harnesses (`66,000` total fuzz cases).
  - Durable PostgreSQL persistence (`W05`), KMS evidence signing (`W06`/`W11`), React UI/API routes (`W07`), and live AWS deployment (`W09`) remain **NOT_RUN**.

---

## 1. Post-Edit Full Verification Suite Results

All static, unit/integration/property, coverage, supply-chain, and binary build checks passed cleanly after the final code/test edit (`coverage_and_security_edges.rs`):

| Command | Exit Code | Exact Observed Result |
|---|---:|---|
| `cargo +1.100.1 fmt --all -- --check` | `0` | Clean formatting across all workspace files |
| `cargo +1.100.1 check --workspace --all-targets --locked -j 1` | `0` | All 7 crates (`demo-api`, `vs-api`, `vs-cli`, `vs-core`, `vs-evidence`, `vs-runner`, `vs-transport`) and all test targets compiled |
| `cargo +1.100.1 clippy --workspace --all-targets --locked -j 1 -- -D warnings` | `0` | Zero warnings (`unsafe_code = "forbid"`, `clippy::unwrap_used = "deny"`, `clippy::expect_used = "warn"`) |
| `cargo +1.100.1 test --workspace --locked --no-fail-fast -j 1` | `0` | **111 passed; 0 failed; 0 ignored** (debug) |
| `cargo +1.100.1 test --workspace --release --locked --no-fail-fast -j 1` | `0` | **111 passed; 0 failed; 0 ignored** (release) |
| `cargo +1.100.1 build --workspace --release --locked -j 1` | `0` | Built release `verifystack.exe` (`6,516,736` B), `demo-api.exe` (`3,035,136` B), `vs-api.exe` (`1,587,200` B) |
| `cargo +1.100.1 llvm-cov --no-clean --workspace --locked --no-fail-fast -j 1` | `0` | `CARGO_LLVM_COV_TARGET_DIR=$PWD\target\llvm-cov-w04`; **89.47% lines** (`6,789` total, `715` missed), `88.92%` functions, `86.47%` regions |
| `cargo +1.100.1 audit --no-fetch --deny warnings --deny unmaintained --deny unsound --deny yanked` | `0` | `1,659` advisories loaded, `285` `Cargo.lock` entries scanned, **0 issues** |
| `cargo +1.100.1 deny check advisories sources` | `0` | `advisories ok, sources ok` |
| `cargo +1.100.1 deny check bans` | `0` | `bans ok` (2 inherited duplicate warnings: `syn` `2.0.119`/`3.0.10`; `untrusted` `0.7.1`/`0.9.0`) |
| Secret scan `git grep` | `1` (0 hits) | Zero matches across tracked non-audit files |
| `git diff --ignore-cr-at-eol -- docs/VerifyStack_SDE_v2.0.md` | `0` lines | Authoritative SDE unmodified |

*(Windows execution note: `target\m2` / `target\llvm-cov-w04` with `CARGO_INCREMENTAL=0 -j 1` avoided stale Windows lock handles held by orphan `cargo` PID `5440` inside default `target\debug`.)*

---

## 2. Per-Crate & Suite Test Breakdown (`111 passed; 0 failed; 0 ignored`)

| Crate | Target | Passed | Failed | Ignored | Scope Covered |
|---|---|---:|---:|---:|---|
| `demo-api` | `tests\authentication.rs`, `context_validation.rs`, `tenant_isolation.rs` | 11 | 0 | 0 | Fixture token auth, fault modes, isolated tenant isolation |
| `vs-api` | `tests\cognito_and_jwks.rs` | 2 | 0 | 0 | All 22 Cognito JWT & JWKS cache/rotation/cooldown & hosted config cases (`T19`, `T22`, `T23`) |
| `vs-api` | `tests\rbac_ci_runner_axum.rs` | 2 | 0 | 0 | Full 60-cell RBAC permission matrix, CI/Runner auth, router separation, canary checks (`T20`, `T21`, `T31`) |
| `vs-api` | `tests\coverage_and_security_edges.rs` | 3 | 0 | 0 | Bearer/JWT/JWKS boundaries, `ApiStartupConfig`, split-brain RBAC repo/principal edges |
| `vs-api` | `tests\property_and_fuzz.rs` | 4 | 0 | 0 | `3` Proptests × `10,000` cases (`30,000`) + `10,000`-iter deterministic fuzz harness |
| `vs-cli` | `tests\local_integration.rs` | 2 | 0 | 0 | Live `verifystack.exe` exit codes (`0/10/11/12/13`), 30x runs, canary redaction |
| `vs-core` | `lib.rs` + `execution_plan` + `fuzz_harnesses` + `property_tests` + `rule_validation` + `verdict_matrix` | 36 | 0 | 0 | W02 schema, canonical plan, pure evaluator (`60,000` Proptests + `20,500` fuzz) |
| `vs-evidence` | `lib.rs` + `canonical_vectors` + `property_canonical` | 6 | 0 | 0 | RFC 8785 vectors, `TI-001` hash (`10,000` Proptests + `10,000` fuzz) |
| `vs-runner` | `tests\credential_providers.rs` | 1 | 0 | 0 | All 22 local + mock AWS Secrets Manager resolution, versioning & rotation cases (`FR-09`, `T22`) |
| `vs-runner` | `tests\scoped_execution_and_reliability.rs` | 1 | 0 | 0 | `30/30` secure + `30/30` vulnerable runner runs via `ProbeTransport`, `same_tenant`, wrong subject, mid-run rotation retaining `observed_violation` (`T05`, `T06`, `T46`) |
| `vs-runner` | `tests\coverage_and_security_edges.rs` | 2 | 0 | 0 | Local/SM/mock provider edge paths, `RunnerIdentityContext` redaction, `validate_aws_sm_arn` boundaries |
| `vs-runner` | `tests\property_and_fuzz.rs` | 4 | 0 | 0 | `3` Proptests × `10,000` cases (`30,000`) + `10,000`-iter deterministic fuzz harness |
| `vs-transport` | `lib.rs` + `8` integration/property/fuzz suites | 37 | 0 | 0 | W03 policy, DNS rebinding, TLS, limits, streaming inspector (`80,000` Proptests + `15,500` fuzz) |
| **Total** | | **111** | **0** | **0** | *(Both Debug & Release)* |

---

## 3. Code Coverage Breakdown (`cargo-llvm-cov 0.9.4`)

| File / Crate Scope | Lines Total | Missed | Line Cover | Function Cover | Notes |
|---|---:|---:|---:|---:|---|
| `apps\api\src\rbac.rs` | 424 | 15 | **96.46%** | **100.00%** | Core RBAC matrix, org/project/resource/target checks |
| `apps\api\src\ci_auth.rs` | 182 | 9 | **95.05%** | 93.75% | CI CSPRNG tokens, SHA-256 `ct_eq`, rotation, rate limit |
| `apps\api\src\runner_auth.rs` | 98 | 7 | **92.86%** | 71.43% | Runner token authentication & digest verification |
| `apps\api\src\principal.rs` | 165 | 12 | **92.73%** | 90.91% | Typed four-domain principal scopes & constructors |
| `apps\api\src\cognito.rs` | 357 | 49 | **86.27%** | 95.24% | Bearer/JWT/JWKS cache validation (`HttpsJwksSource::fetch_jwks` live net path mocked) |
| `apps\api\src\config.rs` | 96 | 14 | **85.42%** | **100.00%** | `ApiStartupConfig` `local`/`demo`/`pilot` validation |
| `apps\api\src\axum_app.rs` | 280 | 49 | **82.50%** | 65.91% | Public & internal Axum routers + principal extractors |
| `apps\api\src\error.rs` | 66 | 15 | **77.27%** | 87.50% | Redacted secrets & sanitized `ApiError` responses |
| `apps\api\src\main.rs` | 14 | 14 | **0.00%** | 0.00% | Tested live via `target\m2\release\vs-api.exe` (`6` exit-code runs) |
| *`vs-api` Aggregate* | *1,682* | *184* | ***89.06%*** | — | *(89.81% excluding `main.rs`)* |
| `apps\runner\src\execution.rs` | 162 | 12 | **92.59%** | 88.89% | Scoped runner pre/post snapshot + `ProbeTransport` binding |
| `apps\runner\src\credentials.rs` | 283 | 23 | **91.87%** | 84.85% | ARN validation, `RunCredentialBundle`, binding checks |
| `apps\runner\src\mock_provider.rs` | 170 | 18 | **89.41%** | 93.75% | Controlled test mocks |
| `apps\runner\src\error.rs` | 26 | 6 | **76.92%** | 83.33% | `SecretValue` zeroizing wrapper & error enums |
| `apps\runner\src\local_provider.rs` | 140 | 34 | **75.71%** | 90.91% | Process env lookup & non-Unicode/missing handling |
| `apps\runner\src\aws_sm_provider.rs` | 246 | 65 | **73.58%** | 75.00% | Uncovered lines reside mainly in `AwsSdkSecretsManagerBackend` live AWS SDK client wrapper (`W09`) |
| `apps\runner\src\main.rs` | 7 | 7 | **0.00%** | 0.00% | Placeholder W04 entry binary |
| *`vs-runner` Aggregate* | *1,034* | *165* | ***84.04%*** | — | *(84.62% excluding `main.rs`; AWS SDK wrapper deferred to W09)* |
| `crates\core` (`vs-core`) | 1,232 | 40 | **96.75%** | — | `evaluator.rs` `97.40%`, `plan.rs` `98.51%`, `context.rs` `100.00%` |
| `crates\transport` (`vs-transport`) | — | — | **~90.6%+** | — | `inspector.rs` `98.31%`, `destination.rs` `98.80%`, `client.rs` `85.83%`, `local_fixture.rs` `92.19%` |
| **Workspace TOTAL** | **6,789** | **715** | **89.47%** | **88.92%** | Coverage does not prove correctness; unexercised live AWS SDK paths noted |

---

## 4. Mutation Testing Summary (`cargo-mutants 27.1.0`)

Executed `--in-place` in isolated `target\m2` (`CARGO_INCREMENTAL=0`) with SHA-256 pre/post verification confirming **`0` remaining source hash differences**:

| Batch | Target Modules & Functions | Total | Caught | Unviable | Timeout | Missed (Explained) |
|---|---|---:|---:|---:|---:|---:|
| Initial `vs-api` Batch A | `rbac.rs`, `ci_auth.rs`, `runner_auth.rs`, `config.rs` (`human_role_allows`, `authorize_inner`, `authenticate`, `validate`) | 109 | 71 | 2 | 0 | 36 *(led to `FND-W04-004` tests)* |
| Initial `vs-api` Batch B | `cognito.rs` (`extract_bearer_token`, `verify_access_token`, `parse_and_validate_jwks`) | 60 | 36 | 4 | 1 (`262s` build) | 19 *(led to `FND-W04-004` tests)* |
| Initial `vs-runner` Batch | `credentials.rs`, `execution.rs`, `aws_sm_provider.rs`, `local_provider.rs` (`RunCredentialBundle::new`, `validate_aws_sm_arn`, `execute_scoped_verification`, `resolve_secret`, `revalidate_snapshot`) | 53 | 26 | 9 | 0 | 18 *(0 in execution/providers/bundle; 18 in `validate_aws_sm_arn`)* |
| **Post-Fix Recheck: `vs-api`** | `authorize_inner`, `CiTokenAuthenticator::authenticate`, `RunnerAuthenticator::authenticate`, `ApiStartupConfig::validate`, `verify_access_token`, `parse_and_validate_jwks` | **158** | **138** | **5** | **0** | **15** *(all 15 classified equivalent/defense-in-depth guards)* |
| **Post-Fix Recheck: `vs-runner`** | `credentials.rs::validate_aws_sm_arn` | **39** | **36** | **0** | **0** | **3** *(downstream prefix/segment defense-in-depth equivalents)* |
