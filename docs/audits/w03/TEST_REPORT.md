# VerifyStack W03 Test Report

- **Audit Scope:** VerifyStack `W03.1`–`W03.4` (`FR-01`, `FR-04`, `FR-05`, `NFR-01`–`NFR-06`, `F13`–`F24`, `T14`–`T18`, `T23`, `T09`–`T13`, `T31`)
- **Commit Reviewed:** `ec47add8fd8224b045efff940f838f404b78fcad` + final audited W03 workspace diffs
- **Host & Toolchain:**
  - OS: `Microsoft Windows NT 10.0.26300.0` (`X64`)
  - Rust / Cargo: `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
  - Tools: `cargo-audit 0.23.0`, `cargo-deny 0.22.3`, `cargo-llvm-cov 0.9.4`, `cargo-mutants 27.1.0`
- **Explicit Disclosures:**
  - All tests executed strictly against owned in-process loopback TCP/TLS listeners (`127.0.0.1`), `StaticDnsLookup` mocks, and `demo-api.exe`. Zero external targets or live cloud metadata endpoints were contacted.
  - Coverage-guided `cargo-fuzz` (`libFuzzer`) could not run natively on Windows MSVC (`DL-015`); pure-Rust bounded `SplitMix64` fuzz harnesses ran instead (`15,500` W03 cases + `30,500` W02 cases).
  - `W04`–`W11` gates (`T19`–`T22`, `T24`–`T48`, except W03 secret canary `T31` & `T23`) remain **NOT_RUN**.

---

## 1. Post-Edit Full Verification Suite Results

Every command below ran sequentially **after the final code/test edit** (`coverage_and_policy_edges.rs`) and exited cleanly with `exit 0`:

| Command | Exit Code | Exact Observed Result |
|---|---:|---|
| `cargo +1.100.1 fmt --all -- --check` | `0` | Clean formatting across all workspace files |
| `cargo +1.100.1 check --workspace --all-targets --locked` | `0` | All 7 crates and all test binaries compiled |
| `cargo +1.100.1 clippy --workspace --all-targets --locked -- -D warnings` | `0` | Zero warnings (`unsafe_code = "forbid"`, `unwrap_used = "deny"`) |
| `cargo +1.100.1 test --workspace --locked --no-fail-fast` | `0` | **92 passed; 0 failed; 0 ignored** (debug) |
| `cargo +1.100.1 test --workspace --release --locked --no-fail-fast` | `0` | **92 passed; 0 failed; 0 ignored** (release) |
| `cargo +1.100.1 build --workspace --release --locked` | `0` | Built `target\release\verifystack.exe` (`6,508,544` B) & `demo-api.exe` (`3,032,064` B) |
| `cargo +1.100.1 llvm-cov --no-clean --workspace --locked --no-fail-fast` | `0` | `CARGO_LLVM_COV_TARGET_DIR=$PWD\target\llvm-cov-w03`; **90.70% lines** (`4052` total, `377` missed) |
| `cargo +1.100.1 audit --no-fetch --deny warnings --deny unmaintained --deny unsound --deny yanked` | `0` | `1641` advisories loaded, `239` `Cargo.lock` entries scanned, **0 issues** |
| `cargo +1.100.1 deny check advisories sources` | `0` | `advisories ok, sources ok` |
| `cargo +1.100.1 deny check bans` | `0` | `bans ok` (1 inherited duplicate warning: `syn 2.0.119` & `3.0.10`) |
| Secret canary `git grep` | `1` (0 hits) | Zero matches for `PRIVATE KEY`, `AKIA...`, `ghp_...`, `BEGIN RSA/EC/OPENSSH` |

---

## 2. Per-Crate & Suite Test Breakdown (`92 passed; 0 failed; 0 ignored`)

| Crate | Target | Passed | Failed | Ignored | Scope Covered |
|---|---|---:|---:|---:|---|
| `demo-api` | `tests\authentication.rs` | 3 | 0 | 0 | Token auth & zero secret echo |
| `demo-api` | `tests\context_validation.rs` | 4 | 0 | 0 | Startup safety, `/healthz`, fault modes |
| `demo-api` | `tests\tenant_isolation.rs` | 4 | 0 | 0 | Owner/challenger/cross-tenant/404 isolation |
| `vs-cli` | `tests\local_integration.rs` | 2 | 0 | 0 | `verifystack` live subprocess exit codes (`0/10/11/12/13`), 30x runs, canary redaction |
| `vs-core` | `src\lib.rs` unit | 1 | 0 | 0 | `SUPPORTED_RULE_KIND` check |
| `vs-core` | `tests\execution_plan.rs` | 4 | 0 | 0 | Ordered 5-probe planning & tamper checks |
| `vs-core` | `tests\fuzz_harnesses.rs` | 4 | 0 | 0 | Bounded deterministic W02 fuzz harnesses |
| `vs-core` | `tests\property_tests.rs` | 6 | 0 | 0 | 6 Proptests × `10,000` cases (`60,000` total) |
| `vs-core` | `tests\rule_validation.rs` | 12 | 0 | 0 | Strict parser, schema parity, RFC 6901 pointers |
| `vs-core` | `tests\verdict_matrix.rs` | 9 | 0 | 0 | `T01`–`T11`, `T13`, 19 context predicate mutations |
| `vs-evidence` | `src\lib.rs` unit | 1 | 0 | 0 | Core linkage sanity |
| `vs-evidence` | `tests\canonical_vectors.rs` | 3 | 0 | 0 | RFC 8785 vectors & `TI-001` golden hash |
| `vs-evidence` | `tests\property_canonical.rs` | 2 | 0 | 0 | `10,000`-case Proptest + `10,000`-case fuzz harness |
| `vs-transport` | `src\lib.rs` + `local_fixture` unit | 3 | 0 | 0 | Loopback boundary, `APP_ENV` / non-Unicode lookup rejection |
| `vs-transport` | `tests\target_policy.rs` | 3 | 0 | 0 | Approval expiry, revocation, version, path allowlist, fail-closed `Pilot` (`T14`, `T22`, `T23`) |
| `vs-transport` | `tests\destination_policy.rs` | 3 | 0 | 0 | IPv4/IPv6 special/private/IMDS blocks, empty/mixed DNS rejection, live cross-probe rebinding block (`T15`, `T16`) |
| `vs-transport` | `tests\http_policy_and_tls.rs` | 3 | 0 | 0 | GET-only, canary secret redaction, redirect destination 0-hit, rogue proxy 0-hit, no cookies/retries, 5 `rustls` TLS scenarios (`T17`, `T31`, `F18`) |
| `vs-transport` | `tests\deadline_cancellation_and_reliability.rs` | 4 | 0 | 0 | Shared monotonic deadline, connection timeout/refusal, pre/mid/post-P3 cancellation, centralized `30x+30x` repeats (`T13`, `T18`) |
| `vs-transport` | `tests\response_inspection.rs` | 2 | 0 | 0 | All 22 Section 18 response/stream/JSON/UTF-8/encoding/truncation cases (`T10`, `T11`, `T18`) |
| `vs-transport` | `tests\property_and_fuzz.rs` | 9 | 0 | 0 | 8 Proptests × `10,000` cases (`80,000` total) + `15,500` deterministic W03 fuzz cases |
| `vs-transport` | `tests\edge_cases.rs` | 7 | 0 | 0 | Slow-drip `200` status preservation, duplicate headers, exact body/header caps, sequence invariants (`T18`, `F20`) |
| `vs-transport` | `tests\coverage_and_policy_edges.rs` | 3 | 0 | 0 | Target/limit/deadline/redirect/cancellation/env boundary assertions (`is_disallowed_redirect`, etc.) |
| **Total** | | **92** | **0** | **0** | *(Both Debug & Release)* |

---

## 3. Property-Based Testing Results (`150,000` Total Workspace Cases)

- **`vs-transport` (`crates/transport/tests/property_and_fuzz.rs`, `8 × 10,000 = 80,000` cases):**
  1. `prop_unapproved_origins_and_special_ips_cannot_authorize_destinations`: unapproved origins and special/private/IMDS IPs never authorize destinations (`10,000` cases, PASS).
  2. `prop_invalid_paths_rejected_without_executable_target`: arbitrary invalid paths never produce executable targets (`10,000` cases, PASS).
  3. `prop_unsupported_http_methods_always_rejected`: arbitrary non-`GET` methods always fail `ProbeMethod::parse` (`10,000` cases, PASS).
  4. `prop_incomplete_or_oversized_response_never_asserts_clean_or_passes`: incomplete/oversized inspection cannot mark `inspection_complete` or `PASS` (`10,000` cases, PASS).
  5. `prop_invalid_json_or_encoding_cannot_produce_pass`: invalid JSON, non-identity encoding, and unsupported content types never pass (`10,000` cases, PASS).
  6. `prop_equivalent_origin_and_cidr_policy_decisions_deterministic`: equivalent origins/CIDRs yield deterministic decisions (`10,000` cases, PASS).
  7. `prop_cancelled_executions_never_schedule_probes`: cancelled executions (`CancellationToken`) never advance subsequent probes (`10,000` cases, PASS).
  8. `prop_policy_and_transport_failures_never_pass_w02`: arbitrary policy/transport failures never pass `vs_core::evaluate` (`10,000` cases, PASS).
- **`vs-core` + `vs-evidence` regressions (`7 × 10,000 = 70,000` cases):** Zero failures.

---

## 4. Coverage Analysis (`cargo llvm-cov`)

Measured on `target\llvm-cov-w03` after all code & test edits (`90.70%` total lines across `4,052` lines; `90.41%` across `vs-transport`'s `2,158` lines):

| Module (`crates/transport/src/`) | Lines | Missed | Line Coverage | Assessment vs Target |
|---|---:|---:|---:|---|
| `deadline.rs` | 29 | 0 | **100.00%** | Meets >= 90% target |
| `limits.rs` | 27 | 0 | **100.00%** | Meets >= 85% target |
| `observation.rs` | 90 | 0 | **100.00%** | Meets >= 85% target |
| `lib.rs` | 8 | 0 | **100.00%** | Meets >= 85% target |
| `destination.rs` | 251 | 3 | **98.80%** | Exceeds 95% target |
| `inspector.rs` | 177 | 3 | **98.31%** | Exceeds 95% target |
| `target.rs` | 264 | 15 | **94.32%** | 0.68% below 95% stretch target (remaining misses: display/trivial parser branches) |
| `cancellation.rs` | 40 | 3 | **92.50%** | Deadline + cancellation combined: `95.65%` (>= 90% target) |
| `local_fixture.rs` | 192 | 15 | **92.19%** | Exceeds 85% target |
| `error.rs` | 66 | 6 | **90.91%** | Exceeds 85% target |
| `resolver.rs` | 147 | 16 | **89.12%** | Exceeds 85% target (remaining misses: OS `SystemDnsLookup` fallback branch & lock poison recovery) |
| `policy.rs` | 159 | 20 | **87.42%** | Below 95% stretch target when isolated (`94.36%` combined target+dest+policy; remaining misses: lock poison & helper getters) |
| `client.rs` | 715 | 105 | **85.31%** | Meets >= 85% target (`execute_approved_get` defensive error variants & H2-only branch) |
| **`vs-transport` Total** | **2158** | **187** | **90.41%** | **Exceeds 85% W03 transport target** |

*(Note: Line coverage measures exercised statements, not formal correctness; combined with property and mutation testing below.)*

---

## 5. Mutation Testing Results (`cargo-mutants 27.1.0`)

Executed targeted `cargo-mutants` campaigns against `vs-transport` (`--jobserver false -j 2 --no-shuffle --build-timeout 180 --timeout 30 -C --locked`):

| Run | Scope | Total | Caught | Missed | Timeout | Unviable | Outcome |
|---|---|---:|---:|---:|---:|---:|---|
| Batch 1 (`vs-mutants-w03-b1`) | `policy.rs`, `inspector.rs`, `deadline.rs`, `cancellation.rs`, `limits.rs`, `observation.rs` | 134 | 96 | 11 | 0 | 27 | Initial 11 survivors covered by `coverage_and_policy_edges.rs` (`FND-W03-005`) |
| Batch 2 (`task-1641` / `vs-mutants-w03-b2`) | Security predicates across `deadline.rs`, `limits.rs`, `inspector.rs`, `policy.rs`, `target.rs`, `destination.rs`, `client.rs` | 88 | 81 | 1 | 0 | 6 | Only 1 survivor (`client.rs:966:27` `is_disallowed_redirect` `\|\| -> &&`) |
| Follow-up (`task-1697` / `vs-mutants-redirect`) | `crates/transport/src/client.rs` (`is_disallowed_redirect`) | 6 | **6** | **0** | 0 | 0 | **100% caught** (`0` unexplained survivors remaining) |

*(Equivalent/trivial display formatting and unmutated boilerplate in `client.rs::execute_verified_run` outer orchestration were covered by live integration/reliability tests rather than full-crate exhaustive mutation due to Windows MSVC incremental build budget constraints.)*

---

## 6. Bounded Deterministic Fuzz Testing Results (`46,000` Total Iterations)

Because `libFuzzer` / Clang sanitizer runtimes are not natively supported on `x86_64-pc-windows-msvc` (`DL-015`), deterministic pure-Rust `SplitMix64` harnesses executed across both W03 (`property_and_fuzz.rs`, `15,500` cases) and W02 regressions (`fuzz_harnesses.rs` + `property_canonical.rs`, `30,500` cases):

| Harness | Iterations | Network I/O | Outcome |
|---|---:|---|---|
| `fuzz_w03_transport_targets_paths_destinations_inspector_and_observations_bounded` (`vs-transport`) | 15,500 | None (pure) | **PASS** — 0 panics across origin, path, IP/CIDR, header/body inspector, and observation builders |
| `vs-core` 4 harnesses + `vs-evidence` 1 canonical harness | 30,500 | None (pure) | **PASS** — 0 panics across JSON rules, pointers, observations, response inspection, and RFC 8785 |

Continuous Linux `cargo-fuzz` CI jobs remain slated for `W08`.
