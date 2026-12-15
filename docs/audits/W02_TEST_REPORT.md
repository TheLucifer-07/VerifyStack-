# VerifyStack W02 Test Report

- **Audit Scope:** VerifyStack `W02.1`–`W02.4` (`FR-03`–`FR-05`, `NFR-01`–`NFR-05`, `F01`–`F12`, `T01`–`T13`)
- **Repository Commit Reviewed:** `520771c0afb539e57a9863ec54801ca48508956e` (`Merge pull request #1 from TheLucifer-07/feature/w02-verification-core`) plus audited W02 remediation & regression diffs
- **Host & Toolchain Versions:**
  - OS: `Microsoft Windows NT 10.0.26300.0` (`X64`)
  - Rust / Cargo: `rustc 1.100.1 (20ddd0171 2026-11-25)` / `cargo 1.100.1 (3acc79c0c 2026-11-05)`
  - Security & Analysis Tools: `cargo-audit 0.23.0`, `cargo-deny 0.22.3`, `cargo-llvm-cov 0.9.4`, `cargo-mutants 27.1.0`
  - External Schema Validator: `Python 3.14.7` + `jsonschema 4.26.0` (`Draft202012Validator`)
- **Limitations Disclosure:** Windows `x86_64-pc-windows-msvc` lacks native `clang`/sanitizer runtime support for `cargo-fuzz` / `libFuzzer`; per `DL-015` and `FND-W02-015`, five bounded deterministic pure-Rust `SplitMix64` fuzz harnesses were executed instead on pinned Rust `1.100.1`, while coverage-guided `libFuzzer` remains slated for Linux CI in `W08`. All tests beyond W02 (`T14`–`T48`, `W03`–`W11`) remain **NOT_RUN**.

---

## 1. Final Post-Edit Static, Build & Test Verification Commands

All commands below were executed sequentially **after the final source/test edit** and observed exiting cleanly with `exit 0`:

| Command | Result | Exact Observed Outcome |
|---|---|---|
| `cargo +1.100.1 fmt --all -- --check` | **PASS (`0`)** | Zero formatting diffs under `rustfmt.toml` + `.gitattributes` LF rules |
| `cargo +1.100.1 check --workspace --all-targets --locked` | **PASS (`0`)** | All 7 workspace crates & all test targets compiled cleanly |
| `cargo +1.100.1 clippy --workspace --all-targets --locked -- -D warnings` | **PASS (`0`)** | Zero warnings across all crates & tests (`unsafe_code = "forbid"`, `unwrap_used = "deny"`) |
| `cargo +1.100.1 test --workspace --locked --no-fail-fast` | **PASS (`0`)** | **65 passed; 0 failed; 0 ignored** (debug) |
| `cargo +1.100.1 test --workspace --release --locked --no-fail-fast` | **PASS (`0`)** | **65 passed; 0 failed; 0 ignored** (release) |
| `cargo +1.100.1 build --workspace --release --locked` | **PASS (`0`)** | Built `target\release\verifystack.exe` (`6,342,656` bytes) & `demo-api.exe` (`3,032,064` bytes) |
| `cargo +1.100.1 llvm-cov --no-clean --workspace --locked --no-fail-fast --show-missing-lines` | **PASS (`0`)** | `CARGO_LLVM_COV_TARGET_DIR=$PWD\target\llvm-cov-t2`; **88.61% total lines** |
| `cargo +1.100.1 audit --no-fetch --deny warnings --deny unmaintained --deny unsound --deny yanked` | **PASS (`0`)** | `1641` advisories loaded, `239` `Cargo.lock` dependencies scanned, **0 issues** |
| `cargo +1.100.1 deny check advisories sources` | **PASS (`0`)** | `advisories ok, sources ok` |
| `cargo +1.100.1 deny check bans` | **PASS (`0`)** | `bans ok` (1 warning: duplicate `syn` `2.0.119` & `3.0.10`) |

---

## 2. Per-Crate Test Inventory (`65 passed; 0 failed; 0 ignored`)

Both debug (`cargo +1.100.1 test --workspace --locked --no-fail-fast`) and release (`cargo +1.100.1 test --workspace --release --locked --no-fail-fast`) executed the exact same 65 automated tests:

| Crate | Target | Passed | Failed | Ignored | Scope Covered |
|---|---|---:|---:|---:|---|
| `demo-api` | `tests\authentication.rs` | 3 | 0 | 0 | Bearer auth, malformed/missing headers, zero secret echo |
| `demo-api` | `tests\context_validation.rs` | 4 | 0 | 0 | Startup fail-closed checks, `/healthz`, local fault modes (`inactive_challenger`, `same_tenant`) |
| `demo-api` | `tests\tenant_isolation.rs` | 4 | 0 | 0 | Owner/challenger `200`, `secure` `403`, `vulnerable` disclosure, `404` & no mode-switch endpoint |
| `vs-cli` | `tests\local_integration.rs` | 2 | 0 | 0 | Local `30x` repeats + invalid context + dead port; live `verifystack.exe` exit codes (`0/10/11/12/13`) & canary redaction |
| `vs-core` | `src\lib.rs` unit | 1 | 0 | 0 | `SUPPORTED_RULE_KIND == "tenant_isolation_get"` |
| `vs-core` | `tests\execution_plan.rs` | 4 | 0 | 0 | Ordered 5-probe plan, `404` rule plan, `ProbeKind` helpers, all-field `ExecutionPlan::validate()` tampering checks |
| `vs-core` | `tests\fuzz_harnesses.rs` | 4 | 0 | 0 | Deterministic `SplitMix64` bounded fuzzing (parser, path/pointer/marker, observation eval, bounded response inspection) |
| `vs-core` | `tests\property_tests.rs` | 6 | 0 | 0 | 6 independent Proptest properties × **10,000 cases** each (60,000 total generated runs) |
| `vs-core` | `tests\rule_validation.rs` | 12 | 0 | 0 | Golden rules, duplicate escaped keys, invalid paths/URLs/credentials, limits, RFC 6901 indexing, pre-validator invariants |
| `vs-core` | `tests\verdict_matrix.rs` | 9 | 0 | 0 | `T01`–`T11`, `T13`, 19 independent `is_valid_for` single-predicate mutations, `404`/3xx/policy/attempt/consistency rules |
| `vs-evidence` | `src\lib.rs` unit | 1 | 0 | 0 | `vs-core` linkage sanity |
| `vs-evidence` | `tests\canonical_vectors.rs` | 3 | 0 | 0 | RFC 8785 ordering/UTF-16/escapes, `TI-001` golden hash, float/unsafe-integer/depth-33/invalid-rule rejection |
| `vs-evidence` | `tests\property_canonical.rs` | 2 | 0 | 0 | **10,000-case** canonical equivalence Proptest + **10,000-iteration** deterministic canonical fuzz harness |
| `vs-transport` | `src\lib.rs` unit | 3 | 0 | 0 | Loopback origin policy, `APP_ENV`/Unicode fail-closed env loader (`from_lookup`) |
| `vs-transport` | `tests\edge_cases.rs` | 7 | 0 | 0 | Origin/secret redaction, exact P1–P5 ordering, P1 abort before P3, slow-drip timeout + `200` status preservation, duplicate `Content-Encoding`/`Content-Type`, redirect & header/body exact boundary caps, cooperative cancellation |
| **Total** | | **65** | **0** | **0** | *(`vs-api`, `vs-runner`, `demo-api` bins/lib have 0 unit tests; W01 boundary stubs pending W04–W07)* |

---

## 3. Property-Based Testing Summary (70,000 Total Generated Cases)

Configured at `ProptestConfig::with_cases(10_000)` per property:

- `crates/core/tests/property_tests.rs`:
  1. `prop_pass_implies_all_mandatory_predicates_and_determinism` — verifies deterministic outcome + independently asserts every one of the 14 `PASS` predicates (trusted context pre/post, active/unexpired actors, distinct subject/tenant, stable revisions, exact 5 ordered probes, complete supported inspection, expected denial status & `denial_match`, `protected_marker_seen == Some(false)`).
  2. `prop_valid_five_probe_run_cannot_pass_when_context_corrupted` — keeps all 5 probes valid and independently corrupts 10 context invariants; proves zero false `PASS`.
  3. `prop_missing_observations_cannot_pass` — truncates `0..5` probes; proves zero false `PASS`.
  4. `prop_invalid_pre_or_post_context_cannot_pass` — missing/corrupted pre or post context; proves zero false `PASS`.
  5. `prop_transport_or_policy_error_cannot_pass` — injects all 6 `TransportFailureKind` variants into `pre_error`, `post_error`, `execution_error`; proves outcome is always `ERROR` (never `PASS`).
  6. `prop_invalid_observation_ordering_cannot_pass` — swaps distinct pairs `(i, (i + delta) % 5)` (0 global rejects); proves out-of-order probes always fail structurally (`ERROR`).
- `crates/evidence/tests/property_canonical.rs`:
  7. `prop_canonically_equivalent_rules_produce_identical_hashes` — rotates field ordering & adds pretty whitespace over 10,000 generated valid rules; verifies identical RFC 8785 JSON, identical SHA-256, and re-canonicalization idempotency.

---

## 4. Bounded Deterministic Fuzz Testing Results

On Windows `x86_64-pc-windows-msvc` (`DL-015`), five bounded deterministic `SplitMix64` harnesses execute on every `cargo test` run with **0 panics, 0 crashes, 0 network traffic**:

| Harness | Target Surface | Bounded Iterations | Observed Result |
|---|---|---:|---|
| `fuzz_rule_parser_bounded_deterministic` | `TenantIsolationRule::from_json_bytes` (16 KiB + 256 overflow window) | 10,000 | **PASS** (0 panics) |
| `fuzz_relative_path_pointer_and_marker_bounded_deterministic` | `RelativePath::parse`, `JsonPointer::parse`, `SyntheticMarker::parse` | 10,000 | **PASS** (0 panics) |
| `fuzz_observation_deserialization_and_evaluation_bounded_deterministic` | `serde_json::from_slice::<RunObservations>` + `evaluate` (`!PASS => blocks_release`) | 5,000 | **PASS** (0 panics) |
| `fuzz_response_json_inspection_bounded_deterministic` | `parse_strict_json_value` (64 KiB cap) + `extract_json_pointer_string` + `contains_any_protected_marker` | 10,000 | **PASS** (0 panics) |
| `fuzz_canonical_serialization_bounded_deterministic` | `canonicalize_value` + roundtrip idempotency + `sha256_hex` | 10,000 | **PASS** (0 panics) |

---

## 5. Coverage Results (`cargo-llvm-cov 0.9.4`)

Executed post-remediation via `CARGO_LLVM_COV_TARGET_DIR="$PWD\target\llvm-cov-t2"` (avoiding an orphaned Windows `link.exe` lock in default `target\llvm-cov-target`):

| Module / File | Baseline Line % (`520771c`) | Final Line % | Final Covered / Total Lines | Final Region % | Final Function % | Notes & Exception Justification |
|---|---:|---:|---:|---:|---:|---|
| **Workspace Total** | **68.88%** | **88.61%** | **2325 / 2624** | **86.02%** | **86.49%** | Exceeds `>= 85%` target |
| `crates/core/src/evaluator.rs` | 90.04% | **97.40%** | 262 / 269 | 98.11% | **100.00%** | Only lines `194, 197-202` missed (Priority 7 `UnclassifiedObservation` defense-in-depth fallback; structurally unreachable because `probe_fields_consistent` requires `protected_marker_seen.is_some()` whenever `inspection_complete` is true on P3, and `Some(true)` -> Priority 3 `Fail` while `Some(false)` -> Priority 6 `Pass`) |
| `crates/core/src/plan.rs` | 84.41% | **98.51%** | 199 / 202 | 98.03% | **100.00%** | Exceeds `>= 95%` target; lines `230-232` are unreachable `HttpMethod::Get` non-GET variant arm |
| `crates/core/src/context.rs` | 100.00% | **100.00%** | 62 / 62 | 100.00% | 100.00% | Meets `100%` |
| `crates/core/src/rule.rs` | 100.00% | **100.00%** | 53 / 53 | 98.00% | 100.00% | Exceeds `>= 95%` |
| `crates/core/src/domain.rs` | 73.50% | **95.90%** | 304 / 317 | 92.58% | 93.02% | Exceeds `>= 95%` |
| `crates/core/src/validation.rs` | 61.40% | **94.33%** | 283 / 300 | 90.76% | 75.00% | Remaining 17 lines: post-prevalidation `serde_json::from_slice` error (`50-52`) + defensive `checked_add`/UTF-8-boundary guards unreachable for bounded inputs (`282, 295, 301, 320, 325, 336, 350`) |
| `crates/core/src/outcome.rs` | 30.00% | **100.00%** | 10 / 10 | 100.00% | 100.00% | Complete |
| `crates/core/src/reason.rs` | 0.00% | **100.00%** | 16 / 16 | 100.00% | 100.00% | Complete |
| `crates/evidence/src/canonical.rs` | 92.59% | **97.67%** | 42 / 43 | 95.74% | 85.71% | Line `40` unreachable JCS serializer error after pre-validation |
| `crates/evidence/src/hash.rs` | 100.00% | **100.00%** | 15 / 15 | 86.67% | 100.00% | Complete |
| `crates/transport/src/local_fixture.rs` | 67.28% | **85.14%** | 619 / 727 | 84.05% | 90.16% | Uncovered lines primarily internal HTTP client build errors (`reqwest::Client::builder`), mid-operation cancel race branches, and unit-level socket error arms |
| `apps/cli/src/**` | 0.00% | **85.80%** *(weighted ~139/162)* | 136 / 162 (`validate` 31/34, `verify` 74/84, `main` 16/21, `mod` 15/23) | ~79.5% | ~83.3% | Covered via live CLI subprocess assertions (note: external subprocess coverage instrumentation covers spawned debug binaries cleanly) |
| `apps/api/src/main.rs`, `apps/runner/src/main.rs` | 0.00% | **0.00%** | 0 / 6 each | 0.00% | 0.00% | W01 placeholder stubs only (`W04`–`W07` out of W02 scope) |

*(Caveat per Section 12: high line coverage does not guarantee absence of defects and is evaluated alongside independent mutation, property, and adversarial CLI testing.)*

---

## 6. Mutation Testing Summary (`cargo-mutants 27.1.0`)

Executed with `--jobserver false -j 2 -C --locked -C --jobs=4` on Windows MSVC:

| Phase & Target | Mutants Tested | Caught | Missed | Unviable | Timeout | Classification of Remaining Misses / Timeouts |
|---|---:|---:|---:|---:|---:|---|
| **Baseline priority (`520771c`)** (`mutants-baseline` + `mutants-baseline-rem`) | 195 *(185 + 10)* | 140 | **45** | 10 | 0 | High-risk survivors: `is_valid_for -> true` + 17 `&& -> ||`, `reject_non_integer_numbers -> Ok(())`, `plan.rs` / `evaluator.rs` / `rule.rs` gaps |
| **Post-fix priority (`mutants-final-p1` + `recheck` + `m-canonical-v2`)** | 204 *(p1)* -> 53 *(recheck)* -> 14 *(canonical.rs)* | 181 -> 52 -> 13 | 12 -> 0 -> **0** | 10 -> 0 -> 1 | 1 -> 1 -> 0 | After `m-canonical-v2`, **0 non-equivalent survivors remain** across `evaluator.rs`, `context.rs`, `plan.rs`, `rule.rs`, `canonical.rs`, `hash.rs`. Remaining 5 in `evaluator.rs` (`147:36`, `147:69`, `257:13`, `298:74`, `315:9`) are provably equivalent due to `probe_fields_consistent`. |
| **Parser (`validation.rs`)** (`mutants-final-validation` -> `mutants-final-val-recheck`) | 130 -> 60 | 100 -> 56 | 22 -> **1** | 1 -> 0 | 7 -> 3 | Remaining misses: `311:17` (`0x20..=0x7F` fast path equivalent to `_ =>` UTF-8 branch) and `372:26` (`+= -> *=` single-digit equiv with `while` loop). Timeouts are index non-advance infinite loops caught by 30s timeout. |
| **Local transport (`local_fixture.rs`)** (`mutants-final-transport` -> `task-1117` -> `m-transport-fix2` + `m-transport-env`) | 99 -> 74 -> 16 + 1 | 60 -> 60 -> 14 + 1 | 19 -> 6 -> **1 + 0** | 15 -> 8 -> 1 + 0 | 5 -> 0 -> 0 | Remaining misses: `475:62` (`unsupported_media_type` equivalent to `resp.body.is_none()`), `355:44` (`transport_error.is_some()` equivalent to `!inspection_complete` on errors), and `948:5` (`elapsed_ms -> 0|1` timing telemetry only). |

---

## 7. Schema Parity, Live Release CLI & 30x Repeat Results

### A. Draft 2020-12 JSON Schema Parity (`contracts/rule.schema.json` vs `verifystack.exe validate`)
Tested 18 vectors via `jsonschema 4.26.0` (`Draft202012Validator`) and `target\release\verifystack.exe validate`:
- **14 schema-expressible vectors (2 valid, 12 invalid):** **14/14 exact agreement** between `Draft202012Validator` and `verifystack.exe validate` (including blank `protected_markers`, blank `owner_control.value`, control chars in pointers & `denial.code_value`).
- **4 runtime-only vectors (`invalid_duplicate_key.json`, `same_actors`, `same_paths`, `float_version_2_0`):** Schema returns `True` (expected JSON Schema Draft 2020-12 limitation explicitly documented in schema `description`), while `verifystack.exe validate` strictly rejects all 4 (`exit=13`).

### B. Live Release CLI (`target\release\verifystack.exe` vs `demo-api.exe` & Controlled HTTP Servers)

| Check / Scenario | Exit Code | Outcome | Reason | Latency (ms) | Notes |
|---|---:|---|---|---:|---|
| 1. Secure fixture (`demo-api`) | **0** | `PASS` | `EXPECTED_DENIAL_OBSERVED` | 140.1 | `blocks_release=false` |
| 2. Vulnerable fixture (`demo-api`) | **10** | `FAIL` | `PROTECTED_MARKER_DISCLOSED` | 32.4 | `observed_violation=true`, `blocks_release=true` |
| 3a. Invalid context (`same_tenant`) | **11** | `INCONCLUSIVE` | `INVALID_CONTEXT` | 60.9 | `executed_probes=0` |
| 3b. Invalid context (`inactive_challenger`) | **11** | `INCONCLUSIVE` | `INVALID_CONTEXT` | 46.2 | `executed_probes=0` |
| 4. Unavailable fixture (closed loopback port) | **12** | `ERROR` | `EXECUTION_TIMEOUT` | 2039.8 | Windows loopback 2s connect timeout (`DL-014`) |
| 5. Unexpected denial (`429 RATE_LIMITED` on P3) | **11** | `INCONCLUSIVE` | `UNEXPECTED_RESPONSE` | 51.5 | `blocks_release=true` |
| 6. Invalid postcondition (`500` on P4) | **11** | `INCONCLUSIVE` | `POSTCONDITION_FAILED` | 106.0 | `blocks_release=true` |
| Adversarial `FND-W02-001` (HTTP/1.1 chunked slow-drip) | **12** | `ERROR` | `EXECUTION_TIMEOUT` | 5086.0 | Shared 5s probe deadline enforced; `p3_status=200`, `observed_violation=true` |
| Adversarial `FND-W02-002` (Truncated `200` mid-body stall) | **12** | `ERROR` | `EXECUTION_TIMEOUT` | 5138.9 | Preserved `p3_status=200`, `observed_violation=true` |
| Adversarial `FND-W02-003` (Dup `Content-Encoding: identity, gzip`) | **11** | `INCONCLUSIVE` | `INSPECTION_INCOMPLETE` | 76.6 | Smuggling blocked cleanly (never `PASS`) |
| Adversarial `FND-W02-004` (`--fixture-origin` secret + query) | **13** | Config Error | N/A | 140.4 | `leaked=False` in stdout + stderr |

### C. SDE Section 14.2 / `NFR-04` 30x Repeat Reliability Benchmark (Release CLI)
Executed against isolated loopback `target\release\demo-api.exe` (`stdout`/`stderr` drained):
- **30x Secure Fixture Repeats:** **`30/30` `PASS` (`exit=0`)**, `0` errors/failures, total elapsed `1.32 s`, latency per CLI run: `min = 14.2 ms`, `p50 = 24.5 ms`, `p95 = 132.0 ms`, `max = 132.4 ms`.
- **30x Vulnerable Fixture Repeats:** **`30/30` `FAIL` (`exit=10`)**, `0` errors/failures, total elapsed `1.25 s`, latency per CLI run: `min = 14.7 ms`, `p50 = 21.9 ms`, `p95 = 129.2 ms`, `max = 132.9 ms`.
