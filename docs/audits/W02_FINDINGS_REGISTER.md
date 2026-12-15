# VerifyStack W02 Findings Register

- **Audit Scope:** VerifyStack `W02.1`–`W02.4` (`FR-03`–`FR-05`, `NFR-01`–`NFR-05`, `F01`–`F12`, `T01`–`T13`)
- **Baseline Commit Reviewed:** `520771c0afb539e57a9863ec54801ca48508956e` (`Merge pull request #1 from TheLucifer-07/feature/w02-verification-core`)
- **Toolchain & Host:** `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`, `Microsoft Windows NT 10.0.26300.0` (`X64`)
- **Last Updated:** 2026-12-15 (Post-Remediation & Independent Retest)
- **Status Note:** All 13 confirmed W02 findings (`FND-W02-001`–`FND-W02-013`) were remediated within existing crate boundaries, covered by independent regression/property/CLI/mutation tests, and retested against debug & release workspace builds, `cargo-llvm-cov`, `cargo-mutants`, and live release `verifystack.exe` + `demo-api.exe` runs. `FND-W02-014` and `FND-W02-015` remain documented scope/platform boundaries (`W03` / `W08`).

---

## Summary Table

| ID | Severity | Category | Component / File | Status |
|---|---|---|---|---|
| `FND-W02-001` | Medium | Confirmed Bug (Timeout Budget) | `crates/transport/src/local_fixture.rs` | Remediated & Retested |
| `FND-W02-002` | High | Confirmed Bug (Verification Integrity) | `crates/transport/src/local_fixture.rs` | Remediated & Retested |
| `FND-W02-003` | Medium | Confirmed Bug (Header Inspection) | `crates/transport/src/local_fixture.rs` | Remediated & Retested |
| `FND-W02-004` | Medium | Confirmed Bug (Credential Hygiene) | `crates/transport/src/local_fixture.rs`, `apps/cli/src/commands/verify.rs` | Remediated & Retested |
| `FND-W02-005` | High | Confirmed Bug (Domain Invariant) | `crates/core/src/plan.rs` | Remediated & Retested |
| `FND-W02-006` | High | Confirmed Bug (Canonicalization Collision) | `crates/evidence/src/canonical.rs` | Remediated & Retested |
| `FND-W02-007` | Medium | Confirmed Bug (Context Distinctness) | `crates/core/src/context.rs` | Remediated & Retested |
| `FND-W02-008` | Medium | Confirmed Bug (Observation Consistency) | `crates/core/src/evaluator.rs` | Remediated & Retested |
| `FND-W02-009` | Medium | Confirmed Bug (DoS Complexity & Pointer Strictness) | `crates/core/src/validation.rs` | Remediated & Retested |
| `FND-W02-010` | Medium | Confirmed Bug / Ambiguity (Cancellation, Env Vars, 3xx) | `crates/transport/src/local_fixture.rs` | Remediated & Retested (`DL-012`) |
| `FND-W02-011` | Low | Confirmed Bug (Schema/Runtime Divergence) | `contracts/rule.schema.json` | Remediated & Retested |
| `FND-W02-012` | Medium | Confirmed Bug (Windows Test Failure & Formatting EOL) | `apps/cli/tests/local_integration.rs`, `.gitattributes` | Remediated & Retested (`DL-014`) |
| `FND-W02-013` | Medium | Confirmed Gap (Missing Regression & CLI Binary Tests) | `apps/cli/tests/local_integration.rs`, `crates/core/tests/*`, `crates/transport/tests/edge_cases.rs`, `docs/PROGRESS.md` | Remediated & Retested |
| `FND-W02-014` | Informational | Design Limitation (W03 Egress & Header Caps) | `crates/transport/src/local_fixture.rs` | Documented Limitation (`SC-002`, `UD-07`) |
| `FND-W02-015` | Informational | Later-Phase Requirement (Windows MSVC `libFuzzer` / W03–W11) | Tooling / Workspace Scope | Documented Boundary (`DL-015`) |

---

## Detailed Findings

### `FND-W02-001` — Slow-Drip HTTP Response Bypasses 5-Second Per-Probe Timeout

- **Severity:** Medium
- **Classification:** Confirmed Bug
- **Location:** `crates/transport/src/local_fixture.rs:537-538`, `crates/transport/src/local_fixture.rs:559`, `crates/transport/src/local_fixture.rs:629-636`
- **Affected Requirements:** `NFR-05`, `F20`, `T18`, SDE Section 6.2 (`"full GET timeout 5 s"`)
- **Description:** `LocalFixtureRunner::bounded_get` enforces `probe_timeout` (`5 s`) on initial header receipt (`client.execute(req)`), and then starts a fresh `self.config.probe_timeout` (`5 s`) timeout on every individual `response.chunk()` call in the body read loop.
- **Root Cause:** Per-chunk timeout uses `self.config.probe_timeout.min(deadline.saturating_duration_since(now_loop))` rather than computing a single `probe_deadline = deadline.min(started + self.config.probe_timeout)` shared across headers and all body chunks.
- **Impact:** A slow or adversarial target dripping small chunks every `< 5 s` can hold a single probe open up to the entire `45 s` run deadline instead of failing at `5 s`.
- **Reproduction (Controlled Synthetic Input):** Served `200 OK` JSON on P3 from a local loopback HTTP fixture emitting 15-byte chunks every `1.5 s` (`~7.5 s` total body transfer). `verifystack.exe verify --local --rule rules/TI-001.json --fixture-origin http://127.0.0.1:<port>` completed in `7.70 s` (`exit=10`, `FAIL`) instead of timing out at `5 s`.
- **Recommended Remediation:** Compute `let probe_deadline = deadline.min(started + self.config.probe_timeout);` once at the beginning of `bounded_get`, check `Instant::now() >= probe_deadline`, and bound both header wait and every `response.chunk()` call against `probe_deadline`.
- **Regression Test:** `crates/transport/tests/edge_cases.rs::slow_drip_response_enforces_single_probe_timeout_and_preserves_200_status`
- **Retest Result:** **PASS** — Unit HTTP test completed `< 1.6 s` with 600 ms `probe_timeout` (`outcome = ERROR`, `reason = EXECUTION_TIMEOUT`, `p3.status = Some(200)`, `observed_violation = true`, `violation_kind = Some(DenialStatusViolation)`). Live release `verifystack.exe` slow-drip HTTP/1.1 retest aborted in `5086.0 ms` (`exit = 12`, `ERROR / EXECUTION_TIMEOUT`, `p3.status = 200`, `observed_violation = true`).

---

### `FND-W02-002` — Truncated 2xx Response on Mid-Body Timeout/Stream Error Discards Violation Status

- **Severity:** High
- **Classification:** Confirmed Bug
- **Location:** `crates/transport/src/local_fixture.rs:508-524`, `crates/transport/src/local_fixture.rs:623-651`
- **Affected Requirements:** `FR-05`, `NFR-01`, `F06`, `T10`, SDE Section 5.4 (`"A truncated 2xx still establishes the status observation; if execution itself fails use ERROR with observed violation if available"`)
- **Description:** When `bounded_get` receives `200 OK` HTTP headers and subsequently hits a mid-body timeout or stream error during `response.chunk()`, it returns `Err(TransportFailureKind)` and loses the already-observed HTTP `status`.
- **Root Cause:** `bounded_get` returns `Result<BoundedResponse, TransportFailureKind>`, which carries no `status` on error, and `execute_probe` sets `status: None` whenever `bounded_get` returns `Err(...)`.
- **Impact:** A deliberately or accidentally broken endpoint that sends `200 OK` on cross-tenant probe P3 and stalls or resets mid-body produces `ERROR / EXECUTION_TIMEOUT` with `observed_violation = false`, `violation_kind = null`, and `p3.status = null`, suppressing evidence of the forbidden `2xx` status.
- **Reproduction (Controlled Synthetic Input):** Served `200 OK` (`Content-Type: application/json`, `Content-Length: 200`), wrote 18 bytes (`{"id":"inv_b_001"`), and stalled for `6.0 s`. `verifystack.exe verify --local` returned `exit=12`, `outcome=ERROR`, `reason=EXECUTION_TIMEOUT`, `observed_violation=false`, `p3.status=null`.
- **Recommended Remediation:** Return a structured error payload from `bounded_get` carrying `status: Option<u16>` when headers were already parsed before the mid-body `Timeout` or `NetworkError`, and populate `ProbeObservation.status = status` alongside `transport_error = Some(err)`.
- **Regression Test:** `crates/transport/tests/edge_cases.rs::slow_drip_response_enforces_single_probe_timeout_and_preserves_200_status` and `crates/core/tests/verdict_matrix.rs::t08_t10_unexpected_denial_and_incomplete_inspection_return_inconclusive`
- **Retest Result:** **PASS** — `BoundedGetError::with_status` retains `status: Some(200)` on mid-body `Timeout` and `NetworkError`. Live release `verifystack.exe` truncated-`200` retest returned `exit = 12`, `ERROR / EXECUTION_TIMEOUT`, `p3.status = 200`, `observed_violation = true`.
- **Remaining Risk:** None for `2xx` status retention; body-level marker detection on incomplete JSON remains `None` per SDE Section 6.2.

---

### `FND-W02-003` — Multi-Header `Content-Encoding` and `Content-Type` Smuggling Bypass

- **Severity:** Medium
- **Classification:** Confirmed Bug
- **Location:** `crates/transport/src/local_fixture.rs:584-612`
- **Affected Requirements:** `F19`, `T10`, `T18`, SDE Section 6.2
- **Description:** `bounded_get` uses `response.headers().get(CONTENT_ENCODING)` and `response.headers().get(CONTENT_TYPE)`, which inspect only the first header value when multiple headers with the same name are present, and only splits on `;` rather than checking comma-separated tokens or multiple header occurrences.
- **Root Cause:** Single-header `.get(...)` lookup ignores subsequent `Content-Encoding` or `Content-Type` headers.
- **Impact:** A target sending `Content-Encoding: identity` followed by `Content-Encoding: gzip` (or conflicting `Content-Type` headers) passes the identity/media-type guard and can yield `PASS` (`exit=0`) instead of `INCONCLUSIVE / INSPECTION_INCOMPLETE`.
- **Reproduction (Controlled Synthetic Input):** Local HTTP server returned `403` JSON with `Content-Encoding: identity` and a second header `Content-Encoding: gzip` on P3. `verifystack.exe verify --local` returned `exit=0`, `outcome=PASS`, `reason=EXPECTED_DENIAL_OBSERVED`.
- **Recommended Remediation:** Inspect all values via `response.headers().get_all(...)`: reject if any `Content-Encoding` header is non-UTF-8 or has any value other than `"identity"` (or `>1` distinct encoding), and require exactly one `Content-Type` header whose media type is `application/json`.
- **Regression Test:** `crates/transport/tests/edge_cases.rs::duplicate_content_encoding_or_content_type_prevents_pass_and_redirects_classify_correctly` and `transport_enforces_header_body_caps_same_origin_302_and_empty_encodings`
- **Retest Result:** **PASS** — Both duplicate `Content-Encoding` (`identity` + `gzip`), empty `Content-Encoding`, and duplicate `Content-Type` (`application/json` + `text/html`) yield `INCONCLUSIVE / INSPECTION_INCOMPLETE`. Live release `verifystack.exe` `dup_ce` retest exited `11` (`INCONCLUSIVE / INSPECTION_INCOMPLETE`).
- **Remaining Risk:** None for post-parse header inspection; raw wire pre-parse header byte caps remain a W03 spike deliverable (`FND-W02-014`).

---

### `FND-W02-004` — Raw URL Credentials/Queries Exposed in Origin Validation Errors

- **Severity:** Medium
- **Classification:** Confirmed Bug
- **Location:** `crates/transport/src/local_fixture.rs:108-114`, `crates/transport/src/local_fixture.rs:138-166`, `apps/cli/src/commands/verify.rs:51-54`, `apps/cli/src/commands/verify.rs:116-127`
- **Affected Requirements:** `NFR-03`, `F29`, SDE Sections 4 and 6.3
- **Description:** When `--fixture-origin` or `LOCAL_FIXTURE_ORIGIN` fails validation (including when it contains embedded credentials, invalid syntax, or query tokens), `TransportConfigError::InvalidOriginUrl` and `TransportConfigError::UnapprovedOrigin` include `raw_origin` verbatim, which the CLI prints to stdout JSON and stderr.
- **Root Cause:** `LocalTransportConfig::for_local_origin` stores `raw_origin.to_owned()` directly in error variants without redacting userinfo, query strings, or fragments.
- **Impact:** Embedded URL passwords or query tokens passed via misconfigured environment variables or CLI inputs are echoed into CLI output and terminal logs.
- **Reproduction (Controlled Synthetic Input):** Executed `verifystack.exe verify --local --rule rules/TI-001.json --fixture-origin http://admin:<test-secret>@127.0.0.1:8081`; command exited `13` and echoed the raw `<test-secret>` string in both `stdout` JSON and `stderr`.
- **Recommended Remediation:** Sanitize/redact URL userinfo (`username:password@` -> `[REDACTED]@`), query strings (`?...` -> `?[REDACTED]`), and fragments (`#...` -> `#[REDACTED]`) before constructing `TransportConfigError` strings; for unparseable URLs containing `@` or `://`, emit only a redacted summary without raw secret material.
- **Regression Test:** `crates/transport/tests/edge_cases.rs::redacts_secrets_from_origin_errors_and_local_secret_debug`, `transport_enforces_header_body_caps_same_origin_302_and_empty_encodings`, and `apps/cli/tests/local_integration.rs::cli_binary_validates_rules_and_enforces_exact_exit_codes_and_redaction`
- **Retest Result:** **PASS** — `redact_origin_for_error` replaces userinfo, query, and fragment with `[REDACTED]`; verified in unit/integration tests and live release CLI check (`exit = 13`, zero secret leakage in stdout/stderr, `0` non-equivalent survivors on `redact_origin_for_error`).
- **Remaining Risk:** Callers passing secrets via CLI flags (`--fixture-origin`) could still expose arguments in OS process lists; CLI docs/help prohibit secrets in CLI arguments.

---

### `FND-W02-005` — `ExecutionPlan::validate()` Omits Control, Denial, Marker, and `rule_sha256` Checks

- **Severity:** High
- **Classification:** Confirmed Bug
- **Location:** `crates/core/src/plan.rs:188-275`
- **Affected Requirements:** `FR-03`, `FR-05`, `NFR-01`, SDE Sections 5.1 and 5.4
- **Description:** `ExecutionPlan` derives `Deserialize` and exposes `pub` fields, yet `ExecutionPlan::validate()` checks only actor/path distinctness, `cross_path`, `pre_context_required`/`post_context_required`, and probe step alignment. It does not call `owner_control.validate()`, `challenger_control.validate()`, `denial.validate()`, does not validate `protected_markers` (`1..=8`, unique), and does not validate `rule_sha256` format when `Some(...)`.
- **Root Cause:** Validation logic in `TenantIsolationRule::validate()` was not fully replicated in `ExecutionPlan::validate()`.
- **Impact:** A deserialized or constructed `ExecutionPlan` with empty `protected_markers: []`, `owner_control.status = 500`, blank `denial.code_value`, or malformed `rule_sha256` passes `plan.validate()` and `evaluate(&plan, &obs)` instead of failing closed with `ERROR / INVALID_OBSERVATIONS`.
- **Reproduction (Controlled Synthetic Input):** Inspecting `plan.rs:188-275` confirms `evaluate()` calls `plan.validate()` (line 52 of `evaluator.rs`), which never checks `protected_markers.is_empty()`, `owner_control.validate()`, `challenger_control.validate()`, `denial.validate()`, or `rule_sha256`.
- **Recommended Remediation:** Invoke `owner_control.validate("owner_control")?`, `challenger_control.validate("challenger_control")?`, `denial.validate()?`, validate `protected_markers` (`1..=MAX_PROTECTED_MARKERS` and unique), and validate `rule_sha256` (64 lowercase hex chars when `Some`) inside `ExecutionPlan::validate()`.
- **Regression Test:** `crates/core/tests/execution_plan.rs::plan_validation_rejects_every_field_tampering_variant` and `probe_kind_helpers_and_404_plan_match_sde_contract`
- **Retest Result:** **PASS** — `ExecutionPlan::validate()` now delegates to `validate_controls_and_markers(...)` and checks `is_valid_sha256_hex(...)`; all tampering variants fail with `CoreError` (`evaluate` returns `ERROR / INVALID_OBSERVATIONS`), and post-fix `plan.rs`/`rule.rs` mutation checks achieved 0 missed mutants.
- **Remaining Risk:** None.

---

### `FND-W02-006` — `vs-evidence` Allows Integers Outside IEEE-754 Safe Range, Causing Silent `f64` Rounding Collisions

- **Severity:** High
- **Classification:** Confirmed Bug
- **Location:** `crates/evidence/src/canonical.rs:41-48` (and `serde_json_canonicalizer 0.4.1` `src/jcs.rs:133-192`)
- **Affected Requirements:** `FR-03`, `FR-11`, `F47`, `T24`, SDE Section 9.1 (`"Canonicalize with RFC 8785-compatible implementation [R6], restrict numeric values to interoperable integer ranges"`)
- **Description:** `reject_non_integer_numbers` rejects `f64` values with fractional parts or out-of-`u64`/`i64` bounds, but accepts `i64`/`u64` integers beyond `±(2^53 - 1)` (`±9_007_199_254_740_991`). Inspection of `serde_json_canonicalizer 0.4.1` (`src/jcs.rs:133-192`) confirms its `write_i64` and `write_u64` methods cast integers directly via `value as f64`.
- **Root Cause:** Missing interoperable integer range check (`-(2^53 - 1)..=(2^53 - 1)`, RFC 7493 Section 2.2) before invoking `serde_json_canonicalizer::to_string`.
- **Impact:** Distinct 64-bit integers such as `9_007_199_254_740_992` and `9_007_199_254_740_993` are silently rounded to `9007199254740992` and produce identical canonical JSON and identical SHA-256 hashes; values also lose precision in JavaScript consumers (`frontend/`).
- **Reproduction (Controlled Synthetic Input):** Source inspection of `canonical.rs:41-48` and `serde_json_canonicalizer-0.4.1/src/jcs.rs:136,182` confirms `write_i64`/`write_u64` cast `value as f64` without range rejection in `canonical.rs`.
- **Recommended Remediation:** Enforce interoperable integer bounds `[-9_007_199_254_740_991, 9_007_199_254_740_991]` (and bounded nesting depth `MAX_JSON_DEPTH = 32`) in `reject_non_integer_numbers`, returning a dedicated `EvidenceError::IntegerOutOfInteroperableRange` error for out-of-range integers.
- **Regression Test:** `crates/evidence/tests/canonical_vectors.rs::rejects_floats_unsafe_integers_and_excessive_nesting_and_checks_rfc_escapes`
- **Retest Result:** **PASS** — Iterative `validate_canonical_value` rejects integers outside `[-(2^53 - 1), 2^53 - 1]`, rejects floats/exponents beyond integer representation and `> i64::MAX`, enforces depth `<= 32`, and post-fix `canonical.rs` mutation check (`14` mutants) scored `13 caught, 1 unviable, 0 missed`.
- **Remaining Risk:** None for canonicalization of compliant artifacts; all W02 rule integers (`schema_version`, `status`) and practical `latency_ms` values fit well within `2^53 - 1`.

---

### `FND-W02-007` — `ContextSnapshot` Identity Comparison Ignores Leading/Trailing Whitespace

- **Severity:** Medium
- **Classification:** Confirmed Bug
- **Location:** `crates/core/src/context.rs:42-59`, `crates/core/src/context.rs:74-83`
- **Affected Requirements:** `FR-02`, `FR-05`, `F03`, `T06`, SDE Sections 5.1–5.2
- **Description:** `ContextSnapshot::is_valid_for` and `has_distinct_tenants` check `.trim().is_empty()` for non-emptiness, but compare raw untrimmed values (`self.owner.tenant_id != self.challenger.tenant_id`, `self.owner.subject != self.challenger.subject`, and revisions). Additionally, `ContextObservation::revisions_match` does not enforce non-empty/trimmed equality or agreement between owner and challenger within the same snapshot.
- **Root Cause:** Asymmetry between `.trim().is_empty()` checks and untrimmed string equality checks.
- **Impact:** Whitespace-padded identical tenant or subject identifiers (e.g., `"tenant_b"` vs `"tenant_b "`) pass distinctness validation instead of triggering `INCONCLUSIVE / INVALID_CONTEXT`.
- **Reproduction (Controlled Synthetic Input):** Code inspection of `context.rs:42-59`: `owner.tenant_id = "tenant_b"` and `challenger.tenant_id = "tenant_b "` satisfies `!trim().is_empty()` and `owner.tenant_id != challenger.tenant_id`.
- **Recommended Remediation:** Reject identifiers/revisions containing control characters or leading/trailing whitespace (or compare trimmed values and disallow whitespace-padded mismatches), and enforce non-empty internal consistency in `revisions_match()`.
- **Regression Test:** `crates/core/tests/verdict_matrix.rs::every_context_predicate_is_independently_required_with_all_five_probes_valid` (19 single-predicate mutations with all 5 valid probes retained) and `crates/core/tests/property_tests.rs::prop_valid_five_probe_run_cannot_pass_when_context_corrupted` (10,000 cases)
- **Retest Result:** **PASS** — Leading/trailing whitespace padding and ASCII control chars fail `is_clean_non_empty`/`are_clean_distinct`/`are_clean_equal`; `context.rs` has `100.00%` line coverage (`62/62`) and 0 missed mutants.
- **Remaining Risk:** Case sensitivity or canonical alias equivalence across external IdPs remains governed by the W04 identity adapter contract.

---

### `FND-W02-008` — Incomplete Contradictory-Observation and `attempt_id` Checks in Evaluator

- **Severity:** Medium
- **Classification:** Confirmed Bug
- **Location:** `crates/core/src/evaluator.rs:198-272`
- **Affected Requirements:** `FR-05`, `NFR-01`, SDE Section 5.4
- **Description:** `validate_observation_structure` and `probe_fields_consistent` leave four contradictory states unrejected:
  1. On `P3`, `denial_match == Some(true)` checks `matches!(obs.status, Some(403 | 404))` rather than `obs.status == Some(plan.denial.status.as_u16())` (allowing `status: Some(403), denial_match: Some(true)` on a `404` rule).
  2. When `transport_error.is_none()`, `obs.status.is_none()` is accepted.
  3. When `!obs.inspection_complete`, `obs.transport_error.is_none() && !obs.truncated_or_malformed && !obs.unsupported_media_type` is accepted; and when `obs.inspection_complete`, `None` for `control_ok` (positive controls) or `denial_match`/`protected_marker_seen` (P3) is accepted.
  4. When `observations.attempt_id` is `Some(...)`, an individual probe with `obs.attempt_id == None` bypasses the attempt-ID check.
- **Root Cause:** `probe_fields_consistent` does not take `&ExecutionPlan` and omits completeness/attempt consistency predicates.
- **Impact:** Contradictory or partially untagged observation bundles may be classified as `INCONCLUSIVE` instead of `ERROR / INVALID_OBSERVATIONS` (though none can produce `PASS`).
- **Reproduction (Controlled Synthetic Input):** Inspection of `evaluator.rs:217-271` confirms each of the four combinations above passes `validate_observation_structure`.
- **Recommended Remediation:** Pass `plan` (or `plan.denial.status`) to `probe_fields_consistent`, enforce `obs.status.is_some()` whenever `obs.transport_error.is_none()`, enforce reason flags when `!obs.inspection_complete`, require decision booleans when `obs.inspection_complete`, and require consistent `attempt_id` presence across `RunObservations` and all probes when `attempt_id` is in use.
- **Regression Test:** `crates/core/tests/verdict_matrix.rs::evaluates_404_rule_3xx_policy_errors_and_strict_observation_rules`
- **Retest Result:** **PASS** — `probe_fields_consistent` enforces `expected_denial_status`, non-`None` `status` when `transport_error.is_none()`, complete/incomplete boolean invariants, and strict `attempt_id` agreement; `evaluator.rs` has 0 non-equivalent surviving mutants.
- **Remaining Risk:** None (only Priority 7 unreachable defense-in-depth lines `194, 197-202` remain uncovered in `evaluator.rs`).

---

### `FND-W02-009` — $O(N^2)$ UTF-8 Re-Validation in `JsonScanner` and Non-Strict RFC 6901 Array Indexing

- **Severity:** Medium
- **Classification:** Confirmed Bug
- **Location:** `crates/core/src/validation.rs:70`, `crates/core/src/validation.rs:81-93`, `crates/core/src/validation.rs:254`, `crates/core/src/validation.rs:286-295`, `crates/core/src/validation.rs:304`, `crates/core/src/validation.rs:314`
- **Affected Requirements:** `FR-03`, `F19`, SDE Sections 5.1 and 6.2
- **Description:**
  1. `JsonScanner::parse_string` executes `std::str::from_utf8(&self.bytes[self.pos..])` to the end of the entire payload on every non-ASCII byte (`>= 0x80`), causing $O(N^2)$ scanning on UTF-8 payloads up to `64 KiB`.
  2. `extract_json_pointer_string` calls `token.parse::<usize>()`, which accepts `"+0"` / `"+1"` in violation of RFC 6901 (`0 | [1-9][0-9]*`).
  3. `JsonScanner` uses unchecked `self.pos + 2` / `self.pos + 4` / `self.pos + lit.len()` additions on `pub fn validate_strict_json_bytes(..., max_bytes, ...)` without `checked_add`, and `contains_any_protected_marker` recurses directly on arbitrary `&Value`.
- **Root Cause:** `JsonScanner` stores `&[u8]` rather than validated `&str`, and `token.parse::<usize>()` allows leading `+`.
- **Impact:** Quadratic CPU work on 64 KiB multi-byte UTF-8 response bodies; non-RFC-6901 pointer array index matching (`/+1`).
- **Reproduction (Controlled Synthetic Input):** Code inspection of `validation.rs:70` (`"+1".parse::<usize>() == Ok(1)`) and `validation.rs:287` (`&self.bytes[self.pos..]`).
- **Recommended Remediation:** Store `text: &'a str` in `JsonScanner` so non-ASCII character decoding reads `self.text[self.pos..].chars().next()` in $O(1)$; use `checked_add` for slice bounds; require `token.bytes().all(|b| b.is_ascii_digit())` in `extract_json_pointer_string`; convert `contains_any_protected_marker` to iterative traversal.
- **Regression Test:** `crates/core/tests/rule_validation.rs::validates_exact_limits_boundary_values_and_pointer_edge_cases` and `validate_strict_json_bytes_enforces_invariants_independently`, plus `crates/core/tests/fuzz_harnesses.rs::fuzz_response_json_inspection_bounded_deterministic`
- **Retest Result:** **PASS** — `JsonScanner` stores `text: &'a str` with `checked_add`, strict RFC 6901 array index digit check rejects `/+0`, `contains_any_protected_marker` is iterative, and targeted `validation.rs` mutation recheck scored `56 caught, 3 timeouts, 1 equivalent (311:17)`.
- **Remaining Risk:** None.

---

### `FND-W02-010` — Missing Cancellation Support, Silent Fallback on Non-UTF-8 Env Vars, and Unconditional 3xx Error Mapping

- **Severity:** Medium
- **Classification:** Confirmed Bug / Spec Nuance
- **Location:** `crates/transport/src/local_fixture.rs:72-85`, `crates/transport/src/local_fixture.rs:229-337`, `crates/transport/src/local_fixture.rs:565-567`
- **Affected Requirements:** `FR-04`, `T17`, SDE Sections 4, 5.4, 11.2
- **Description:**
  1. `LocalFixtureRunner::execute_local_run` lacks cooperative cancellation handling (`SDE Section 4: "Cancellation must stop further probes"`).
  2. `LocalFixtureCredentials::from_env` treats `std::env::var("APP_ENV")` `NotUnicode` errors identically to `NotPresent` (defaulting to `"local"`), and falls back silently on `NotUnicode` credential env vars.
  3. `bounded_get` maps every `3xx` status unconditionally to `TransportFailureKind::RedirectBlocked` (`ERROR`), whereas SDE Section 5.4 differentiates disallowed-destination redirects (`ERROR`, `T17`) from `"ordinary 3xx"` (`INCONCLUSIVE / UNEXPECTED_RESPONSE`), while never following any redirect.
- **Root Cause:** Simplified local runner implementation in `W02.4`.
- **Impact:** No clean mid-run cancellation path to stop remaining probes with structured `ERROR` observations; non-UTF-8 env vars do not fail closed; same-origin non-followed 3xx produces `ERROR` instead of `INCONCLUSIVE` (safe fail-closed, but differs from Priority 4 table).
- **Reproduction (Controlled Synthetic Input):** Inspection of `local_fixture.rs:72-85`, `229-337`, `565-567`.
- **Recommended Remediation:** Add `execute_local_run_with_cancel` accepting a cancellation watch receiver (and wire clean Ctrl-C / explicit test cancellation so remaining probes never execute and `execution_error` records cancellation); fail closed on `VarError::NotUnicode` in `LocalFixtureCredentials::from_env`; inspect `Location` on `3xx` (never following redirects!) to return `RedirectBlocked` (`ERROR`) when `Location` is disallowed/missing/invalid on `301/302/303/307/308` and `INCONCLUSIVE` on ordinary same-origin canonical `3xx` / `304`, and record the `3xx` decision in `docs/DECISION_LOG.md`.
- **Regression Test:** `crates/transport/tests/edge_cases.rs::cooperative_cancellation_stops_remaining_probes_and_returns_error`, `duplicate_content_encoding_or_content_type_prevents_pass_and_redirects_classify_correctly`, `transport_enforces_header_body_caps_same_origin_302_and_empty_encodings`, `crates/transport/src/local_fixture.rs::tests::env_loader_rejects_non_local_and_non_unicode_and_honors_overrides`, and `crates/core/tests/verdict_matrix.rs::evaluates_404_rule_3xx_policy_errors_and_strict_observation_rules`
- **Retest Result:** **PASS** — Cooperative cancellation halts subsequent probes (`outcome = ERROR`); non-Unicode env vars and non-local `APP_ENV` fail closed (`enforce_local_app_env` mutant caught `1/1` by `vs-cli`); external/credentialed/missing-Location `3xx` yields `ERROR / POLICY_BLOCKED` and same-origin non-followed `3xx`/`304` yields `INCONCLUSIVE / UNEXPECTED_RESPONSE` (`DL-012`).
- **Remaining Risk:** Production redirect policy (`T17`) must be re-validated in W03 against `ApprovedTarget`.

---

### `FND-W02-011` — JSON Schema (`contracts/rule.schema.json`) vs `vs-core` Validation Divergences

- **Severity:** Low
- **Classification:** Confirmed Bug
- **Location:** `contracts/rule.schema.json:5`, `contracts/rule.schema.json:76-80`, `contracts/rule.schema.json:97-107`, `contracts/rule.schema.json:119-129`
- **Affected Requirements:** `FR-03`, `T12`, SDE Section 5.1
- **Description:** Testing `contracts/rule.schema.json` with `jsonschema` (`Draft202012Validator`) against `verifystack validate` over 35 rule cases revealed avoidable schema/runtime divergences alongside inherent JSON Schema limitations:
  - Avoidable divergences: JSON Schema accepts blank spaces (`"   "`) in `protected_markers`, `owner_control.value`, `challenger_control.value`, and `denial.code_value`, and accepts ASCII control characters (`\u0000`–`\u001f`, `\u007f`) in `JsonPointer`, `PositiveControl.value`, and `DenialContract.code_value`, whereas `vs-core` rejects all of these.
  - Inherent JSON Schema limitations: duplicate JSON keys (including `\uXXXX` escapes), strict integer representation rejecting floats like `2.0`, 16 KiB document byte limit, max nesting depth 32, UTF-8 byte lengths vs character `maxLength`, `owner_actor != challenger_actor`, and `owner_path != challenger_path`.
- **Root Cause:** Missing regex restrictions on control chars and blank strings in `contracts/rule.schema.json`, and incomplete documentation of byte vs character lengths and float rejection in schema `description`.
- **Impact:** External schema validators accept invalid blank/control-character rules that `vs-core` rejects at runtime.
- **Reproduction (Controlled Synthetic Input):** Python `Draft202012Validator` validated `marker_blank_spaces`, `blank_control_value`, and `ctrl_in_pointer` as `schema_ok=True`, whereas `verifystack.exe validate` exited `13` (`cli_ok=False`).
- **Recommended Remediation:** Tighten regex patterns in `contracts/rule.schema.json` to reject control chars and blank-only strings for `protected_markers`, `JsonPointer`, `PositiveControl.value`, and `DenialContract.code_value`, and update `description` to list all constraints JSON Schema cannot express.
- **Regression Test:** `crates/core/tests/rule_validation.rs` (`covers_parser_surrogates_escapes_exponents_and_domain_error_paths`) and external Python `jsonschema 4.26.0` (`Draft202012Validator`) vs release `verifystack.exe validate` parity suite (`18/18` expected cases)
- **Retest Result:** **PASS** — All 14 schema-expressible positive/negative cases match `verifystack.exe validate`; the 4 runtime-only constraints (`dup_json_key_diff_val`, `same_actors`, `same_paths`, `float_version_2_0`) are rejected by `vs-core` and explicitly documented in schema `description`.
- **Remaining Risk:** Inherent JSON Schema limitations remain enforced exclusively by `vs-core` runtime validation.

---

### `FND-W02-012` — Baseline Test Failure on Windows Loopback (`local_integration.rs`) and `cargo fmt` EOL Mismatch

- **Severity:** Medium
- **Classification:** Confirmed Bug
- **Location:** `apps/cli/tests/local_integration.rs:177-184`, repository missing `.gitattributes` vs `rustfmt.toml`
- **Affected Requirements:** `T13`, SDE Section 14, CI/Developer Ergonomics
- **Description:**
  1. Running baseline `cargo test --workspace --locked` fails on Windows (`exit 101`) at `apps/cli/tests/local_integration.rs:177:5`: expecting `Some(TransportFailureKind::NetworkError)`, got `Some(TransportFailureKind::Timeout)`. On Windows, TCP SYN retries to an unbound loopback port take `> 2 s`, triggering `DEFAULT_CONNECT_TIMEOUT` (`2 s`) before `WSAECONNREFUSED`.
  2. Running baseline `cargo fmt --all -- --check` fails across all 40 `.rs` files on Windows under `git config core.autocrlf=true` because `rustfmt.toml` enforces `newline_style = "Unix"` while working-tree files have CRLF endings (`cargo fmt --all -- --check --config newline_style=Native` exits `0`).
- **Root Cause:** Platform-specific macOS/Linux assumption on loopback `ECONNREFUSED` latency in `local_integration.rs`, and missing `.gitattributes` enforcing LF for source files.
- **Impact:** Baseline `cargo test --workspace --locked` and `cargo fmt --all -- --check` fail out of the box on Windows developer machines.
- **Reproduction (Controlled Synthetic Input):** `cargo test --workspace --locked` failed at `local_integration.rs:177:5` (`left: Some(Timeout), right: Some(NetworkError)`) in both debug (`2.36 s`) and release (`2.09 s`) profiles; `cargo fmt --all -- --check` exited `1` with `Incorrect newline style` across all 40 `.rs` files.
- **Recommended Remediation:** Update `local_integration.rs` to accept `NetworkError | Timeout` (producing `VerificationOutcome::Error` and `TransportFailed | ExecutionTimeout`) for closed-port loopback unavailability while adding dedicated tests for immediate transport failure and explicit timeout (`T13`); add `.gitattributes` normalizing text/Rust source files to LF (`*.rs text eol=lf`).
- **Regression Test:** `apps/cli/tests/local_integration.rs::local_transport_verifies_secure_vulnerable_invalid_context_and_unavailable_fixture` and `.gitattributes`
- **Retest Result:** **PASS** — `cargo +1.100.1 fmt --all -- --check` exits `0` and both debug and release `cargo test --workspace --locked --no-fail-fast` pass (`65/65`, 0 failures).
- **Remaining Risk:** Existing Windows clones created before `.gitattributes` may still require `git add --renormalize` or CRLF->LF refresh when comparing unmodified files without `--ignore-cr-at-eol`.

---

### `FND-W02-013` — Incomplete Regression Coverage, Missing Live CLI Binary Tests, and Inaccurate `PROGRESS.md` Claims

- **Severity:** Medium
- **Classification:** Confirmed Bug / Documentation Gap
- **Location:** `apps/cli/tests/local_integration.rs`, `crates/core/tests/property_tests.rs`, `crates/evidence/tests/property_canonical.rs`, `docs/PROGRESS.md`, `docs/IMPLEMENTATION_PLAN.md`
- **Affected Requirements:** `FR-03`–`FR-05`, `T01`–`T13`, SDE Sections 14 and 17.3
- **Description:**
  1. Zero automated tests spawn the `verifystack` binary to assert CLI exit codes (`0`, `10`, `11`, `12`, `13`) or stdout/stderr JSON/redaction behavior.
  2. `local_integration.rs` tests only 4 of the 6 live HTTP scenarios (omitting unexpected denial `T08`, postcondition/revision failure `T09`, 200-without-marker `T03`, 403-with-marker `T04`, nested marker HTTP `T11`, incomplete/truncated/unsupported-media HTTP `T10`, slow-drip timeout `T13`, 404 denial rule, and 30x repeat stability assertions in CLI process tests).
  3. Property tests run only 512 cases (`vs-core`) and 128 cases (`vs-evidence`) and do not test `execution_error`/`policy` variants broadly or `404` rule plans. Moreover, baseline `cargo-mutants` proved that critical security mutations survive existing unit and property tests — notably `ContextSnapshot::is_valid_for -> true` (17 `&& -> ||` mutants plus body replacement survived because `t05`/`t06` cleared probes and property checks compared circular predicates) and `canonical::reject_non_integer_numbers -> Ok(())`.
  4. `docs/PROGRESS.md` reported `cargo fmt --check` and `cargo test --workspace --locked` validated without noting the Windows test failure (`local_integration.rs:177`) or LF checkout dependency.
- **Root Cause:** W02.4 integration suite covered only happy/fault subset and library calls rather than CLI binary execution and full T01–T13 HTTP matrix.
- **Impact:** Regressions in CLI exit codes, wire-level inspection edge cases, and Windows test execution went undetected.
- **Reproduction (Controlled Synthetic Input):** Inspected `apps/cli/tests/local_integration.rs` (only 1 test function) and `crates/core/tests/property_tests.rs` (512 cases).
- **Recommended Remediation:** Expand `crates/core`, `crates/evidence`, `crates/transport`, and `apps/cli` test suites to cover all Section 9, 10, 14, and 15 requirements, increase property-test budgets to `10,000` cases, and update `docs/PROGRESS.md` / `docs/IMPLEMENTATION_PLAN.md` honestly.
- **Regression Test:** Expanded `crates/core/tests/*`, `crates/evidence/tests/*`, `crates/transport/tests/edge_cases.rs`, `apps/cli/tests/local_integration.rs::cli_binary_validates_rules_and_enforces_exact_exit_codes_and_redaction`, and updated `docs/PROGRESS.md` / `docs/audits/*`
- **Retest Result:** **PASS** — All 65 debug/release tests pass (including 6×10,000 `vs-core` + 10,000 `vs-evidence` Proptest cases, 5 bounded deterministic fuzz harnesses, live CLI binary tests for all exit codes `0/10/11/12/13` and canary redaction, plus 30x/30x release CLI repeat runs).
- **Remaining Risk:** Hosted HTTP API `422` (`T12`) and production transport tests (`T14`–`T23`) remain deferred to W03–W07.

---

### `FND-W02-014` — Local Transport Pre-Parse Header Limit & Loopback DNS Pinning Boundary (W03 Deferred)

- **Severity:** Informational
- **Classification:** Design Limitation (Within W02 Architectural Scope)
- **Location:** `crates/transport/src/local_fixture.rs:179-187`, `crates/transport/src/local_fixture.rs:569-582`
- **Affected Requirements:** `F15`, `F19`, `T16`, `T18`, SDE Sections 6.1–6.2, `SC-002`, `UD-07`
- **Description:** `LocalTransportConfig` enforces loopback-only origins (`127.0.0.1`, `::1`, `localhost`) and checks `response.headers()` byte sum post-parse (`16 KiB`) using standard `reqwest`. If `"localhost"` is altered in local hosts/DNS, `reqwest` does not pin DNS resolution to loopback at TCP connect time, and `reqwest` parses HTTP headers before exposing `response.headers()`.
- **Root Cause:** Standard `reqwest` high-level APIs do not enforce wire-level pre-parse header byte caps (`SC-002`), and W02.4 is explicitly scoped to local synthetic loopback fixtures (`W03` implements custom connection-coupled DNS/IP pinning and wire-level header limits).
- **Impact:** Local transport is **not** safe for arbitrary external or hosted staging targets (must never be called outside `APP_ENV=local`).
- **Recommended Remediation:** Retain explicit W02 documentation warning against hosted/external use; resolve `"localhost"` or reject non-loopback `localhost` resolution where practical, and gate hosted transport on W03 spike (`T14`–`T18`, `T23`).
- **Remaining Risk:** Documented W02 boundary; W03 blocker.

---

### `FND-W02-015` — Windows MSVC `libFuzzer` Incompatibility & W03–W11 Out-of-Scope Placeholders

- **Severity:** Informational
- **Classification:** Later-Phase Requirement / Tooling Compatibility Blocker
- **Location:** `apps/api/src/main.rs`, `apps/runner/src/main.rs`, host toolchain environment
- **Affected Requirements:** Section 14 (`cargo-fuzz`), `W03`–`W11`
- **Description:** On `x86_64-pc-windows-msvc` (with no `clang` or WSL Linux distro installed), `cargo-fuzz` / `libfuzzer-sys` is not natively supported without external LLVM sanitizer runtimes or Linux/WSL. Additionally, `apps/api` and `apps/runner` remain W01.1 boundary stubs pending W03–W07.
- **Recommended Remediation:** Implement bounded deterministic fuzz harnesses runnable on pinned Rust `1.100.1` across rule parsing, relative path validation, observation parsing, response inspection, and canonical serialization, and clearly record the Windows MSVC `libFuzzer` limitation in `docs/audits/W02_TEST_REPORT.md`.
- **Remaining Risk:** Coverage-guided `libFuzzer` execution should additionally be run in Linux CI (`W08`) for continuous fuzzing.

---

## Baseline Tooling Summary (Unmodified `520771c`)

1. **Supply Chain & Dependency Checks (`cargo-audit 0.23.0`, `cargo-deny 0.22.3`):**
   - `cargo audit --no-fetch --deny warnings --deny unmaintained --deny unsound --deny yanked`: `exit 0` (`1641` advisories loaded, `239` `Cargo.lock` dependencies scanned, `0` vulnerabilities/unmaintained/unsound/yanked).
   - `cargo deny check advisories sources`: `exit 0` (`advisories ok, sources ok`).
   - `cargo deny check bans`: `exit 0` (`bans ok`, `1` warning: duplicate `syn` `2.0.119` & `3.0.10`).
   - `cargo deny list --layout license`: all third-party crates under permissive licenses (`Apache-2.0`, `Apache-2.0 WITH LLVM-exception`, `BSD-3-Clause`, `BSL-1.0`, `CC0-1.0`, `CDLA-Permissive-2.0`, `ISC`, `LGPL-2.1-or-later` dual-licensed `r-efi`, `MIT`, `MIT-0`, `Unicode-3.0`, `Unlicense`); 7 workspace `publish = false` crates `Unlicensed` (`UD-03`).
2. **Baseline Coverage (`cargo llvm-cov 0.9.4`, `cargo llvm-cov --workspace --locked --no-fail-fast`):**
   - `cargo test` inner exit `101` (`40 passed, 1 failed` at `apps/cli/tests/local_integration.rs:177:5`); profdata generated and reported via `cargo llvm-cov report`:
   - Workspace total: **`68.88%` lines** (`1549 / 2249`, `700` missed; regions `68.01%`, functions `73.64%`).
   - `crates/core/src/evaluator.rs`: **`90.04%` lines** (`217 / 241`, `24` missed; target `100%`).
   - `crates/core/src/plan.rs`: **`84.41%` lines** (`157 / 186`, `29` missed; target `>= 95%`).
   - `crates/core/src/validation.rs`: **`61.40%` lines** (`167 / 272`, `105` missed; target `>= 95%`).
   - `crates/core/src/context.rs`: `100.00%` (`38 / 38`); `rule.rs`: `100.00%` (`39 / 39`); `domain.rs`: `73.50%` (`233 / 317`); `outcome.rs`: `30.00%` (`3 / 10`); `reason.rs`: `0.00%` (`0 / 16`).
   - `crates/evidence`: `95.65%` lines (`canonical.rs`: `92.59%`, `hash.rs`: `100.00%`, `lib.rs`: `100.00%`).
   - `crates/transport/src/local_fixture.rs`: `67.28%` lines (`331 / 492`).
   - `apps/cli/src/**`: `0.00%` lines (`0 / 148`, no subprocess CLI coverage).
3. **Baseline Priority Mutation Testing (`cargo-mutants 27.1.0` on `evaluator.rs`, `context.rs`, `plan.rs`, `rule.rs`, `canonical.rs`, `hash.rs`):**
   - Total `187` mutants (`185` in `-j 4` run + remaining `2` re-run via `-F` with `--jobserver false -j 1`): **`133` caught, `45` missed (`74.72%` score on `178` viable mutants), `9` unviable, `0` timeouts**.
   - High-risk baseline survivors: `ContextSnapshot::is_valid_for -> true` + `17` `&& -> ||` mutants in `is_valid_for`; `revisions_match` `&& -> ||`; `evaluate` `|| -> &&` on `post_controls_present` & `p3_obs` checks; `probe_fields_consistent` & `positive_control_passed`; `ProbeKind::expected_ordinal -> 0|1` & `is_positive_control -> true`; `with_rule_sha256` & `ExecutionPlan::validate` branches; `TenantIsolationRule::validate` `>` vs `>=`; and `canonical::reject_non_integer_numbers -> Ok(())`.

---

## Post-Remediation Tooling Summary (Final Workspace State)

1. **Formatting, Compilation, Clippy & Workspace Tests (`rustc 1.100.1` / `cargo 1.100.1`):**
   - `cargo +1.100.1 fmt --all -- --check`: `exit 0`
   - `cargo +1.100.1 check --workspace --all-targets --locked`: `exit 0`
   - `cargo +1.100.1 clippy --workspace --all-targets --locked -- -D warnings`: `exit 0`
   - `cargo +1.100.1 test --workspace --locked --no-fail-fast`: `exit 0` (**65 passed; 0 failed; 0 ignored**)
   - `cargo +1.100.1 test --workspace --release --locked --no-fail-fast`: `exit 0` (**65 passed; 0 failed; 0 ignored**)
   - `cargo +1.100.1 build --workspace --release --locked`: `exit 0` (`verifystack.exe` `6,342,656` bytes; `demo-api.exe` `3,032,064` bytes)
2. **Post-Remediation Coverage (`cargo-llvm-cov 0.9.4`, `CARGO_LLVM_COV_TARGET_DIR=...target\llvm-cov-t2`):**
   - Workspace total: **`88.61%` lines** (`2325 / 2624`, `299` missed; regions `86.02%`, functions `86.49%`).
   - `crates/core/src/evaluator.rs`: **`97.40%` lines** (`262 / 269`, `100.00%` functions; only unreachable Priority 7 fallback `194, 197-202` uncovered).
   - `crates/core/src/plan.rs`: `98.51%` lines (`199 / 202`, `100%` functions); `context.rs`: `100.00%` (`62 / 62`); `rule.rs`: `100.00%` (`53 / 53`); `outcome.rs`: `100.00%` (`10 / 10`); `reason.rs`: `100.00%` (`16 / 16`); `domain.rs`: `95.90%` (`304 / 317`); `validation.rs`: `94.33%` (`283 / 300`).
   - `crates/evidence/src/canonical.rs`: `97.67%` (`42 / 43`); `hash.rs`: `100.00%` (`15 / 15`).
   - `crates/transport/src/local_fixture.rs`: `85.14%` lines (`619 / 727`, `90.16%` functions).
   - `apps/cli/src/`: `validate.rs` `91.18%`, `verify.rs` `88.10%`, `main.rs` `76.19%`, `commands/mod.rs` `65.22%`.
3. **Post-Remediation Mutation & Repeat Summary:**
   - Priority `vs-core`/`vs-evidence` (`mutants-final-p1` + `mutants-final-recheck` + `m-canonical-v2`), `validation.rs` (`mutants-final-val-recheck`), and `local_fixture.rs` (`task-1117` + `m-transport-fix2` + `m-transport-env`) eliminated **all** non-equivalent security-relevant surviving mutants (remaining misses proven equivalent or `elapsed_ms` timing telemetry).
   - Live release `verifystack.exe` + `demo-api.exe`: all 6 CLI scenarios passed (`0/10/11/12/11/11`), all 4 adversarial HTTP retests (`FND-W02-001`–`004`) passed, `30/30` secure repeats (`PASS`, `min 14.2 ms / p50 24.5 ms / p95 132.0 ms / max 132.4 ms`), `30/30` vulnerable repeats (`FAIL`, `min 14.7 ms / p50 21.9 ms / p95 129.2 ms / max 132.9 ms`).
