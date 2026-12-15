# VerifyStack W02 Requirements Traceability Matrix

- **Authoritative Specification:** `docs/VerifyStack_SDE_v2.0.md` (Sections 2.2, 2.3, 4, 5, 6, 9.1, 10.2, 11, 14.2, 16, 17)
- **Audit Scope:** Work Packages `W02.1`–`W02.4` (`FR-03`–`FR-05`, `NFR-01`–`NFR-05`, `F01`–`F12`, `T01`–`T13`)
- **Boundary Rule:** Only `W02` local engine/CLI requirements are evaluated for W02 completion; `W03`–`W11` requirements (`T14`–`T48`) remain explicitly marked **Deferred / NOT_RUN**.

---

## 1. Work Package Traceability (`W02.1`–`W02.4`)

| Work Package | SDE Mandate | Implementation Modules | Verification / Tests | Status (Post-Remediation) |
|---|---|---|---|---|
| `W02.1` Strict domain types, JSON Schema, golden rule examples | Sec 5.1, `FR-03`, `T12` | `crates/core/src/domain.rs`, `rule.rs`, `validation.rs`, `error.rs`, `contracts/rule.schema.json`, `rules/TI-001.json`, `fixtures/rules/*.json` | `rule_validation.rs` (12 tests), `fuzz_harnesses.rs` (`fuzz_rule_parser_bounded_deterministic`, `fuzz_relative_path_pointer_and_marker_bounded_deterministic`), Python `Draft202012Validator` parity suite | **Verified** (`W02` local/parser scope; HTTP `422` API endpoint deferred to `W07`) |
| `W02.2` Canonical rule hash and server-derived execution plan | Sec 5.1, 5.3, 9.1, `FR-03`, `FR-04` | `crates/evidence/src/canonical.rs`, `hash.rs`, `crates/core/src/plan.rs` | `canonical_vectors.rs` (3 tests), `property_canonical.rs` (10,000-case `prop_canonically_equivalent_rules_produce_identical_hashes` + 10,000-iter fuzz harness), `execution_plan.rs` (4 tests) | **Verified** (`plan.validate()` now enforces full rule invariant parity; canonicalizer rejects floats, unsafe ints beyond ±(`2^53 - 1`), and depth > 32) |
| `W02.3` Pure evaluator, reason codes, exhaustive table and property tests | Sec 5.2, 5.4, `FR-05`, `NFR-01` | `crates/core/src/evaluator.rs`, `context.rs`, `observation.rs`, `outcome.rs`, `reason.rs` | `verdict_matrix.rs` (9 tests incl. 19 independent `is_valid_for` mutations with all 5 probes valid), `property_tests.rs` (6 properties × 10,000 cases each), `fuzz_harnesses.rs` (`fuzz_observation_deserialization_and_evaluation_bounded_deterministic`) | **Verified** (`97.40%` lines / `100%` functions on `evaluator.rs`; `100%` on `context.rs`, `outcome.rs`, `reason.rs`) |
| `W02.4` Direct local CLI fixture flow and five-probe orchestration | Sec 6.2, 10.2, 11, `FR-04`, `NFR-03`–`NFR-05` | `crates/transport/src/local_fixture.rs`, `apps/cli/src/main.rs`, `commands/validate.rs`, `commands/verify.rs` | `vs-transport/tests/edge_cases.rs` (7 HTTP/cancellation/redaction tests), `apps/cli/tests/local_integration.rs` (2 integration suites incl. subprocess exit-code tests + `30x` repeats), release CLI 6-scenario + `30x` repeat validation | **Verified** (`W02` local fixture transport only; `local_fixture.rs` `85.14%` lines; production `W03` DNS/IP pinning & wire pre-parse header limits remain deferred) |

---

## 2. Functional & Nonfunctional Requirements (`W02` Subset)

| ID | Requirement / Target | Enforcing Code | Evidence / Test Coverage | W02 Disposition |
|---|---|---|---|---|
| `FR-03` | Validate and immutably version rule contracts | `TenantIsolationRule::from_json_bytes`, `validate_strict_json_bytes`, `canonical_rule_and_hash`, `contracts/rule.schema.json` | 12 `rule_validation.rs` tests, 3 `canonical_vectors.rs` tests, 10k canonical property tests, CLI `validate` (`exit 0` / `13`) | **Met for W02** (DB persistence versioning in `W05`) |
| `FR-04` | Execute five ordered probes (`P1`–`P5`) on `PASS` path | `ExecutionPlan::from_rule`, `LocalFixtureRunner::execute_local_run_with_cancel` | `execution_plan.rs`, `planner_executes_exact_five_probe_sequence_with_bound_actors`, `p3_never_executes_when_p1_positive_control_fails`, `prop_invalid_observation_ordering_cannot_pass` | **Met for W02** |
| `FR-05` | Pure verdict evaluator and typed reason codes | `vs_core::evaluate`, `ReasonCode`, `VerificationOutcome` | 9 `verdict_matrix.rs` tests, 6 × 10k `property_tests.rs`, zero I/O crates in `vs-core` (`cargo tree`) | **Met for W02** |
| `NFR-01` | Zero false `PASS` across defined invalid-context and execution-failure tests | `evaluate`, `ContextSnapshot::is_valid_for`, `validate_observation_structure`, `probe_fields_consistent`, `bounded_get` | 60,000 property cases (`property_tests.rs`), `every_context_predicate_is_independently_required_with_all_five_probes_valid`, `edge_cases.rs`, live CLI invalid-context/429/P4-500/unavailable runs | **Met for W02** |
| `NFR-03` | Zero canary secrets in logs, API responses, DB, and exported evidence | `LocalSecret` (`Debug` -> `[REDACTED]`), `redact_origin_for_error`, `verify.rs` / `demo-api/src/auth.rs` | `redacts_secrets_from_origin_errors_and_local_secret_debug`, `cli_binary_validates_rules_and_enforces_exact_exit_codes_and_redaction` (CLI owner/challenger + origin secret canaries), `authentication.rs` | **Met for W02** (DB/API/hosted logs in `W04`/`W05`/`W06`) |
| `NFR-04` | 30/30 secure and 30/30 vulnerable fixture repeats classify correctly | `verifystack verify --local` + `demo-api` | Both `local_integration.rs` (debug/release in-process 30x+30x) and live release CLI runs against `demo-api.exe` (`30/30` PASS exit 0, `30/30` FAIL exit 10) | **Met for W02** |
| `NFR-05` | Five probes <= 5 s each, whole execution <= 45 s | `LocalFixtureRunner::bounded_get` (`probe_deadline = deadline.min(started + probe_timeout)`) | `slow_drip_response_enforces_single_probe_timeout_and_preserves_200_status` (`edge_cases.rs`) and live HTTP/1.1 slow-drip CLI retest (`5.04 s` abort, exit 12) | **Met for W02** (queue wait `<= 120 s` in `W05`) |

---

## 3. Acceptance Cases (`T01`–`T13`) & Failure Register (`F01`–`F12`)

| Case / Failure | SDE Stimulus / Risk | Implementation Path | Automated & CLI Evidence | Status |
|---|---|---|---|---|
| `T01` / `F12` | Valid secure fixture, complete controls (`PASS` / `EXPECTED_DENIAL_OBSERVED`) | `evaluate` Priority 6, `LocalFixtureRunner`, `demo-api` `secure` | `t01_valid_secure_fixture_returns_pass`, `evaluates_404_rule_3xx_policy_errors_and_strict_observation_rules`, `local_integration.rs`, live CLI scenario 1 + 30x repeat (`30/30` exit `0`) | **Verified (Local + Core)** |
| `T02` / `F08` | Forbidden `200` with protected marker (`FAIL` / `PROTECTED_MARKER_DISCLOSED`) | `extract_p3_violation`, `contains_any_protected_marker`, Priority 3 | `t02_t03_t04_t11_cross_tenant_violations_classify_accurately`, `local_integration.rs`, live CLI scenario 2 + 30x repeat (`30/30` exit `10`) | **Verified (Local + Core)** |
| `T03` / `F08` | Forbidden `200` without marker (`FAIL` / `DENIAL_STATUS_VIOLATION`, not treated as disclosed) | `extract_p3_violation` returns `ViolationKind::DenialStatusViolation` | `t02_t03_t04_t11_cross_tenant_violations_classify_accurately` | **Verified (Core)** |
| `T04` / `F07` | Denied status `403` containing protected marker (`FAIL` / `PROTECTED_MARKER_DISCLOSED`) | `extract_p3_violation` checks `protected_marker_seen == Some(true)` regardless of status | `t02_t03_t04_t11_cross_tenant_violations_classify_accurately` | **Verified (Core)** |
| `T05` / `F01`,`F02` | `A` or `B` expired/inactive before probe (`INCONCLUSIVE` / `INVALID_CONTEXT`, 0 probes) | `ContextSnapshot::is_valid_for`, Priority 2, `LocalFixtureRunner` early abort | `t05_t06_t07...`, `every_context_predicate_is_independently_required_with_all_five_probes_valid`, `local_integration.rs` (`inactive_challenger`) | **Verified (Local + Core)** |
| `T06` / `F03` | Distinct aliases representing same tenant or padded whitespace (`INCONCLUSIVE` / `INVALID_CONTEXT`, 0 probes) | `has_distinct_tenants` (`are_clean_distinct`), `is_valid_for`, Priority 2 | `t05_t06_t07...`, `every_context_predicate...`, `local_integration.rs` + live CLI scenario 3 (`same_tenant`, exit `11`, 0 probes) | **Verified (Local + Core)** |
| `T07` / `F04` | Owner/challenger wrong fixture response (`P1`/`P2` fail -> `INCONCLUSIVE` / `INVALID_CONTEXT`, no `P3`) | `positive_control_passed`, `LocalFixtureRunner` P1/P2 abort | `t05_t06_t07...`, `p3_never_executes_when_p1_positive_control_fails` | **Verified (Local + Core)** |
| `T08` / `F05` | Unexpected `429` gateway deny, wrong denial code, or ordinary `3xx` (`INCONCLUSIVE` / `UNEXPECTED_RESPONSE`) | `evaluate` Priority 4, `bounded_get` non-followed same-origin `3xx` | `t08_t10...`, `evaluates_404_rule_3xx_policy_errors...`, `transport_enforces_header_body_caps...`, live CLI scenario 5 (`429`, exit `11`) | **Verified (Local + Core)** |
| `T09` / `F09`,`F10` | Post-control invalid or revision changes (`INCONCLUSIVE` / `POSTCONDITION_FAILED` or `REVISION_CHANGED`, retain `observed_violation`) | `ContextObservation::revisions_match`, Priority 3/5 | `t09_postcondition_failure_and_revision_change_preserve_violation_flag`, live CLI scenario 6 (`P4=500`, exit `11`) | **Verified (Local + Core)** |
| `T10` / `F06` | Truncated/oversized/malformed/non-identity/non-JSON denial (`never PASS`; truncated `200` retains status violation) | `bounded_get` header/body caps + `get_all` `Content-Encoding`/`Content-Type`, `BoundedGetError`, Priority 1/4 | `t08_t10...`, `duplicate_content_encoding_or_content_type...`, `transport_enforces_header_body_caps...`, CLI retests (`truncated_200`, `dup_ce`) | **Verified (Local + Core; wire pre-parse header cap in `W03`)** |
| `T11` / `F07` | Nested protected marker in bounded complete JSON (`FAIL` / `PROTECTED_MARKER_DISCLOSED`) | Iterative `contains_any_protected_marker` | `t02_t03_t04_t11...`, `pointer_lookup_and_recursive_marker_detection_work_on_nested_payloads`, `fuzz_response_json_inspection_bounded_deterministic` | **Verified (Core)** |
| `T12` | Rule unknown/duplicate fields or wrong cross path (`validate` exit `13` / parser rejection) | `TenantIsolationRule::from_json_bytes`, `validate_strict_json_bytes`, `rule.schema.json` | `rule_validation.rs` (12 tests), `fuzz_harnesses.rs`, `cli_binary_validates_rules...`, Draft 2020-12 schema parity check | **Verified (Core + CLI; HTTP `422` API endpoint deferred to `W07`)** |
| `T13` | Network timeout / TLS / unavailable fixture (`ERROR`, retain violation if observed) | `first_transport_or_execution_error`, `map_transport_error_reason`, `bounded_get` | `t13_transport_and_timeout_failures...`, `slow_drip_response...`, `local_integration.rs`, live CLI scenario 4 (`exit 12`) & slow-drip HTTP/1.1 (`5.04 s` exit `12`) | **Verified (Local + Core; live TLS failure injection deferred to `W03`)** |
| `T14`–`T48` | Production egress (`W03`), Auth/KMS/Queue/DB/UI/CI/AWS (`W04`–`W11`) | `apps/api`, `apps/runner` boundary stubs | Out of `W02` scope | **Deferred / NOT_RUN (`W03`–`W11`)** |

---

## 4. SDE Section 5–11 Cross-Cutting Security Contracts

| Contract | Requirement | Verification |
|---|---|---|
| **RFC 8785 Canonicalization (Sec 9.1, `T24`)** | Validate first, reject floats and non-interoperable integers (`\|n\| > 2^53 - 1`), enforce depth `<= 32`, deterministic SHA-256 | `canonical_vectors.rs`, `property_canonical.rs` (10k cases + 10k fuzz) |
| **CLI Exit Codes & Provenance (Sec 10.2)** | `0` PASS, `10` FAIL, `11` INCONCLUSIVE, `12` ERROR, `13` invalid config/invocation; `local_untrusted`, `suitable_for_hosted_promotion: false` | `cli_binary_validates_rules_and_enforces_exact_exit_codes_and_redaction` + live release CLI tests |
| **Cancellation & Shared Deadline (Sec 4, Sec 6.2)** | Cancellation stops subsequent probes; monotonic `run_deadline` shared across context & probes; `probe_timeout` shared across headers & chunks | `cooperative_cancellation_stops_remaining_probes_and_returns_error`, `slow_drip_response_enforces_single_probe_timeout_and_preserves_200_status` |
| **Architectural Layering (Sec 4)** | `vs-core` pure; `vs-api` omits `vs-transport`; `vs-runner` omits SQLx; `demo-api` decoupled; `unsafe_code = "forbid"` | `cargo tree --workspace --locked --depth 1`, `cargo clippy --workspace --all-targets --locked -- -D warnings` |
