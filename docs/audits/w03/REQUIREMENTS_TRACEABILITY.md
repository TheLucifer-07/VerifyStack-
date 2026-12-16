# VerifyStack W03 Requirements Traceability Matrix

- **Scope:** `W03.1`–`W03.4`, `FR-01`, `FR-04`–`FR-05`, `NFR-01`–`NFR-06`, Failure IDs `F13`–`F24`, Acceptance Tests `T14`–`T18`, `T23`, plus `T09`–`T13` and `T31` regressions.
- **Authoritative Reference:** [VerifyStack_SDE_v2.0.md](file:///c:/Users/user/Desktop/Verify-Stack/VerifyStack-/docs/VerifyStack_SDE_v2.0.md) (unmodified).

---

## 1. Work Package Decomposition (`W03.1`–`W03.4`)

| Subtask | Implementation Artifacts | Verification Evidence | Status |
|---|---|---|---|
| `W03.1` Target approval & URL/path policy | `crates/transport/src/{target.rs, policy.rs}` (`ExecutionProfile`, `TargetApproval`, `AllowedPath`, `ApprovedTarget`, `ApprovedRequestTarget`, `InMemoryApprovalRegistry`, `TransportPolicy`) | `target_policy.rs`, `property_and_fuzz.rs`, `coverage_and_policy_edges.rs` | Complete (Persistent DB backing -> `W04`/`W05`; `ControlledPilot` disabled -> `UD-07`) |
| `W03.2` Bounded transport, verified TLS & connection coupling | `crates/transport/src/{client.rs, destination.rs, resolver.rs, deadline.rs, cancellation.rs, error.rs}` (`ProbeTransport`, `PolicyValidatingResolver`, `DestinationPolicy`, `RunDeadline`, `CancellationToken`, `TlsTrustConfig`) | `destination_policy.rs`, `http_policy_and_tls.rs`, `deadline_cancellation_and_reliability.rs`, `edge_cases.rs` | Complete (`Local` & `AwsDemo` enabled/tested; `ControlledPilot` fail-closed -> `UD-07`) |
| `W03.3` Inspector limits, strict parser & synthetic markers | `crates/transport/src/{limits.rs, inspector.rs, observation.rs}` (`ExecutionLimits`, `inspect_response_headers`, `inspect_bounded_probe_payload`, `inspect_positive_control_body`, `inspect_denial_and_markers_body`) | `response_inspection.rs` (all 22 cases), `edge_cases.rs`, `property_and_fuzz.rs` | Complete (H1 wire byte cap -> post-parse `16,384` B + `64` header count; H2 wire `16,384` B) |
| `W03.4` Controlled negative network & resource tests | `crates/transport/tests/*`, `apps/cli/tests/local_integration.rs`, live release `verifystack.exe` + `demo-api.exe` | 92/92 workspace tests, `30/30` + `30/30` repeats, `0` unexplained security mutant survivors | Complete (Windows MSVC `libFuzzer` CI -> `W08`) |

---

## 2. Functional & Nonfunctional Requirements

| Req ID | Description | Implementation | Test / Validation Evidence | Status |
|---|---|---|---|---|
| `FR-01` | Approved versioned target and allowed GET paths | `target.rs`, `policy.rs`, `client.rs::ProbeMethod::Get` | `target_policy.rs`, `http_policy_and_tls.rs`, `local_integration.rs` | Satisfied (in-memory/static registry in W03; PostgreSQL/Cognito admin API in `W04`/`W05`) |
| `FR-04` | Five ordered probes `P1..P5` (`P3` gated on controls) | `client.rs::execute_verified_run`, `local_fixture.rs`, `vs-core/plan.rs` | `edge_cases.rs::planner_executes_exact_five_probe_sequence_with_bound_actors`, `p3_never_executes_when_p1_positive_control_fails` | Satisfied |
| `FR-05` | Pure verdict evaluator & typed reason codes | `observation.rs` -> `vs-core/evaluator.rs` | `verdict_matrix.rs`, `response_inspection.rs`, `property_and_fuzz.rs` (`prop_policy_and_transport_failures_never_pass_w02`) | Satisfied |
| `NFR-01` | Zero false `PASS` on invalid context / failures | `evaluator.rs`, `policy.rs`, `inspector.rs` | `150,000` Proptest cases, `92/92` tests, release negative scenarios | Satisfied |
| `NFR-02` | Zero successful disallowed destinations | `destination.rs`, `resolver.rs`, `client.rs::is_disallowed_redirect` | `destination_policy.rs` (`server_b.hits == 0`), `http_policy_and_tls.rs` (`redirect_hits == 0`, `proxy_hits == 0`) | Satisfied (app-layer; VPC egress -> `W09`) |
| `NFR-03` | Zero canary secrets in logs, errors, responses, evidence | `error.rs::LocalSecret`, `redact_origin_for_error`, sanitized `observation.rs` | `http_policy_and_tls.rs`, `edge_cases.rs`, `local_integration.rs`, live release CLI canaries (`leak=False`), `git grep` | Satisfied |
| `NFR-04` | `30/30` secure and `30/30` vulnerable repeat accuracy | `ProbeTransport::execute_verified_run`, `demo-api` | `deadline_cancellation_and_reliability.rs`, release CLI `30/30` PASS (`0`) & `30/30` FAIL (`10`) | Satisfied |
| `NFR-05` | 2s connect, 5s per probe, 45s run deadline | `deadline.rs::RunDeadline`, `limits.rs`, `client.rs::execute_approved_get` | `deadline_cancellation_and_reliability.rs::shared_monotonic_run_deadline_prevents_reset_across_probes`, release CLI `unavailable_exit=12 (2035.82ms)` | Satisfied |
| `NFR-06` | Global active <= 2, per target <= 1, queue <= 50 | Deferred to DB/worker queue (`W05`) | N/A (`NOT_RUN`) | Pending (`W05`) |

---

## 3. Acceptance Tests (`T09`–`T18`, `T23`, `T31`)

| Test ID | Target Behavior | W03 Test Coverage | Observed Outcome |
|---|---|---|---|
| `T09` | Postcondition invalid / revision drift preserves violation flag | `verdict_matrix.rs`, `vs-core` regression | **Validated** (`INCONCLUSIVE`, violation retained) |
| `T10` | Truncated, oversized, malformed, unsupported encoding/CT -> non-PASS | `response_inspection.rs` (22 cases), `edge_cases.rs`, `http_policy_and_tls.rs` | **Validated** (0 `PASS`, truncated `2xx` retains status) |
| `T11` | Protected marker inside bounded nested JSON / arrays / denied body -> FAIL | `response_inspection.rs`, `rule_validation.rs`, `verdict_matrix.rs` | **Validated** (`FAIL`) |
| `T12` | Unknown/duplicate rule fields rejected (`422` HTTP deferred to `W07`) | `rule_validation.rs`, CLI `validate` (`exit=13`) | **Validated (CLI/Core)**; API `422` pending `W07` |
| `T13` | Network timeout / TLS / connect error -> ERROR | `http_policy_and_tls.rs`, `deadline_cancellation_and_reliability.rs`, live CLI (`exit=12`) | **Validated** |
| `T14` | Unapproved origin / port / scheme / path / expired / revoked blocked before probe | `target_policy.rs`, `coverage_and_policy_edges.rs`, live CLI external origin (`exit=13`) | **Validated** (`0` HTTP requests sent) |
| `T15` | Forbidden IPv4/IPv6 special-use/IMDS/private classes blocked before connect | `destination_policy.rs`, `property_and_fuzz.rs` | **Validated** (`0` TCP connects) |
| `T16` | DNS rebinding / inconsistent resolver answers blocked before 2nd dial | `destination_policy.rs::live_transport_blocks_rebinding_before_second_connection_hits_listener` | **Validated** (`listener_b.hits == 0`) |
| `T17` | Redirect never followed (`proxy` / `redirect_target` uncontacted); policy classification exact | `http_policy_and_tls.rs`, `edge_cases.rs`, `coverage_and_policy_edges.rs` (`6/6` redirect mutants caught) | **Validated** |
| `T18` | Slow-drip body, oversized headers/body, non-identity encoding, excessive JSON depth -> bounded non-PASS | `edge_cases.rs`, `response_inspection.rs`, `deadline_cancellation_and_reliability.rs` | **Validated** (`H1` header bytes post-parse + count `64` enforced; H1 wire byte cap -> `UD-07`) |
| `T23` | `APP_ENV != local` rejects local bypass / keeps `ControlledPilot` fail-closed | `target_policy.rs::hosted_profile_rejects_local_exception_and_pilot_stays_disabled_fail_closed`, live CLI `APP_ENV=pilot` (`exit=13`) | **Validated** |
| `T31` | Secret canary across logs, stderr, stdout, errors, Debug, repo files | `http_policy_and_tls.rs`, `edge_cases.rs`, `local_integration.rs`, live CLI `leak=False`, `git grep` | **Validated (Transport/CLI)**; DB/API checks pending `W05`/`W07` |

---

## 4. Failure Modes (`F13`–`F24`)

- `F13`–`F20`, `F23`–`F24`: Addressed in W03 `target.rs`, `destination.rs`, `resolver.rs`, `client.rs`, `inspector.rs`, `deadline.rs`, `policy.rs`, and `limits.rs`.
- `F21` (Target flooding / global & per-target quotas -> `W05`) and `F22` (Separate AWS worker process & scoped IAM -> `W09`): Architectural process boundary retained (`vs-runner` vs `vs-api` crates); runtime deployment enforcement remains `W05`/`W09`.
