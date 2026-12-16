# VerifyStack W03 Findings Register

- **Audit Scope:** VerifyStack `W03.1`–`W03.4` (`FR-01`, `FR-04`, `FR-05`, `NFR-01`–`NFR-06`, `F13`–`F24`, `T14`–`T18`, `T23`, `T09`–`T13`, `T31`)
- **Commit Reviewed:** `ec47add8fd8224b045efff940f838f404b78fcad` + audited W03 workspace diffs
- **Host & Toolchain:** `Microsoft Windows NT 10.0.26300.0` (`X64`), `rustc 1.100.1 (20ddd0171 2026-11-25)`, `cargo 1.100.1 (3acc79c0c 2026-11-05)`

---

## Summary Table

| ID | Severity | Classification | Source Location | Status |
|---|---|---|---|---|
| `FND-W03-001` | Medium | Confirmed Bug (Slow-Drip Chunk Deadline Reset) | `crates/transport/src/client.rs` (`execute_approved_get`) | Remediated & Retested |
| `FND-W03-002` | High | Confirmed Bug (Trailing Whitespace / Newline Origin Bypass) | `crates/transport/src/target.rs` (`TargetOrigin::parse_for_profile`) | Remediated & Retested |
| `FND-W03-003` | High | Confirmed Bug (Non-Shared Resolver Pin & Audit State) | `crates/transport/src/resolver.rs` (`PolicyValidatingResolver`) | Remediated & Retested |
| `FND-W03-004` | Medium | Confirmed Bug (`304 Not Modified` Misclassified as Redirect Error) | `crates/transport/src/client.rs` (`execute_approved_get`) | Remediated & Retested |
| `FND-W03-005` | Medium | Confirmed Test/Assertion Gaps Exposed by Mutation Testing | `crates/transport/src/inspector.rs`, `crates/transport/src/client.rs` (`is_disallowed_redirect`) | Remediated & Retested (0 survivors) |
| `FND-W03-006` | Informational | Dependency Platform Limitation (`reqwest 0.13.5` H1 Pre-Parse Header Cap) | `crates/transport/src/client.rs`, `limits.rs`, `policy.rs` | Documented Blocker (`ControlledPilot` disabled, `DL-017` / `UD-07`) |
| `FND-W03-007` | Informational | Platform/Deployment Boundaries (`W08` Linux `libFuzzer`, `W09`/`W11` VPC Egress) | Workspace Tooling / AWS Architecture Scope | Documented (`DL-015`, `W09`/`W11`) |

---

## Detailed Findings

### `FND-W03-001` — Slow-Drip Response Could Exceed Per-Probe 5s Deadline Across Multiple Chunks
- **Severity:** Medium
- **Status:** Remediated & Retested
- **Source File & Line:** `crates/transport/src/client.rs` (`execute_approved_get`, lines `269–410`; deadline calculation via `RunDeadline::operation_deadline` in `deadline.rs:45`)
- **Affected Requirements:** `NFR-05`, `F20`, `T18`
- **Description:** The initial W03 `client.rs` chunked reader queried `deadline.effective_op_budget(probe_timeout)` inside the per-chunk streaming loop instead of locking a single `probe_deadline: Instant` at probe start.
- **Root Cause:** Recomputing `min(probe_timeout, run_remaining)` on each chunk allowed responses dripping chunks `< 5 s` apart to run up to the 45s run budget.
- **Security/Engineering Impact:** Adversarial or hung targets could exhaust runner concurrency slots beyond the mandatory 5s probe bound.
- **Controlled Reproduction:** Local listener sending `200 OK` followed by periodic 15-byte chunks every `150 ms` with `180 ms` probe timeout initially waited until total run deadline instead of failing at `180 ms`.
- **Recommended Remediation:** Compute `probe_deadline = deadline.operation_deadline(probe_timeout)` once before `send()` and apply `tokio::time::timeout_at(probe_deadline, ...)` identically across header wait and every body chunk.
- **Implemented Correction:** Updated `execute_approved_get` in `crates/transport/src/client.rs` to derive a single `probe_deadline` and enforce `timeout_at` for headers and streaming chunks while retaining observed HTTP status on truncation.
- **Regression Test:** `crates/transport/tests/edge_cases.rs::slow_drip_response_enforces_single_probe_timeout_and_preserves_200_status` and `crates/transport/tests/deadline_cancellation_and_reliability.rs::shared_monotonic_run_deadline_prevents_reset_across_probes`.
- **Retest Result:** **PASS** — Verified in debug & release (`92/92` tests pass; `deadline.rs` 100% covered; zero `operation_deadline` / deadline mutation survivors).
- **Remaining Risk:** None within probe timeout budget.

---

### `FND-W03-002` — Origin Parsing Trimmed Input Before Control-Character Validation
- **Severity:** High
- **Status:** Remediated & Retested
- **Source File & Line:** `crates/transport/src/target.rs` (`TargetOrigin::parse_for_profile`, lines `98–115`)
- **Affected Requirements:** `FR-01`, `F13`, `F17`, `T14`
- **Description:** Calling `.trim()` on raw origin strings prior to checking `chars().any(char::is_control)` stripped trailing `\r` / `\n` / `\t` or spaces instead of rejecting malformed origin configuration inputs.
- **Root Cause:** Normalization (`trim()`) preceded canonical input validation (`raw != raw.trim() || raw.chars().any(char::is_control)`).
- **Security/Engineering Impact:** Whitespace-padded or newline-terminated origin inputs could silently normalize into approved targets instead of failing closed at the policy boundary.
- **Controlled Reproduction:** Passing `"http://127.0.0.1:8081\n"` or `" http://127.0.0.1:8081 "` to `TargetOrigin::parse_for_profile` initially returned `Ok(...)`.
- **Recommended Remediation:** Reject any origin where `raw.is_empty()`, `raw != raw.trim()`, or any character satisfies `char::is_control`.
- **Implemented Correction:** Enforced exact untrimmed, control-character-free validation at the entry of `TargetOrigin::parse_for_profile`.
- **Regression Test:** `crates/transport/tests/coverage_and_policy_edges.rs::target_policy_limits_deadline_and_error_edge_branches` and `crates/transport/tests/target_policy.rs::target_origin_validates_schemes_ports_hosts_and_rejects_local_in_hosted`.
- **Retest Result:** **PASS** — Both padded and control-char origins return `Err(TransportError::Policy(PolicyViolation::InvalidOrigin))`.
- **Remaining Risk:** None.

---

### `FND-W03-003` — `PolicyValidatingResolver` Copied Inner State Instead of Sharing `Arc<Mutex<...>>` Across Clone/Resolve
- **Severity:** High
- **Status:** Remediated & Retested
- **Source File & Line:** `crates/transport/src/resolver.rs` (`PolicyValidatingResolver`, lines `115–210`)
- **Affected Requirements:** `F15`, `T16`, `NFR-02`
- **Description:** `reqwest` invokes `Resolve::resolve` on a `Arc<dyn Resolve>` resolver handle, while earlier caller-side clones held separate `Mutex` instances if state was moved instead of wrapped in shared `Arc<Mutex<...>>`.
- **Root Cause:** `pinned_addrs` and `audit_log` state needed shared `Arc<Mutex<...>>` backing so DNS audit logs and pinned IP tracking observed during live `reqwest` connections remain visible to the caller and consistent across probes P1–P5.
- **Security/Engineering Impact:** Caller audit logs could remain empty and cross-probe IP rebinding between P1 and P3 could go undetected in `dns_audit_log()`.
- **Controlled Reproduction:** Running `live_transport_blocks_rebinding_before_second_connection_hits_listener` with `StaticDnsLookup::scripted(...)` confirmed pinned-answer comparison and audit collection require shared `Arc` interior mutability.
- **Recommended Remediation:** Store `state: Arc<Mutex<ResolverState>>` inside `PolicyValidatingResolver`.
- **Implemented Correction:** Wrapped `pinned_ips` and `audit_log` in `Arc<Mutex<ResolverState>>` in `crates/transport/src/resolver.rs`.
- **Regression Test:** `crates/transport/tests/destination_policy.rs::live_transport_blocks_rebinding_before_second_connection_hits_listener`.
- **Retest Result:** **PASS** — Second probe connection with changed/forbidden IP is rejected prior to dialing the second listener (`server_b.hits == 0`), and `dns_audit_log()` records every attempt accurately.
- **Remaining Risk:** Note that `reqwest::ClientBuilder::dns_resolver` controls name resolution at `reqwest`'s DNS hook immediately prior to TCP connect; kernel/VPC isolation (`W09`) remains mandatory in cloud deployments.

---

### `FND-W03-004` — `304 Not Modified` Incorrectly Routed Through Missing-`Location` Redirect Handler
- **Severity:** Medium
- **Status:** Remediated & Retested
- **Source File & Line:** `crates/transport/src/client.rs` (`execute_approved_get`, lines `340–375`)
- **Affected Requirements:** `F16`, `T17`, SDE Section 5.4
- **Description:** Handling the full `(300..400)` status range as HTTP redirects caused non-redirect `3xx` responses (e.g., `304 Not Modified` without a `Location` header) to fail with `PolicyViolation::DisallowedRedirect` (`ERROR`) instead of producing an ordinary bounded `INCONCLUSIVE / UNEXPECTED_RESPONSE`.
- **Root Cause:** Redirect classification checked `300 <= status < 400` rather than redirect status codes `[300, 301, 302, 303, 307, 308]`.
- **Security/Engineering Impact:** Violated SDE Section 5.4 verdict precedence between policy errors (`ERROR`) and non-redirect unexpected responses (`INCONCLUSIVE`).
- **Controlled Reproduction:** Returning `304 Not Modified` without `Location` yielded `ERROR / POLICY_BLOCKED` instead of `INCONCLUSIVE / UNEXPECTED_RESPONSE`.
- **Recommended Remediation:** Match redirect handling strictly on `[300, 301, 302, 303, 307, 308]`; treat `304` and other non-redirect `3xx` as non-PASS unexpected responses after bounded header/body inspection.
- **Implemented Correction:** Narrowed the redirect match arm in `crates/transport/src/client.rs` to `[300, 301, 302, 303, 307, 308]`.
- **Regression Test:** `crates/transport/tests/http_policy_and_tls.rs::redirect_destination_and_rogue_proxy_receive_zero_requests_no_cookies_no_retries` and `crates/transport/tests/coverage_and_policy_edges.rs`.
- **Retest Result:** **PASS**.
- **Remaining Risk:** None.

---

### `FND-W03-005` — Mutation-Testing Gaps in `inspector.rs` Media-Type Check and `is_disallowed_redirect` Empty/Control Guards
- **Severity:** Medium
- **Status:** Remediated & Retested (`0` surviving security mutants remain)
- **Source File & Line:** `crates/transport/src/inspector.rs:114-134` (`is_supported_json_content_type`), `crates/transport/src/client.rs:955-975` (`is_disallowed_redirect`)
- **Affected Requirements:** `F16`, `F19`, `T17`, `T18`
- **Description:**
  - Batch 1 `cargo-mutants` (`134` mutants) exposed `11` surviving mutants (including `&& -> ||` in `is_supported_json_content_type` for `text/plain+json` / `application/octet-stream` and 10 boundary mutants in `limits.rs`, `deadline.rs`, `policy.rs`, `inspector.rs`).
  - Batch 2 `cargo-mutants` (`88` mutants) caught `81/88` (`6` unviable) and exposed `1` survivor in `is_disallowed_redirect` (`trimmed.is_empty() || trimmed.chars().any(char::is_control)` -> `&&`) because no test independently tested an empty `Location: "   "` and a control-char `Location: "/ok\tbad"` simultaneously.
- **Root Cause:** Test assertions lacked isolated single-condition counterexamples for those boolean branches.
- **Security/Engineering Impact:** A regression turning `||` into `&&` in `is_disallowed_redirect` would accept empty `Location` headers or control-character `Location` values if only one condition held.
- **Recommended Remediation:** Add dedicated assertions exercising each branch independently and re-run `cargo-mutants` to confirm `0` survivors.
- **Implemented Correction:** Added boundary assertions in `crates/transport/tests/coverage_and_policy_edges.rs`.
- **Regression Test:** `crates/transport/tests/coverage_and_policy_edges.rs` (`target_policy_limits_deadline_and_error_edge_branches`, `boost_policy_target_destination_inspector_and_cancel_edge_coverage`, `deadline_cancellation_resolver_and_inspector_additional_paths`).
- **Retest Result:** **PASS** — Targeted `cargo-mutants` follow-up on `is_disallowed_redirect` (`task-1697`) reported `6 mutants tested in 4m: 6 caught (0 missed)`.
- **Remaining Risk:** None on all mutated security functions.

---

### `FND-W03-006` — `reqwest 0.13.5` HTTP/1.1 Pre-Parse Header Budget Enforcement Limitation (`SC-002` / `UD-07`)
- **Severity:** Informational (Documented Blocker for `ControlledPilot`)
- **Status:** Documented & Fail-Closed Enforced (`DL-017`, `PolicyViolation::HostedProfileDisabled`)
- **Source File & Line:** `crates/transport/src/client.rs:212-221`, `limits.rs:29-35,86`, `policy.rs:230-265`
- **Affected Requirements:** `F19`, `T18`, SDE Section 6.2 & Section 19.2
- **Description:** `reqwest 0.13.5` exposes `.http2_max_header_list_size(16_384)` (HTTP/2 wire cap) and `.http1_max_headers(64)` (header count cap), whereas `hyper 1.13.1` / `hyper-util 0.1.22` does not expose `http1::Builder::max_header_size(16_384)` through `reqwest::ClientBuilder`. HTTP/1.1 header byte limits (`16,384` B) are therefore checked post-parse via `inspector::estimate_header_bytes` after Hyper's ~400 KiB internal limit.
- **Mitigation & Gate:** Per SDE Section 19.2 and W03 rules, `ExecutionLimits::header_budget_support()` accurately reports `HeaderBudgetSupport::Http2WireAndHttp1PostParse`, and `TransportPolicy::validate_runtime_gate` fails closed for `ExecutionProfile::ControlledPilot` (`PolicyViolation::HostedProfileDisabled`) until `UD-07` resolves H2-only enforcement or a direct `hyper` H1 connector.

---

### `FND-W03-007` — Platform & Deployment-Dependent Boundaries (`W08` / `W09` / `W11`)
- **Severity:** Informational
- **Status:** Documented (`DL-015`, `W09`/`W11` gates)
- **Description:**
  1. **Windows MSVC `libFuzzer` Incompatibility:** Native LLVM `cargo-fuzz` cannot build libFuzzer binaries cleanly on `x86_64-pc-windows-msvc` without Linux/clang sanitizers; substituted with bounded deterministic pure-Rust `SplitMix64` fuzz harnesses (`15,500` W03 cases + `30,500` W02 cases), with continuous Linux `cargo-fuzz` scheduled for `W08` CI (`DL-015`).
  2. **Host/Cloud Egress Isolation:** Rust transport destination checks cannot replace AWS security groups, private VPC routing, IAM scoping, and independent pilot review (`W09`/`W11`).
