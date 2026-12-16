# Architecture — VerifyStack

This document summarizes the architectural design and dependency boundaries defined in [docs/VerifyStack_SDE_v2.0.md](file:///Users/animireddyhemachandu/Desktop/VerifyStack/docs/VerifyStack_SDE_v2.0.md) (Sections 3–9, 12, 19).

## 1. Plane Separation & Component Responsibilities

VerifyStack separates the **Control Plane**, **Execution Plane**, **Domain Core**, and **Client Surfaces**:

```mermaid
flowchart TB
  UI["React SPA (frontend/)"] --> COG["Amazon Cognito (PKCE)"]
  UI --> ALB["HTTPS ALB / Local API"]
  CLI["CLI verifystack (apps/cli)"] --> ALB
  CI["GitHub Actions"] --> ALB
  ALB --> API["Control API vs-api (apps/api)"]
  API --> DB["PostgreSQL 17 / RDS"]
  RUN["Execution Runner vs-runner (apps/runner)"] -->|Private internal job API| API
  RUN --> TARGET["Approved Synthetic Fixture (demo-api/)"]
  RUN --> SM["Secrets Manager / Local Fixture Env"]
  API -. "Pilot only" .-> KMS["AWS KMS Sign/Verify"]
```

| Component | Path | Responsibility | Explicit Exclusions |
|---|---|---|---|
| Domain Core | `crates/core` (`vs-core`) | Rule schema types, server-derived 5-probe plan, observation validation, pure deterministic evaluator, reason codes | No Axum, SQLx, Reqwest, AWS SDK, or UI deps |
| Safe Transport | `crates/transport` (`vs-transport`) | Approved target policy, connection-coupled DNS/IP checks, verified TLS (`rustls`), bounded HTTP GET inspector, credential/context interfaces | No DB persistence, no verdict finalization |
| Evidence | `crates/evidence` (`vs-evidence`) | RFC 8785 canonical JSON, SHA-256 digest, redacted manifest export, KMS signing interface (pilot) | No raw HTTP traffic or target secrets |
| Control API | `apps/api` (`vs-api`) | Public REST (`/v1`), private internal job API (`/internal/v1`), Cognito/CI/runner auth, project RBAC, PostgreSQL queue/slots/leases, verdict recomputation | Never directly probes staging targets |
| Runner | `apps/runner` (`vs-runner`) | Claims job via internal API, validates context, executes bounded 5-probe sequence, sends heartbeats and sanitized observations | **Zero direct DB access**; cannot approve targets or assign `PASS` |
| CLI | `apps/cli` (`vs-cli` -> `verifystack`) | Local fixture verification (`--local`), rule validation, hosted run trigger/poll, evidence export/verify | Local runs marked untrusted for hosted promotion |
| Frontend | `frontend/` | React (JS/JSX) + Vite guarantee registry, run history, probe observation viewer | Public config only; no TypeScript or secrets |
| Demo Oracle | `demo-api/` | Synthetic A/B fixture in isolated secure/vulnerable/fault modes | Synthetic data only; never public arbitrary target |

## 2. Dependency Direction Rules

Cargo workspace dependencies enforce one-way layering:
- `vs-core`: no internal or external I/O dependencies.
- `vs-transport`: depends on `vs-core`.
- `vs-evidence`: depends on `vs-core`.
- `vs-api`: depends on `vs-core`, `vs-evidence` (never `vs-transport`).
- `vs-runner`: depends on `vs-core`, `vs-transport` (never SQLx/PostgreSQL).
- `vs-cli`: depends on `vs-core`, `vs-transport`, `vs-evidence`.

## 3. Five-Probe Verification & Verdict Precedence

Every `tenant_isolation_get` verification executes a deterministic sequence (SDE Section 5.3–5.4):
1. Pre-context validation (distinct subject/tenant, active status, fixture revision, credential lifetime).
2. **P1 (owner positive control):** Tenant B reads B's resource -> expected `200` matching `owner_control`.
3. **P2 (challenger positive control):** Tenant A reads A's resource -> expected `200` matching `challenger_control`.
4. **P3 (cross-tenant negative probe):** Tenant A requests B's derived path -> expected structured denial (`403` or approved `404`), zero protected markers.
5. **P4 (post-owner control):** Tenant B reads B's resource.
6. **P5 (post-challenger control):** Tenant A reads A's resource.
7. Post-context validation (revision stability and valid identity context).

Verdict precedence is strictly fail-closed (`ERROR` > pre-context `INCONCLUSIVE` > P3 `FAIL` > P3 `INCONCLUSIVE` > postcondition `INCONCLUSIVE` > `PASS` > `INCONCLUSIVE`), and `vs-api` recomputes the final verdict from sanitized observations.

## 4. Persistence & Queue Model (Planned for W05)

PostgreSQL 17 provides relational integrity, composite `(project_id, referenced_id)` foreign keys, immutable version rows (`rule_versions`, `target_versions`, `actor_versions`), bounded concurrency slots (`execution_slots` = 2 global, 1 per target), `FOR UPDATE SKIP LOCKED` claim transactions, attempt fencing, 15 s leases, 45 s run deadlines, and atomic terminal result writes.

## Centralized Safe Transport & Bounded Response Inspection (`W03`)

All outbound verification HTTP traffic runs exclusively through `ProbeTransport` (`crates/transport/src/client.rs`), enforcing strict module isolation:

1. **Target Approval & Policy Gate (`target.rs`, `policy.rs`):** `TargetApproval::validate` + `ApprovedTarget::authorize_request_target` bind probes to exact approved origins (`ExecutionProfile::{Local, AwsDemo, ControlledPilot}`), GET-only method, allowlisted relative paths, non-expired approvals, and `RevocationChecker`. `TransportPolicy::validate_runtime_gate` rejects local configuration outside `APP_ENV=local` (`T23`) and disables `ControlledPilot` fail-closed until `UD-07` & `W09` gates pass.
2. **Destination & Connection Coupling (`destination.rs`, `resolver.rs`):** `PolicyValidatingResolver` validates DNS answers against `DestinationPolicy` (blocking loopback, RFC 1918, IMDS `169.254.0.0/16`, IPv6 ULA/link-local/NAT64/6to4/mapped ranges unless explicitly scoped) and detects cross-probe DNS rebinding before TCP connect.
3. **HTTP/TLS Hardening, Deadlines & Bounded Inspection (`client.rs`, `deadline.rs`, `cancellation.rs`, `limits.rs`, `inspector.rs`, `observation.rs`):** Uses `reqwest 0.13.5` (`rustls` + `http2` only, TLS >= 1.2 + SNI, `.redirect(Policy::none())`, `.no_proxy()`, `.retry(never())`, no cookies, no auto-decompression), a single shared monotonic `RunDeadline` (`2s` connect, `5s` per probe, `45s` run), cooperative `CancellationToken`, `65,536` B max streamed response body, HTTP/2 wire header limit `16,384` B + HTTP/1.1 count cap `64` / post-parse `16,384` B check, and pure strict JSON inspection emitting sanitized `ProbeObservation` records without raw secrets or untrusted bodies (`vs-core::evaluate` stays the sole verdict owner).
