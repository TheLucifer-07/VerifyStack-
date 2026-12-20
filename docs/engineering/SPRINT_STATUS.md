# VerifyStack — Four-Hour Autonomous Engineering Sprint Status

- **Sprint Start:** 2026-12-20T18:30:13+05:30 (IST)
- **Target End (240 min):** 2026-12-20T22:30:13+05:30 (IST)
- **Repository:** `D:\Verify-Stack\VerifyStack-` (branch `W-05`, base `d8e2d3f` merging `origin/main` `7a3adc2` + `W05.EXT` `5cd16f9`)
- **Authoritative Spec:** `docs/VerifyStack_SDE_v2.0.md` (immutable)
- **Current Milestone:** **Phase 06 Complete (`2026-12-20T20:46+05:30`, ~136 min elapsed / 240 min budget)**
- **Final Report:** See [`docs/hackathon/FINAL_STATUS.md`](../hackathon/FINAL_STATUS.md) and [`docs/testing/W06_W09_ACCEPTANCE_REPORT.md`](../testing/W06_W09_ACCEPTANCE_REPORT.md).

---

## 1. Phase 01 Repository Audit Summary

### Confirmed Working Baseline (`W01`–`W05` + `W07.2` Sample UI)
- **Rust Workspace (`rustc 1.100.1`, `cargo 1.100.1`):** 7 workspace members (`vs-core`, `vs-transport`, `vs-evidence`, `vs-api`, `vs-runner`, `vs-cli`, `demo-api`). `cargo check --workspace --all-targets --locked` passes cleanly (`6.00s`).
- **`vs-core`:** Strict RFC 8259 JSON pre-validator, `TenantIsolationRule` v2, derived `cross_path`, 5-probe `ExecutionPlan`, pure deterministic `evaluate()`.
- **`vs-transport`:** Centralized `ProbeTransport`, `TargetApproval`, `DestinationPolicy` + `PolicyValidatingResolver`, `RunDeadline`, `rustls`, bounded inspection (`65,536` B body, `16,384` B H2 headers).
- **`vs-evidence`:** RFC 8785 JCS (`canonicalize_value`, `canonicalize_serializable`, `canonicalize_rule`), safe integer/depth bounds, `sha256_hex`, `rule_sha256`.
- **`vs-api`:** Four-domain auth (`HumanPrincipal`, `CiPrincipal`, `RunnerPrincipal`, target actor rejection), Cognito JWT/JWKS, SHA-256 CI/runner auth, PostgreSQL `DbProfile::{Supabase, Local, Rds}`, `0001`–`0011` migrations, `FORCE RLS`, `PgQueueService` (`MAX_QUEUED=50`, `execution_slots=2`, `active_target_slots=1`, `SKIP LOCKED`, fencing, sweeper).
- **`demo-api`:** Seeded A/B invoice fixture (`Secure`/`Vulnerable` + `DEMO_API_CONTEXT_FAULT`).
- **`frontend/`:** React 19 JSX + Vite 7 (`npm ci`, `npm run lint` 0 warnings, `npm run build` 4.02s).

### Missing Functionality (Sprint Scope `W06`–`W09`)
1. **W06 (Evidence & Release Verification):**
   - Full `EvidenceManifestV2` (`schema_version: 2`, deployment provenance, context predicates, sanitized observations, optional Cedar policy binding) & outer `EvidenceEnvelope` in `vs-evidence`.
   - Evidence tamper verification, redaction/canary enforcement, and golden vectors.
   - `ReleasePolicyInput` / `evaluate_release_gate` (`Promotable` vs `Blocked`, 15-min freshness window `900s`, non-empty mandatory rules, provenance, no synthetic/stale/revoked evidence, Cedar policy match).
   - Integration into `vs-api` `complete_job`, `GET /v1/runs/{id}/evidence`, `GET /v1/projects/{p}/releases/{d}/guarantees`, and `verifystack evidence export|verify` CLI.
2. **W07 (Full-Stack Integration):**
   - `apps/api/src/main.rs` currently exits immediately instead of binding `API_BIND` + `INTERNAL_BIND` + sweeper loop.
   - `apps/runner/src/main.rs` currently exits immediately instead of polling `/internal/v1/jobs/claim`, executing probes via `ProbeTransport`, sending heartbeats, and calling `/complete`.
   - Missing public REST routes in `pg_router.rs`: `GET /v1/me`, `GET /v1/projects`, `GET/POST /v1/projects/{p}/rules`, `POST /v1/projects/{p}/rules/{r}/versions`, `POST /v1/projects/{p}/rule-versions/{v}/approve`, `GET /v1/projects/{p}/targets`, `GET /v1/projects/{p}/actors`, `GET/POST /v1/projects/{p}/deployments`, `GET /v1/projects/{p}/releases/{d}/guarantees`, `GET /v1/projects/{p}/runners`, `GET /v1/projects/{p}/evidence`, `GET/POST /v1/projects/{p}/cedar-policies`, plus local-only (`APP_ENV=local`) UI auth session issuance.
   - React JSX frontend (`frontend/src/`) only connects `/runs` and `/runs/:id` in `LiveRuns.jsx`; all other pages (`Overview`, `Rules`, `Releases`, `Evidence`, `Runners`, `SignIn`, run initiation) are still mock-only.
   - `apps/cli`: `init`, `run`, `evidence export`, `evidence verify` subcommands pending.
3. **W08 (DevSecOps & CodeRabbit):**
   - `.github/workflows/` has only `README.md` (no `test.yml`, `build.yml`, `verify.yml`, `promote.yml`).
   - `.coderabbit.yaml` does not exist.
4. **W09 (AWS Cedar Integration & Winter Relief Demo):**
   - `cedar-policy` crate not yet installed or integrated in Rust.
   - No Cedar policy parsing, schema validation, entity construction, authorizer evaluation, checksums, or cross-project/version validation.
   - No Winter Relief demonstration fixture in `demo-api` + `rules/WR-001.json` + Cedar policy.

### Existing Defects / Observations Found in Audit
- `apps/cli/Cargo.toml` emits 1 unused dependency warning for `demo-api`.
- `apps/api/src/queue.rs` `complete_job` writes a minimal ad-hoc `evidence_json` rather than `EvidenceManifestV2`.
- `frontend/vite.config.js` proxy only matches `/verify-api/v1/(projects/.../runs|runs/...)`, blocking `/v1/me`, `/v1/projects`, `/v1/projects/.../rules`, `/v1/projects/.../releases/...`, `/v1/projects/.../evidence`, `/v1/auth/...`, etc.

### External Blockers
- `gh` (GitHub CLI) is not installed on this Windows machine.
- `coderabbit` CLI is not installed on this Windows machine (local independent security & code review will run alongside `.coderabbit.yaml` schema validation).
- Hosted AWS cloud deployment is explicitly out of scope (`Do not require AWS cloud deployment / Do not provision chargeable resources`).
- `DATABASE_URL` / `MIGRATION_DATABASE_URL` target live Supabase PostgreSQL (`verify-full` + `.secrets/supabase-prod-ca.crt`). Destructive resets against shared Supabase data are prohibited; isolated test projects or local PostgreSQL `19` (`C:\Program Files\PostgreSQL\19\bin`) will be used for destructive/concurrency tests.

---

## 2. Agent Assignments & Non-Overlapping File Ownership

| Agent | Role | Exclusive Owned Files / Directories |
|---|---|---|
| **Agent 01** | Engineering Coordinator | `Cargo.toml`, `Cargo.lock`, `database/migrations/0012_*.sql`, `apps/api/src/{lib.rs,db.rs,main.rs,pg_router.rs}`, `apps/runner/src/main.rs`, `apps/cli/`, `docs/engineering/SPRINT_STATUS.md`, `docs/hackathon/FINAL_STATUS.md`, root `README.md` |
| **Agent 02** | W06 Evidence & Release Verification | `crates/evidence/src/{manifest.rs,release.rs,lib.rs}`, `crates/evidence/tests/*`, `apps/api/src/evidence_service.rs` (pure DB-free helper/mapper or wired cleanly via Coordinator) |
| **Agent 03** | W07 Full-Stack Integration (React JSX + API Client) | `frontend/vite.config.js`, `frontend/src/lib/{api.js,liveApi.js,auth.js,format.js}`, `frontend/src/routes.jsx`, `frontend/src/pages/*`, `frontend/src/components/layout/TopBar.jsx` (preserve visual design/CSS completely) |
| **Agent 04** | W08 DevSecOps & CodeRabbit | `.coderabbit.yaml`, `.github/workflows/{test.yml,build.yml,verify.yml,promote.yml}`, `scripts/security-scan.ps1`, `docs/security/CODERABIT_AND_CI_REPORT.md` |
| **Agent 05** | W09 AWS Cedar & Winter Relief | `crates/core/src/cedar.rs`, `crates/core/tests/cedar_tests.rs`, `demo-api/src/{fixtures.rs,models.rs,routes.rs}`, `rules/WR-001.json`, `fixtures/cedar/*` |
| **Agent 06** | Independent QA & Security Validation | `tests/integration/*`, `tests/security/*`, `frontend/e2e_verify.mjs`, `docs/testing/W06_W09_ACCEPTANCE_REPORT.md` (read-only audit + independent test execution) |

> **Shared-File Rule:** Only **Agent 01 (Coordinator)** modifies `Cargo.toml`, `Cargo.lock`, `crates/core/src/lib.rs`, `apps/api/src/{lib.rs,db.rs,main.rs,pg_router.rs,queue.rs}`, `apps/runner/src/main.rs`, and `database/migrations/`.

---

## 3. Frozen Shared Contracts (Phase 01 Freeze)

### Contract A — Cedar Policy Evaluation (`vs_core::cedar`)
- Crate: `cedar-policy = "4.16.0"` added to `[workspace.dependencies]` and `crates/core/Cargo.toml`.
- Types exported by `vs_core::cedar`:
  - `CedarDecision` (`Allow | Deny`)
  - `CedarScenarioOutcome { owner_own: CedarDecision, challenger_own: CedarDecision, cross_tenant: CedarDecision }`
  - `CedarPolicyPackage { policy_id: Uuid, project_id: Uuid, policy_key: String, version: i32, policy_text: String, schema_json: serde_json::Value, sha256: String }`
  - `CedarEvaluationReport { policy_key: String, policy_version: i32, policy_sha256: String, schema_valid: bool, scenario: CedarScenarioOutcome, expected_matches_isolation: bool, diagnostics: Vec<String> }`
  - `evaluate_tenant_isolation_policy(pkg: &CedarPolicyPackage, expected_project_id: Uuid, expected_sha256: Option<&str>, ctx: &CedarEntityInput) -> Result<CedarEvaluationReport, CedarError>`
- Invariants:
  - Cross-project policy reference (`pkg.project_id != expected_project_id`) -> `Err(CedarError::CrossProjectPolicy)`.
  - Checksum mismatch (`expected_sha256` != `pkg.sha256` or computed SHA-256) -> `Err(CedarError::PolicyVersionMismatch)`.
  - Any policy parse error, schema validation error, missing required entity attribute, or authorizer diagnostic -> fail closed (never treated as valid `PASS`).
  - Expected isolation: `owner_own == Allow && challenger_own == Allow && cross_tenant == Deny`.

### Contract B — Evidence Manifest V2 & Release Gate (`vs_evidence`)
- `EvidenceManifestV2`:
  - `schema_version: u16` (must be `2`)
  - `run_id`, `project_id`, `rule_version_id`, `rule_sha256`, `plan_sha256`, `target_version_id`, `actor_versions: [Uuid; 2]`
  - `deployment: { deployment_id: Option<Uuid>, artifact_digest: String, revision: String, provenance: String }` (`"verified" | "local_untrusted" | "caller_declared"`)
  - `fixture_revision: String`, `runner_image_digest: String`
  - `cedar: Option<CedarEvidenceBinding>` (`policy_id`, `policy_key`, `policy_version`, `policy_sha256`, `owner_decision`, `challenger_own_decision`, `cross_tenant_decision`, `diagnostics_clean`)
  - `context: { pre_valid: bool, post_valid: bool, distinct_tenants: bool, revision_stable: bool }`
  - `observations: Vec<EvidenceObservationEntry>`
  - `outcome`, `reason`, `observed_violation`, `scope`, `started_at`, `completed_at`
- `EvidenceEnvelope`:
  - `manifest: EvidenceManifestV2`
  - `evidence_hash: String` (64-hex SHA-256 of RFC 8785 canonical `manifest`)
  - `canonical_algorithm: String` (`"RFC8785-JCS"`)
  - `digest_algorithm: String` (`"SHA-256"`)
  - `signing_status: String` (`"unsigned" | "signed"`)
- `ReleaseGateReport`:
  - `deployment_id`, `artifact_digest`, `status` (`"Promotable" | "Blocked"`), `blocking_reasons: Vec<String>`, `freshness_window_seconds: i64` (default `900`), `rules: Vec<RuleCoverageStatus>` (state in `NOT_TESTED | QUEUED | RUNNING | PASS | FAIL | INCONCLUSIVE | ERROR | STALE`).

### Contract C — Public REST Surface (`vs-api` <-> `frontend/` & `vs-cli`)
Base `/v1` (proxied at `/verify-api/v1` in Vite dev server):
- `GET /healthz`, `GET /readyz`
- `POST /v1/auth/local-session` (enabled ONLY when `APP_ENV=local`, returns short-lived local-mode bearer JWT signed with ephemeral/local key for seeded local admin/developer user; 404/403 in `demo`/`pilot`)
- `GET /v1/me` -> `{ principal_type, subject, issuer, user_id, role, orgs, projects }`
- `GET /v1/projects` -> `{ items: [...] }`
- `GET, POST /v1/projects/{p}/rules` & `POST /v1/projects/{p}/rules/{r}/versions` & `POST /v1/projects/{p}/rule-versions/{v}/approve`
- `GET /v1/projects/{p}/targets`, `GET /v1/projects/{p}/actors`, `GET /v1/projects/{p}/runners`
- `GET, POST /v1/projects/{p}/deployments`
- `GET, POST /v1/projects/{p}/runs`, `GET /v1/runs/{id}`, `GET /v1/runs/{id}/evidence`, `GET /v1/projects/{p}/evidence`
- `GET /v1/projects/{p}/releases/{d}/guarantees` (returns `ReleaseGateReport` + rule coverage)
- `GET, POST /v1/projects/{p}/cedar-policies` (returns project Cedar policies, checksums, and evaluation status)
- `GET /v1/projects/{p}/summary`, `GET /v1/projects/{p}/audit-events`

### Contract D — Winter Relief Demonstration Fixture (`demo-api` + `rules/WR-001.json`)
- `demo-api` exposes `/api/winter-relief/allocations/{id}` alongside `/api/invoices/{id}`:
  - `wr_b_001` owned by `tenant_b` (`sub_tenant_b_001`), marker `synthetic-wr-b-canary-001`, heating grant payload (`program: "WinterRelief-2026"`, `allocation_usd_cents: 65000`, `household_ref: "hh_north_b_01"`).
  - `wr_a_001` owned by `tenant_a` (`sub_tenant_a_001`), marker `synthetic-wr-a-canary-001`, heating grant payload (`program: "WinterRelief-2026"`, `allocation_usd_cents: 45000`, `household_ref: "hh_south_a_01"`).
  - In `FixtureMode::Secure`: owner gets `200`, cross-tenant gets `403 {"code":"TENANT_ACCESS_DENIED",...}`.
  - In `FixtureMode::Vulnerable`: cross-tenant leaks `wr_b_001` with `200` (`FAIL`).

---

## 4. 240-Minute Sprint Schedule & Milestone Ledger

| Milestone | Target Elapsed | Status | Notes |
|---|---|---|---|
| **Minute 15** | 0–15 min | **COMPLETED** | Audit complete, contracts frozen, `SPRINT_STATUS.md` created |
| **Minute 60** | 15–60 min | In Progress | Launch W06, W07, W08, W09 agents in parallel |
| **Minute 100** | 60–100 min | Pending | W06 & W09 core complete, W07 & W08 progressing |
| **Minute 130** | 100–130 min | Pending | Phase 02 complete; start Phase 03 integration |
| **Minute 160** | 130–160 min | Pending | Full-stack live execution (`React -> Axum -> Cedar -> Runner -> Demo API -> Evidence -> Supabase -> Dashboard`) |
| **Minute 200** | 160–200 min | Pending | Parallel QA & Security Test Groups A–H |
| **Minute 220** | 200–220 min | Pending | P0/P1 defect remediation & regression |
| **Minute 240** | 220–240 min | Pending | Final documentation & `docs/hackathon/FINAL_STATUS.md` |
