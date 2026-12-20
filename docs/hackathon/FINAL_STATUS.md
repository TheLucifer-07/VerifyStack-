# VerifyStack — Hackathon & Engineering Final Status (`W01`–`W09`)

- **Sprint Date:** 2026-12-20
- **Repository:** `D:\Verify-Stack\VerifyStack-` (branch `W-05`)
- **Readiness Classification:** **MVP — Verified Locally End-to-End with Live Hosted Supabase PostgreSQL** (not yet deployed to remote AWS ECS/RDS/Cognito or pushed to GitHub)

---

## 1. Work Package Status

### `W01`–`W05` Confirmed Baseline (Preserved Intact)
- **`W01`–`W02` (`vs-core`, `vs-transport`, `vs-evidence`, `vs-cli`, `demo-api`):** Deterministic 5-probe cross-tenant verification (`tenant_isolation_get`), strict RFC 8259 JSON bounds, RFC 8785 JCS canonicalization & SHA-256 digests, local CLI exit codes (`0`, `10`, `11`, `12`, `13`).
- **`W03` (Safe Transport):** `ProbeTransport`, `ApprovedTarget`, `PolicyValidatingResolver`, `RunDeadline`, `CancellationToken`, `rustls`, bounded streaming & inspection (`65,536` B body / `16,384` B headers).
- **`W04` (Auth, RBAC, Scoped Credentials):** Four-domain `AuthenticatedPrincipal`, Cognito JWT/JWKS validation, SHA-256 CI & runner credentials, zero-DB `vs-runner` with credential rotation detection.
- **`W05` (PostgreSQL Persistence & RLS):** `DbProfile::{Supabase, Local, Rds}`, `verify-full` TLS, least-privilege roles (`vs_api_runtime`, `vs_migrator`, `vs_scheduler`, `vs_retention`), `FORCE ROW LEVEL SECURITY`, `SKIP LOCKED` job queue, fencing, and sweeper recovery.

### `W06` — Evidence Manifest V2 & Release Verification (`IMPLEMENTED & VERIFIED`)
- Added `EvidenceManifestV2`, `EvidenceEnvelope`, `CedarEvidenceBinding`, `ProvenanceKind`, and `evaluate_release_gate` in [`crates/evidence/src/manifest.rs`](../../crates/evidence/src/manifest.rs) and [`crates/evidence/src/release.rs`](../../crates/evidence/src/release.rs).
- Integrated atomic manifest sealing into [`apps/api/src/queue.rs`](../../apps/api/src/queue.rs) (`complete_job`) and release guarantee evaluation into [`apps/api/src/w06_w09_control.rs`](../../apps/api/src/w06_w09_control.rs) (`GET /v1/projects/{p}/releases/{d}/guarantees`).
- Implemented CLI `verifystack evidence export` and `verifystack evidence verify` (exit `14` on tampered JSON/hash mismatch).
- Verified `17/17` tests in `vs-evidence`, live CLI export/tamper rejection, and live `Blocked` -> `Promotable` gate transitions.

### `W07` — Full-Stack React JSX + Axum + Runner + CLI Integration (`IMPLEMENTED & VERIFIED`)
- Preserved the latest React JSX UI and CSS themes (`frontend/src/styles/`), fixing only live-mode link contrast (`.card a:not(.primary)` in [`frontend/src/styles/polish.css`](../../frontend/src/styles/polish.css)) and `OffsetDateTime` parsing (`parseTimestampMs` in [`frontend/src/lib/format.js`](../../frontend/src/lib/format.js)).
- Implemented dual-listener server startup (`API_BIND` + `INTERNAL_BIND`), `APP_ENV=local` loopback ES256 `/v1/auth/local-session`, and full REST control endpoints (`/v1/me`, `/v1/projects`, `/rules`, `/targets`, `/actors`, `/runners`, `/deployments`, `/releases/{d}/guarantees`, `/evidence`, `/cedar-policies`).
- Implemented [`apps/runner/src/main.rs`](../../apps/runner/src/main.rs) job polling, execution, heartbeat, and `/complete` submission.
- Applied migrations `0012`–`0015` and seed `002_demo_bootstrap.sql` to live Supabase PostgreSQL (`aws-0-eu-west-1.pooler.supabase.com:5432`).
- Verified live browser E2E (`9/9` checks in [`frontend/e2e_verify.mjs`](../../frontend/e2e_verify.mjs)) with zero console, page, or HTTP 4xx/5xx errors.

### `W08` — DevSecOps, GitHub Actions & CodeRabbit (`IMPLEMENTED; LOCAL VALIDATED`)
- Created [`.coderabbit.yaml`](../../.coderabbit.yaml) (validated against CodeRabbit v2 JSON Schema) and 40-char SHA-pinned workflows in [`.github/workflows/test.yml`](../../.github/workflows/test.yml), [`.github/workflows/build.yml`](../../.github/workflows/build.yml), [`.github/workflows/verify.yml`](../../.github/workflows/verify.yml), and [`.github/workflows/promote.yml`](../../.github/workflows/promote.yml) (all validated against GitHub Workflow JSON Schema).
- Created [`scripts/security-scan.ps1`](../../scripts/security-scan.ps1); passed `8/8` checks.
- **External Blocker:** `gh` and `coderabbit` CLIs are not installed locally, so remote GitHub PR / Actions / CodeRabbit bot execution could not be triggered.

### `W09` — Native AWS Cedar Integration & Winter Relief Demo (`IMPLEMENTED & VERIFIED`)
- Integrated official `cedar-policy = "4.16.0"` directly in [`crates/core/src/cedar.rs`](../../crates/core/src/cedar.rs) with PolicySet parsing, schema validation, entity construction from trusted actor/resource metadata, Authorizer evaluation (`Owner: ALLOW`, `Challenger own: ALLOW`, `Cross-tenant: DENY`), diagnostic fail-closure, canonical SHA-256 (`cedar_policy_sha256` resilient to PostgreSQL `JSONB` key reordering), and runtime drift detection (`compare_cedar_with_observed`).
- Implemented Winter Relief household allocation endpoints in `demo-api` (`/api/winter-relief/allocations/wr_a_001` and `wr_b_001`), [`rules/WR-001.json`](../../rules/WR-001.json), and [`fixtures/cedar/tenant_isolation.cedar`](../../fixtures/cedar/tenant_isolation.cedar) + [`.cedarschema.json`](../../fixtures/cedar/tenant_isolation.cedarschema.json).
- Verified live end-to-end `WR-001` `PASS` (`EXPECTED_DENIAL_OBSERVED`) in `secure` mode via hosted `vs-runner` and `WR-001` `FAIL` (`exit 10`, `PROTECTED_MARKER_DISCLOSED`, `blocks_release: true`) in `vulnerable` mode.

---

## 2. Exact Test & Verification Ledger

- **Passed:**
  - `cargo fmt --all -- --check`: `PASS` (exit `0`)
  - `cargo clippy --workspace --all-targets --locked -- -D warnings`: `PASS` (0 warnings)
  - `vs-core` (`cargo test -p vs-core --locked`): `49/49 PASS` (incl. `12/12` Cedar tests)
  - `vs-evidence` (`cargo test -p vs-evidence --locked`): `17/17 PASS`
  - `vs-transport` (`cargo test -p vs-transport --locked`): `37/37 PASS`
  - `demo-api` (`cargo test -p demo-api --locked`): `16/16 PASS` (incl. `5/5` Winter Relief tests)
  - `vs-runner` (`cargo test -p vs-runner --locked`): `8/8 PASS`
  - `vs-cli` (`cargo test -p vs-cli --locked`): `2/2 PASS`
  - `vs-api` post-edit core/auth/RBAC/fuzz/RLS (`--lib`, `cognito_and_jwks`, `coverage_and_security_edges`, `property_and_fuzz`, `rbac_ci_runner_axum`, `rls_isolation`): `15/15 PASS`
  - `vs-api` DB/Queue/Schema (`database_integrity`, `postgres_queue_and_concurrency`, `postgres_schema_and_rls`): `8/8 PASS` (executed prior to final 1-line `w06_w09_control.rs` freshness fix)
  - Live E2E API + CLI + Runner + Cedar + Supabase pipeline (`e2e_api_verify.mjs`): `PASS` (`TI-001` & `WR-001` live runs, `Blocked` -> `Promotable`, valid & tampered `exit 14` evidence verify)
  - Live Vulnerable `WR-001` & `TI-001` check (`vuln_wr_verify.mjs`): `PASS` (both exit `10` / `FAIL` / `blocks_release: true`)
  - Frontend ESLint (`eslint src --max-warnings 0`): `PASS` (`0` warnings)
  - Frontend live production build (`VITE_USE_MOCK=false npm run build`): `PASS` (`8.23s`)
  - Playwright live Chromium E2E (`node frontend/e2e_verify.mjs`): `9/9 PASS` (`0` console/page/HTTP errors)
  - Security scan (`scripts/security-scan.ps1`): `8/8 PASS`, `cargo audit` `0` advisories, `npm audit --audit-level=high` `0` vulnerabilities
- **Failed:** `0`
- **Blocked:**
  - `cargo test -p vs-api --test database_performance --locked -- --test-threads=1`: `BLOCKED` (hung `>10m` during 10k synthetic Windows `pg_ctl` stop/backup/restore test and was cancelled)
  - Remote `gh` Actions & `coderabbit` CLI review: `BLOCKED` (CLIs unavailable locally; branch not pushed without authorization)
- **Not Applicable:** AWS cloud deployment (Cognito, RDS, ECS Fargate, KMS provisioning excluded by sprint rules).

---

## 3. Supabase Database State

- **Migrations Applied (`aws-0-eu-west-1.pooler.supabase.com:5432`):** `0001`–`0015` (including `0012` `cedar_policies` & `deployment_mandatory_rules`, `0013` `list_user_accessible_projects` & `list_project_runners_safe`, `0014` runner admin RLS, `0015` `user_discovery` RLS).
- **Live Seeded Records:** `1` organization (`11111111-...1`), `1` non-synthetic active project (`33333333-...1`), `2` users, `2` targets (`v1`, `v2`), `2` actors (`TENANT_B`, `TENANT_A`), `2` rules (`TI-001` v2, `WR-001` v1), `runner-local-01`, `3` Cedar policy versions (`tenant-isolation-core` v1–v3), `3` deployments (including verified `wr-demo-1797777126212`), and live verification run results + canonical manifests.
- **Scale Synthetic Dataset:** Kept isolated to local ephemeral PostgreSQL (`W05.EXT`) per Supabase Free Tier storage limits; NOT generated onto Supabase.

---

## 4. Reproducible Local Startup & 3-Minute Demo Script

### Startup Commands (4 Terminals)
1. **Demo API (`127.0.0.1:8081`):**
   ```powershell
   $env:APP_ENV="local"; $env:DEMO_API_MODE="secure"; $env:DEMO_API_CONTEXT_FAULT="none"; $env:DEMO_API_BIND="127.0.0.1:8081"
   $env:DEMO_API_OWNER_TOKEN="synthetic-local-owner-placeholder"; $env:DEMO_API_CHALLENGER_TOKEN="synthetic-local-challenger-placeholder"
   .\target\debug\demo-api.exe
   ```
2. **Control API (`127.0.0.1:8080` & `127.0.0.1:8082`):**
   ```powershell
   $env:APP_ENV="local"; $env:ALLOW_LOCAL_AUTH_BYPASS="true"; $env:DB_MAX_CONNECTIONS="5"
   .\target\debug\vs-api.exe
   ```
3. **Execution Runner (`vs-runner`, polls `8082`):**
   ```powershell
   $env:APP_ENV="local"; $env:INTERNAL_API_ORIGIN="http://127.0.0.1:8082"
   $env:RUNNER_AUTH_TOKEN="<token_from_002_demo_bootstrap_seed>"
   $env:DEMO_API_OWNER_TOKEN="synthetic-local-owner-placeholder"; $env:DEMO_API_CHALLENGER_TOKEN="synthetic-local-challenger-placeholder"
   .\target\debug\vs-runner.exe
   ```
4. **React Dashboard (`http://127.0.0.1:5173`):**
   ```powershell
   cd frontend
   $env:VITE_USE_MOCK="false"; $env:VITE_API_BASE_URL="http://127.0.0.1:8080"; $env:VITE_PROJECT_ID="33333333-3333-4333-8333-333333333331"
   npm run dev
   ```

### 3-Minute Hackathon Demo Script
1. **0:00–0:40 — Problem & Winter Relief Use Case:** Explain BOLA/tenant isolation risks in municipal aid portals (one tenant reading another household's `wr_b_001` winter relief allocation). Show `rules/WR-001.json` + `fixtures/cedar/tenant_isolation.cedar`.
2. **0:40–1:30 — Live Dashboard & Triggering a Run:** Open `http://127.0.0.1:5173/`, click **Local session -> Continue**, view **Dashboard** KPIs (`Promotable`, `TI-001`, `WR-001`, `runner-local-01`), then open **Verifications -> Run verification**, trigger `WR-001` with `tenant-isolation-core`, and show `QUEUED -> RUNNING -> PASS` in real time.
3. **1:30–2:15 — 5 Probes + AWS Cedar + Evidence Integrity:** Click into **Run Detail** to show all 5 probes (`200`, `200`, `403`, `200`, `200`) alongside live Cedar evaluations (`Owner: ALLOW`, `Cross-tenant: DENY`), then jump to **Evidence** and click **Verify SHA-256** (Chrome WebCrypto matches recorded RFC 8785 digest).
4. **2:15–3:00 — Fail-Closed Gate & Vulnerable Mode:** Open **Releases** to contrast `wr-demo` (`Promotable`) vs `demo-v2` (`Blocked`, `local_untrusted`), then run `DEMO_API_MODE=vulnerable` on port `8083` with `verifystack verify --local --rule rules/WR-001.json` to demonstrate `exit 10` (`FAIL`, `PROTECTED_MARKER_DISCLOSED`, `blocks_release: true`).

---

## 5. Known Limitations & Required Owner Actions

1. **Git Push / Remote CI / CodeRabbit:** Commit and push `W-05` to GitHub when ready so `.github/workflows/*.yml` and `.coderabbit.yaml` execute on GitHub Actions & CodeRabbit.
2. **Hosted Deployment Configuration (`demo` / `pilot`):** For cloud deployment, set `APP_ENV=demo` (or `pilot`), `ALLOW_LOCAL_AUTH_BYPASS=false`, configure real `COGNITO_ISSUER` / `COGNITO_CLIENT_ID`, AWS KMS signing ARN (`EVIDENCE_SIGNING_REQUIRED=true`), and `target_approvals` / `RUNNER_AUTH_SECRET_REF` in Secrets Manager.
3. **Windows `database_performance` test:** Run `cargo test -p vs-api --test database_performance -- --test-threads=1` on Linux/CI (`test.yml`) where `pg_ctl` socket teardown does not hang on Windows.
