# VerifyStack

**VerifyStack** is a continuous application authorization guarantee verification platform that turns explicit cross-tenant authorization contracts into deterministic, context-validated, release-bound verification evidence.

> **Project status:** `W01`–`W09` core, integration, CI/CD, and AWS Cedar work packages are implemented and verified locally against **live Supabase PostgreSQL** (`verify-full` TLS, least-privilege `vs_api_runtime` / `vs_migrator` roles, migrations `0001`–`0015`, `FORCE RLS`, and seeded Winter Relief + Invoice fixtures) alongside isolated ephemeral PostgreSQL tests. Pure verification core + native AWS Cedar (`vs-core` + `cedar-policy 4.16.0`), RFC 8785 Evidence Manifest V2 + release gate (`vs-evidence`), safe transport (`vs-transport`), Axum control API (`vs-api`), zero-DB polling runner (`vs-runner`), CLI (`verifystack`), Winter Relief fixture (`demo-api`), React JSX live dashboard (`frontend/`), GitHub Actions (`test`, `build`, `verify`, `promote`), and CodeRabbit v2 config (`.coderabbit.yaml`) are operational. See [docs/hackathon/FINAL_STATUS.md](docs/hackathon/FINAL_STATUS.md) for exact verification evidence, test statuses, and remaining owner actions.

## Quick Local Live Full-Stack Startup (`W06`–`W09` + Winter Relief)

Run the live end-to-end stack (`React JSX -> Axum vs-api -> AWS Cedar -> vs-runner -> demo-api -> Evidence -> Supabase PostgreSQL`):

1. **Apply database migrations (`0001`–`0015`) & demo bootstrap (`001`–`002`)** against your PostgreSQL target (or `.env` Supabase with `.secrets/supabase-prod-ca.crt`).
2. **Start the approved synthetic fixture (`demo-api` in secure mode on `127.0.0.1:8081`):**
   ```powershell
   $env:APP_ENV="local"; $env:DEMO_API_MODE="secure"; $env:DEMO_API_CONTEXT_FAULT="none"; $env:DEMO_API_BIND="127.0.0.1:8081"
   $env:DEMO_API_OWNER_TOKEN="synthetic-local-owner-placeholder"; $env:DEMO_API_CHALLENGER_TOKEN="synthetic-local-challenger-placeholder"
   cargo run -p demo-api --locked
   ```
3. **Start the Control API (`vs-api`, public `127.0.0.1:8080`, internal `127.0.0.1:8082`):**
   ```powershell
   $env:APP_ENV="local"; $env:ALLOW_LOCAL_AUTH_BYPASS="true"; $env:DB_MAX_CONNECTIONS="5"
   cargo run -p vs-api --locked
   ```
4. **Start the Execution Runner (`vs-runner`, polls internal API with zero DB access):**
   ```powershell
   $env:APP_ENV="local"; $env:INTERNAL_API_ORIGIN="http://127.0.0.1:8082"
   $env:RUNNER_AUTH_TOKEN="<local_runner_token_seeded_by_002_demo_bootstrap>"
   $env:DEMO_API_OWNER_TOKEN="synthetic-local-owner-placeholder"; $env:DEMO_API_CHALLENGER_TOKEN="synthetic-local-challenger-placeholder"
   cargo run -p vs-runner --locked
   ```
5. **Start the Live React Dashboard (`frontend/` on `http://127.0.0.1:5173`):**
   ```powershell
   cd frontend
   npm ci
   $env:VITE_USE_MOCK="false"; $env:VITE_API_BASE_URL="http://127.0.0.1:8080"; $env:VITE_PROJECT_ID="33333333-3333-4333-8333-333333333331"
   npm run dev
   ```
   Sign in via **Local session** on `/sign-in`, inspect **Dashboard**, trigger a live `WR-001` (Winter Relief) or `TI-001` verification run under **Verifications**, inspect Cedar `ALLOW`/`DENY` decisions in **Run Detail**, verify canonical SHA-256 digests in **Evidence**, and check `Promotable` vs `Blocked` gates in **Releases**.

## Explore the sample dashboard (No Backend Required)

The React dashboard runs locally with synthetic data. You can inspect a failed verification, follow its five probes, compare release decisions and review sample evidence without starting the backend. **Sample results cannot authorize a release.**

![VerifyStack sample dashboard showing verification history, a blocked release and four rules](docs/images/dashboard.png)

[Dark mode](docs/images/dashboard-dark.png) · [Mobile layout](docs/images/dashboard-mobile.png) · [Interface and motion](frontend/README.md#interface-and-motion)

With Node.js 22.12+ and npm, run these commands from the repository root.

```sh
cd frontend
npm ci
npm run dev
```

Open the URL printed by Vite, usually [localhost:5173](http://localhost:5173/). See the [dashboard guide](frontend/README.md) for a walkthrough, metric definitions and browser checks. The [interaction guide](frontend/README.md#explore-the-interactions) covers Back navigation, chart keyboard shortcuts, filtering and reduced motion.

## Quick Local CLI Usage (`W02.4`)

1. Start the synthetic fixture in one terminal:
   ```sh
   APP_ENV=local DEMO_API_MODE=secure DEMO_API_BIND=127.0.0.1:8081 cargo run -p demo-api
   ```
2. Validate a rule contract and inspect its canonical SHA-256 hash:
   ```sh
   cargo run -p vs-cli -- validate --rule rules/TI-001.json
   ```
3. Run five-probe local verification against the synthetic fixture (local untrusted provenance; unsuitable for hosted promotion):
   ```sh
   cargo run -p vs-cli -- verify --local --rule rules/TI-001.json
   ```

4. Run hosted verification, export canonical RFC 8785 evidence, and verify SHA-256 integrity:
   ```powershell
   $env:VS_API_TOKEN="<jwt_or_ci_token>"
   verifystack run --project <PROJECT_UUID> --org <ORG_UUID> --rule-version <RULE_VER_UUID> --target-version <TARGET_VER_UUID> --owner-actor <OWNER_UUID> --challenger-actor <CHALLENGER_UUID> --deployment <DEPLOY_UUID> --cedar-policy <CEDAR_UUID>
   verifystack evidence export --run <RUN_UUID> --output evidence.json
   verifystack evidence verify --input evidence.json --expected-deployment <DEPLOY_UUID>
   ```

## AWS Cedar Policy & Winter Relief Demo (`W09`)

- **Native Cedar Runtime:** `crates/core/src/cedar.rs` integrates the official `cedar-policy` (`4.16.0`) Rust crate (`PolicySet`, `Schema`, `Entities`, `Request`, `Authorizer`) with canonical SHA-256 policy digests (`cedar_policy_sha256`), cross-project isolation checks, diagnostic fail-closure, and runtime drift comparison (`compare_cedar_with_observed`).
- **Policy & Schema Fixtures:** [fixtures/cedar/tenant_isolation.cedar](fixtures/cedar/tenant_isolation.cedar) and [fixtures/cedar/tenant_isolation.cedarschema.json](fixtures/cedar/tenant_isolation.cedarschema.json).
- **Winter Relief Household Allocation Demo (`WR-001`):** [rules/WR-001.json](rules/WR-001.json) verifies `demo-api` routes `/api/winter-relief/allocations/{wr_a_001,wr_b_001}` (returning `PASS` / `EXPECTED_DENIAL_OBSERVED` in `secure` mode, and `FAIL` / `PROTECTED_MARKER_DISCLOSED` exit `10` in `vulnerable` mode).

## Synthetic Scale Dataset, Benchmarks & RLS Validation (`W05.EXT`)

VerifyStack includes a deterministic PostgreSQL `COPY` synthetic generator and multi-client RLS benchmark suite (`apps/api/src/synthetic.rs`, `seed_mock_data`, `benchmark_database`) targeting isolated local PostgreSQL (`small`: 1k, `dev`: 10k, `integration`: 100k, `scale`: 1M, `stress`: 5M preset). Safety controls block production/RDS hosts (`APP_ENV=demo|pilot`, `*.rds.amazonaws.com`), isolate synthetic runs via `is_synthetic = true` + `ck_synthetic_never_signed` + `r.is_synthetic = false` runner exclusion, and require `--allow-synthetic` + `--confirm-cleanup` for cleanup.

```sh
# Dry-run 1M distribution check (zero DB changes)
cargo run -p vs-api --bin seed_mock_data -- --config fixtures/synthetic/dataset_config.toml --size scale --dry-run --allow-synthetic

# Seed local isolated synthetic DB (`SEED_DATABASE_URL` / `MIGRATION_DATABASE_URL`), benchmark 10/50/100 clients (`DATABASE_URL`), and clean synthetic rows only
./scripts/seed-mock-data.sh scale
./scripts/benchmark-db.sh 10,50,100 10
./scripts/reset-mock-data.sh
```

See [W05 Synthetic Data Report](file:///D:/Verify-Stack/VerifyStack-/docs/testing/W05_SYNTHETIC_DATA_REPORT.md), [W05 Database Benchmark Report](file:///D:/Verify-Stack/VerifyStack-/docs/testing/W05_DATABASE_BENCHMARK.md), and [W05 RLS Security Report](file:///D:/Verify-Stack/VerifyStack-/docs/testing/W05_RLS_SECURITY_REPORT.md).

## Architecture Overview

VerifyStack separates the **control plane**, **execution plane**, **domain core**, and **client interfaces**:

- `crates/core` (`vs-core`) — Deterministic rule validation, plan compilation, observation validation, verdict evaluation, and typed reason codes. Zero HTTP, SQL, AWS SDK, or UI dependencies.
- `crates/transport` (`vs-transport`) — Safe HTTP probe transport, approved-target policy, bounded response inspection, and credential/context adapter boundaries.
- `crates/evidence` (`vs-evidence`) — RFC 8785 canonical JSON representation, SHA-256 digesting, redacted export, and pilot KMS signing interface.
- `apps/api` (`vs-api`) — Axum control plane API (auth, authorization, queue/leases, verdict recomputation, PostgreSQL persistence).
- `apps/runner` (`vs-runner`) — Execution plane worker polling internal job APIs and executing bounded probes. **No direct database access.**
- `apps/cli` (`vs-cli`, binary `verifystack`) — Local verification CLI, hosted run trigger/poll, and evidence verification.
- `frontend/` — React (JavaScript/JSX) + Vite web dashboard.
- `demo-api/`, `fixtures/`, `rules/` — Controlled synthetic A/B staging fixtures and `tenant_isolation_get` rules.
- `contracts/`, `database/migrations/`, `tests/`, `infra/aws/`, `scripts/` — API/JSON contracts, PostgreSQL 17 migrations, verification suites, OpenTofu AWS IaC, and developer tooling.

## Scope & Product Boundaries

VerifyStack v2.0 MVP targets **authorized synthetic staging environments only**, **HTTP `GET` only**, and a single rule kind (`tenant_isolation_get`). It does not perform production scanning, mutation testing, arbitrary URL discovery, credential guessing, or AI-based verdicts. All non-`PASS` outcomes (`FAIL`, `INCONCLUSIVE`, `ERROR`) block release promotion.

## Documentation

- Authoritative Specification: [docs/VerifyStack_SDE_v2.0.md](docs/VerifyStack_SDE_v2.0.md)
- Agent & Engineering Constraints: [AGENTS.md](AGENTS.md)
- Architecture: [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md)
- Development Setup: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)
- Implementation Plan (`W01`–`W11`, `F01`–`F98`, `T01`–`T48`): [docs/IMPLEMENTATION_PLAN.md](docs/IMPLEMENTATION_PLAN.md)
- Threat Model: [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md)
- Decision Log & Unresolved Questions: [docs/DECISION_LOG.md](docs/DECISION_LOG.md)
- Implementation Progress: [docs/PROGRESS.md](docs/PROGRESS.md)
- W06–W09 Hackathon Final Status & 3-Minute Demo Script: [docs/hackathon/FINAL_STATUS.md](docs/hackathon/FINAL_STATUS.md)
- W06–W09 Acceptance Report: [docs/testing/W06_W09_ACCEPTANCE_REPORT.md](docs/testing/W06_W09_ACCEPTANCE_REPORT.md)
- W08 DevSecOps & CodeRabbit Report: [docs/security/CODERABIT_AND_CI_REPORT.md](docs/security/CODERABIT_AND_CI_REPORT.md)
- Sprint Execution Status: [docs/engineering/SPRINT_STATUS.md](docs/engineering/SPRINT_STATUS.md)
- Contributing: [CONTRIBUTING.md](CONTRIBUTING.md)
- Security Policy: [SECURITY.md](SECURITY.md)

## Licensing

License selection is **pending founder approval** (see [docs/DECISION_LOG.md](docs/DECISION_LOG.md) and SDE Section 19.2). No software license has been applied yet.
