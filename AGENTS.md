# AGENTS.md — Persistent Repository Engineering Instructions

All AI coding agents and contributors working in this repository MUST read and obey these instructions alongside the authoritative specification at `docs/VerifyStack_SDE_v2.0.md`.

## 1. Mandatory Specification Consultation

- `docs/VerifyStack_SDE_v2.0.md` is the single source of truth for requirements (`FR-01`–`FR-12`, `NFR-01`–`NFR-12`), architecture decisions (`ADR-01`–`ADR-10`), failure scenarios (`F01`–`F98`), acceptance tests (`T01`–`T48`), and work packages (`W01`–`W11`).
- **Never modify `docs/VerifyStack_SDE_v2.0.md`** unless explicitly directed by the project owners.
- Consult `docs/VerifyStack_SDE_v2.0.md` and `docs/DECISION_LOG.md` before making any architectural, security, schema, or dependency change.
- Record unresolved specification questions in `docs/DECISION_LOG.md` instead of silently inventing requirements.

## 2. Locked Technology Stack

Do not deviate from the locked stack without an explicit ADR approved by founders:
- **Backend & CLI:** Rust, Axum, Tokio, Serde, Reqwest (`rustls`), SQLx, Clap.
- **Frontend:** React with plain JavaScript / JSX and Vite.
- **Database:** PostgreSQL (local & Amazon RDS PostgreSQL; PostgreSQL 17 baseline).
- **Deployment & Cloud:** Docker, ECS Fargate, ECR, AWS Amplify, Amazon Cognito, CloudWatch, Secrets Manager, AWS KMS (pilot signing).
- **Infrastructure-as-Code:** OpenTofu (`infra/aws/`).
- **CI/CD:** GitHub Actions (`.github/workflows/`).

**Prohibited additions:** TypeScript, Next.js, Python backend services, MongoDB, Redis, vector databases, Kubernetes, unnecessary microservices, or AI inference dependencies in the verification path.

## 3. Architectural & Dependency Boundaries

- **Crate layout:** Keep strictly to the three workspace libraries (`crates/core`, `crates/transport`, `crates/evidence`) and three application boundaries (`apps/api`, `apps/runner`, `apps/cli`). Avoid crate sprawl and premature abstractions.
- **Domain core isolation (`vs-core`):** MUST NOT depend on Axum, SQLx, Reqwest, AWS SDK, or frontend code. Verdict evaluation MUST remain pure and deterministic.
- **Execution plane isolation (`vs-runner`):** MUST NOT have direct database access (`DATABASE_URL` or SQLx). Runner communicates only through the scoped internal job API (`apps/api`).
- **Control plane vs. execution:** `apps/api` MUST NOT execute probe requests directly against staging targets; `apps/runner` MUST NOT assign final `PASS` verdicts or sign evidence.
- **No `unsafe` Rust** in application code without a reviewed ADR (`unsafe_code = "forbid"` in root `Cargo.toml`). Avoid `.unwrap()` on untrusted input.

## 4. Mandatory Security & Correctness Invariants

1. Security correctness takes priority over feature completeness.
2. No invalid, incomplete, or unverifiable verification context may ever produce `PASS`.
3. All non-`PASS` outcomes (`FAIL`, `INCONCLUSIVE`, `ERROR`) and missing/stale/unsigned required evidence MUST block release promotion.
4. No secrets, bearer tokens, cookies, or raw protected target responses may be persisted in SQL, logs, evidence manifests, or frontend bundles.
5. Only explicitly operator-approved synthetic staging targets (`GET` only, `tenant_isolation_get` v2) are supported; no arbitrary target registration, redirects, or external scanning.
6. Local loopback fixture exceptions (`APP_ENV=local`) MUST fail startup if enabled in hosted (`demo`/`pilot`) configurations.
7. No automatic probe retries that alter verification semantics; re-execution requires a new run.
8. Preserve immutable historical rule/target/actor configuration versions and canonical evidence records.
9. Do not introduce third-party dependencies without technical justification and toolchain compatibility verification.
10. Do not create AWS deployments, select a software license, or embed real credentials/secrets without explicit founder approval.

## 5. Testing, Verification & Reporting Discipline

- Every task MUST reference its SDE work package (`WXX.Y`), requirement (`FR`/`NFR`), failure IDs (`F01`–`F98`), and acceptance cases (`T01`–`T48`).
- Run `cargo fmt --check`, `cargo clippy`, `cargo test` (and frontend/integration/security tests as applicable) before marking work validated.
- **Never** mark an acceptance test (`T01`–`T48`) as passed unless it was actually executed after the final edit and observed passing without relaxed assertions.
- **Never** create fake implementations, fabricated benchmarks, or synthetic pass outputs.
- Clearly distinguish in `docs/PROGRESS.md` and task reports between: **Implemented**, **Scaffolded**, **Validated**, **Pending**, and **Blocked**.
