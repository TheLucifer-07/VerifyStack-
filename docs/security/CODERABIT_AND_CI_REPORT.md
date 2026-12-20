# W08 DevSecOps, GitHub Actions & CodeRabbit Report

- **Workstream:** W08 (`T34`–`T38`, SDE Section 13)
- **Repository:** `D:\Verify-Stack\VerifyStack-`
- **Date:** 2026-12-20
- **Status:** Implemented (local static, schema, audit, and secret-hygiene checks executed; GitHub remote CI execution and CodeRabbit cloud/CLI runs blocked by missing `gh` / `coderabbit` CLIs on host)

---

## 1. Deliverables Summary

| Deliverable | Path | Purpose | Validation Status |
|---|---|---|---|
| CodeRabbit v2 config | `.coderabbit.yaml` | Assertive PR review profile, `request_changes_workflow: true`, path instructions for `crates/**`, `apps/**`, `database/migrations/**`, `frontend/src/**`, `.github/workflows/**`, `rules/**` | Validated against `https://coderabbit.ai/integrations/schema.v2.json` (`jsonschema.validate PASSED`) |
| CI test & lint workflow | `.github/workflows/test.yml` | Runs `cargo fmt --all -- --check`, `cargo clippy --workspace --all-targets --locked -- -D warnings`, `cargo test --workspace --locked`, rule validation, frontend `npm ci` / `npm run lint` / `npm run build`, action SHA pinning check, and `scripts/security-scan.ps1` | Validated against `https://json.schemastore.org/github-workflow.json` (`PASSED`) |
| Supply chain build workflow | `.github/workflows/build.yml` | Minimal permissions (`contents: read`, `packages: write`), `cargo audit`, `npm audit --audit-level=high`, `docker compose config --quiet`, conditional `docker build` (plus release binary fallback while root `Dockerfile` is deferred to W09), CycloneDX & SPDX SBOM generation (`anchore/sbom-action`), Trivy FS scan (`CRITICAL,HIGH`) | Validated against `https://json.schemastore.org/github-workflow.json` (`PASSED`) |
| Verification gate workflow | `.github/workflows/verify.yml` | Fail-closed gate starting `demo-api` + running `verifystack verify --local` (exits `0` only on `PASS` with `blocks_release: false` and non-empty observations; verifies negative control exits `10` / `FAIL`); supports `hosted_staging` release guarantee checks via protected `staging-verification` environment | Validated against `https://json.schemastore.org/github-workflow.json` (`PASSED`) |
| Protected promotion gate | `.github/workflows/promote.yml` | Branch/fork-PR guard (`main` only, never `pull_request` / `pull_request_target`), validates `sha256:<64-hex>` immutable digest format, calls `verify.yml` as mandatory gate, uses GitHub OIDC (`id-token: write`) in protected `production-promotion` environment, verifies release guarantees match exact digest before promotion | Validated against `https://json.schemastore.org/github-workflow.json` (`PASSED`) |
| Local security scanner | `scripts/security-scan.ps1` | Executes `cargo audit`, `npm audit --audit-level=high`, tracked-file secret scan (`AKIA`, `BEGIN ... PRIVATE KEY`, `vs_ci_`/`vs_run_` outside tests/docs, hardcoded passwords), Rust `unsafe` block & `unsafe_code = "forbid"` check, and GitHub Actions 40-char SHA pinning audit | Executed cleanly (`RESULT: PASSED`, exit code `0`) |

---

## 2. Supply-Chain Pinning & Least-Privilege Matrix (SDE Section 13)

All third-party GitHub Actions in `.github/workflows/*.yml` are pinned by full 40-character commit SHA verified directly via `git ls-remote` against GitHub:

| Action | Version Comment | Verified Commit SHA |
|---|---|---|
| `actions/checkout` | `v4.2.2` | `11bd71901bbe5b1630ceea73d27597364c9af683` |
| `actions/setup-node` | `v4.4.0` | `49933ea5288caeca8642d1e84afbd3f7d6820020` |
| `dtolnay/rust-toolchain` | `master` (reads `rust-toolchain.toml`) | `d915a31d3cb64096b97269d1c7dd6373c82e7d31` |
| `Swatinem/rust-cache` | `v2.9.3` (dereferenced commit `^{}`) | `d1527c8f67ef9af357290475d4af4b0fab8f12e0` |
| `actions/upload-artifact` | `v4.6.2` | `ea165f8d65b6e75b540449e92b4886f43607fa02` |
| `docker/setup-buildx-action` | `v3.10.0` | `b5ca514318bd6ebac0fb2aedd5d36ec1b5c232a2` |
| `anchore/sbom-action` | `v0.19.0` | `9f7302141466aa6482940f15371237e9d9f4c34a` |
| `aquasecurity/trivy-action` | `v0.30.0` | `6c175e9c4083a92bbca2f9724c8a5e33bc2d97a5` |
| `aws-actions/configure-aws-credentials` | `v4.1.0` | `ececac1a45f3b08a01d2dd070d28d111c5fe6722` |

Workflow security controls enforced:
- Top-level and job-level `permissions:` restricted to least privilege (`contents: read` for `test.yml`/`verify.yml`, `contents: read` + `packages: write` for `build.yml`, `contents: read` + `id-token: write` for `promote.yml`).
- No `pull_request_target` triggers; fork PRs cannot trigger `build.yml`, `hosted_staging` in `verify.yml`, or `promote.yml`.
- Concurrency groups on `build.yml`, `verify.yml`, and `promote.yml` set `cancel-in-progress: false` so verification/promotion runs are never silently cancelled.
- No `set -x` shell tracing near credentials; all dynamic inputs/variables are bound via `env:` blocks to prevent script injection.

---

## 3. Local Tool Availability & Honest Limitations

- **`coderabbit` CLI:** **NOT INSTALLED** on this Windows host (`Get-Command coderabbit` returned not found). No fabricated CLI review output was generated; instead, `.coderabbit.yaml` was validated against the live official CodeRabbit v2 JSON Schema (`https://coderabbit.ai/integrations/schema.v2.json`).
- **`gh` (GitHub CLI):** **NOT INSTALLED** on this Windows host (`Get-Command gh` returned not found). Remote GitHub Actions workflow runs and PR checks cannot be triggered or queried from this workstation.
- **Concurrent `cargo clippy` / `cargo test`:** Deferred to Coordinator Phase 03 integration to avoid target-directory lock contention while parallel sprint agents (`W06`/`W07`/`W09`) modify Rust crates. Read-only `cargo audit` and `cargo fmt --all -- --check` were executed directly.

---

## 4. Exact Verification Command Outputs

### 4.1 CodeRabbit v2 Schema Validation (`jsonschema`)
```text
Fetched CodeRabbit schema title: None top props: ['language', 'tone_instructions', 'early_access', 'enable_free_tier', 'inheritance', 'reviews', 'chat', 'knowledge_base', 'code_generation', 'issue_enrichment']
jsonschema.validate PASSED for .coderabbit.yaml!
```

### 4.2 GitHub Actions Workflow Schema Validation (`jsonschema`)
```text
jsonschema.validate PASSED: .github\workflows\build.yml
jsonschema.validate PASSED: .github\workflows\promote.yml
jsonschema.validate PASSED: .github\workflows\test.yml
jsonschema.validate PASSED: .github\workflows\verify.yml
```

### 4.3 `scripts/security-scan.ps1` Execution
```text
=== VerifyStack Security Scan ===
Repository: D:\Verify-Stack\VerifyStack-
Timestamp : 2026-12-20T18:40:29+05:30

[1/5] Running cargo audit...
[2/5] Running npm audit --audit-level=high in frontend/...
[3/5] Scanning tracked repository files for secret patterns...
[4/5] Checking Rust source for unsafe code & workspace lint...
[5/5] Verifying GitHub Actions SHA pinning...

=== Security Scan Summary ===

Check               Status Findings Details                                               
-----               ------ -------- -------                                               
cargo-audit         PASS          0 0 known Cargo advisories                              
npm-audit           PASS          0 found 0 vulnerabilities                               
secret-akia         PASS          0 No AWS AKIA access keys in tracked files              
secret-private-key  PASS          0 No PEM private key headers in tracked files           
secret-vs-tokens    PASS          0 No vs_ci_/vs_run_ credentials outside tests/docs      
secret-hardcoded-pw PASS          0 No hardcoded password/secret literals in source/config
rust-unsafe-forbid  PASS          0 workspace unsafe_code=forbid active; 0 unsafe blocks  
gha-sha-pinning     PASS          0 All third-party workflow actions pinned to 40-char SHA


RESULT: PASSED (0 security gate failures)
```

### 4.4 `cargo audit` (Direct Output)
```text
    Fetching advisory database from `https://github.com/RustSec/advisory-db.git`
      Loaded 1663 security advisories (from C:\Users\user\.cargo\advisory-db)
    Updating crates.io index
    Scanning Cargo.lock for vulnerabilities (416 crate dependencies)
Crate:     chrono
Version:   0.4.46
Warning:   unmaintained
Title:     chrono is unmaintained
Date:      2026-09-14
ID:        RUSTSEC-2026-0543
URL:       https://rustsec.org/advisories/RUSTSEC-2026-0543
Solution:  No fixed upgrade is available!

warning: 1 allowed warning found
```
- **Result:** Exit `0` (0 security vulnerabilities across 416 crates; 1 informational `unmaintained` warning on transitive `chrono 0.4.46` with no upstream fix available).

### 4.5 `frontend/` Security Audit & Lint
```text
=== npm audit --audit-level=high ===
found 0 vulnerabilities
=== npm run lint ===
npm notice run lint
npm notice run eslint src --max-warnings 0
```
- **Result:** Exit `0` for both `npm audit --audit-level=high` and `npm run lint`.

### 4.6 `cargo fmt --all -- --check` (Read-Only Observation)
- **Result:** Exited with code `1` due to in-progress unformatted edits in files owned by other sprint agents (`crates/core/src/cedar.rs`, `crates/evidence/src/lib.rs`, `crates/evidence/src/manifest.rs`, `crates/evidence/src/release.rs`).
- **Action Required (Coordinator / W06 & W09 owners):** Run `cargo fmt --all` prior to Phase 03 integration / PR checks so `test.yml` `rust-ci` formatting gate passes.
