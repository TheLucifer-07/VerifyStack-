# Security Policy — VerifyStack

## Product Security Boundaries

VerifyStack is designed solely for **authorized synthetic staging applications** using explicit `tenant_isolation_get` contracts. It is **not** a general-purpose vulnerability scanner, certification authority, or production data testing tool (`docs/VerifyStack_SDE_v2.0.md` Section 1–2).

Key security invariants enforced across the codebase:
- **Fail-closed verdict semantics:** Invalid, incomplete, expired, or unauthenticated probe contexts never produce `PASS`.
- **Target & egress safety:** Only operator-approved canonical HTTPS origins and exact `[A-Za-z0-9_-]+` path allowlists are permitted in hosted deployments; redirects are disabled (`ERROR`); internal/link-local addresses are blocked before connection establishment.
- **No secret persistence or logging:** Raw actor credentials, bearer tokens, cookies, and target response bodies/headers are never persisted to PostgreSQL, emitted to logs, or included in exported evidence manifests.
- **Control vs. execution separation:** The runner has no direct database credentials and cannot approve targets, assign final `PASS` verdicts, or sign evidence.

## Supported Versions

VerifyStack is currently in pre-release Phase 0 (`W01.1` repository foundation). No hosted service or released binaries exist yet.

## Reporting a Vulnerability

If you discover a security vulnerability in VerifyStack:
1. **Do not** open a public GitHub issue with exploit details, credentials, or sensitive findings.
2. Report privately to the founding engineering / security team (contact channel to be finalized prior to public repository exposure — tracked in `docs/DECISION_LOG.md` under open pilot/public-repo decisions).
3. Include affected component/file paths, reproduction steps on synthetic fixtures, expected vs. observed behavior, and potential impact.

## Incident & Dependency Cadence (SDE Section 15)

- **False `PASS` discovery:** Immediately disable release promotion and job claiming, record an audit incident without mutating historical evidence, reproduce in regression tests, patch evaluator, and rerun affected rules.
- **Secret exposure:** Immediately revoke/rotate affected credentials, restrict log/artifact access, verify old credentials fail, and review affected runs.
- **Supply chain:** Lockfiles (`Cargo.lock`, `package-lock.json`), pinned GitHub Action commit SHAs, dependency vulnerability auditing, and non-root minimal containers are required prior to hosted builds (`W08`).
