# Contributing to VerifyStack

Thank you for contributing to VerifyStack. Because VerifyStack is a security-critical verification platform, every change follows strict engineering traceability and review standards defined in [docs/VerifyStack_SDE_v2.0.md](file:///Users/animireddyhemachandu/Desktop/VerifyStack/docs/VerifyStack_SDE_v2.0.md) and [AGENTS.md](file:///Users/animireddyhemachandu/Desktop/VerifyStack/AGENTS.md).

## Workflow

1. **Read the specification first:** Check [docs/VerifyStack_SDE_v2.0.md](file:///Users/animireddyhemachandu/Desktop/VerifyStack/docs/VerifyStack_SDE_v2.0.md) and [docs/IMPLEMENTATION_PLAN.md](file:///Users/animireddyhemachandu/Desktop/VerifyStack/docs/IMPLEMENTATION_PLAN.md) to confirm work package order and dependencies.
2. **Trace every change:** Use the issue template in `.github/ISSUE_TEMPLATE/engineering_task.md` and cite:
   - Work package ID (`W01`–`W11`)
   - Functional / non-functional requirements (`FR-01`–`FR-12`, `NFR-01`–`NFR-12`)
   - Failure scenarios addressed (`F01`–`F98`)
   - Acceptance criteria (`T01`–`T48`)
3. **Respect architectural boundaries:**
   - Keep `crates/core` pure (no network, SQL, AWS SDK, or UI dependencies).
   - Keep `apps/runner` free of direct database access.
   - Do not modify `docs/VerifyStack_SDE_v2.0.md` without explicit founder approval.
   - Document architectural decisions in `docs/adr/` and `docs/DECISION_LOG.md`.
4. **Security & data hygiene:**
   - Never commit `.env`, real credentials, tokens, or production data.
   - Test only against approved synthetic fixtures (`demo-api/`, `fixtures/`).
   - All P0 security-sensitive changes require cross-review by two engineers (SDE Section 17.3).
5. **Checks before review:**
   - Rust: `cargo fmt --check`, `cargo clippy --all-targets`, `cargo test --locked` (once `Cargo.lock` is established).
   - Frontend (from W07+): `npm ci`, build, and Vitest/Playwright checks.
   - IaC (from W09+): `tofu fmt -check`, `tofu validate`.
   - Update `docs/PROGRESS.md` with honest observed validation results.
