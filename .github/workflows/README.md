# GitHub Workflows (` .github/workflows/`)

Status: **Scaffolded (W01.1)** — CI/CD workflows (`test.yml`, `build.yml`, `deploy.yml`, `verify.yml`, `promote.yml`) deferred to **W08** (`T34`–`T38`).

Security constraints (`docs/VerifyStack_SDE_v2.0.md` Section 13):
- Pin third-party actions by reviewed commit SHA
- Use GitHub OIDC for AWS deployment restricted by repo/environment/branch
- Never run deployment secrets on untrusted fork PRs
