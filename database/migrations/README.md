# Database Migrations (`database/migrations/`)

Status: **Scaffolded (W01.1)** — implementation deferred to **W05.1** (`T24`–`T30`, `T45`).

Target engine: PostgreSQL 17 locally and Amazon RDS PostgreSQL on AWS (`docs/VerifyStack_SDE_v2.0.md` Section 4 & Section 7).
All project-scoped relations MUST enforce composite `(project_id, referenced_id)` foreign keys and separate immutable version rows from approval/revocation records.
