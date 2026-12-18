# VerifyStack PostgreSQL Schema Reference (W05.1)

- **Schema:** `verifystack` (owned by `vs_schema_owner`, `FORCE ROW LEVEL SECURITY` on all 24 tables)
- **Migrations:** [`database/migrations/`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/) (`0001`–`0009`)

## Tables & Relational Invariants

| Migration | Table | Purpose & Key Invariants |
|---|---|---|
| `0002` | `organizations` | Tenant organization root (`id`, `slug`, `status`). |
| `0002` | `users` | Cognito `(issuer, subject)` mapped user accounts (`status = active \| revoked`). |
| `0002` | `memberships` | Active/revoked organization memberships (`UNIQUE (org_id, user_id)`). |
| `0002` | `projects` | Tenant project (`UNIQUE (org_id, id)` for composite org-scoped FKs). |
| `0002` | `project_members` | Project RBAC roles (`admin \| developer \| viewer`), composite FKs to `projects(org_id, id)` and `memberships(org_id, user_id)`. |
| `0002` | `runner_principals` | Registered runner identities with 32-byte `secret_digest` (`BYTEA`), never raw secrets. |
| `0002` | `revoked_tokens` | Persistent token revocation list keyed by `token_key` with `expires_at`. |
| `0003` | `target_versions` | **Immutable** approved target configuration snapshots (`concurrency_target_key`, `origin`, `policy_json`, `hash`, `UNIQUE (project_id, id)`). |
| `0003` | `target_approvals` | Mutable approval/expiry/revocation lifecycle referencing `(project_id, target_version_id)`. |
| `0003` | `actor_versions` | **Immutable** owner/challenger identity configurations with opaque `secret_ref` CHECK blocking raw tokens/bearers/keys. |
| `0003` | `rules` | Logical rule container scoped to `project_id`. |
| `0003` | `rule_versions` | **Immutable** validated canonical rule bytes (`canonical_rule BYTEA`, `rule_json JSONB`, 64-hex `sha256`). |
| `0003` | `rule_version_approvals` | Mutable release approval/revocation table decoupled from immutable `rule_versions`. |
| `0003` | `runner_assignments` | Time-bounded project/target execution grants for runners (`active`, `revoked_at`, `expires_at`). |
| `0004` | `deployments` | **Immutable** deployment revision + artifact digest + provenance metadata tied to `(project_id, target_version_id)`. |
| `0004` | `runs` | Durable run queue & state machine (`QUEUED -> RUNNING -> PASS\|FAIL\|INCONCLUSIVE\|ERROR`), composite project-scoped FKs on all 6 config refs, `UNIQUE (project_id, idempotency_key)`, `owner_actor_version_id <> challenger_actor_version_id`, strict field check constraint `ck_run_claimed_fields`. |
| `0004` | `execution_slots` | Seeded 2 global slots (`slot_id IN (1, 2)`) enforcing `MAX_ACTIVE_RUNS = 2`. |
| `0004` | `active_target_slots` | `concurrency_target_key PRIMARY KEY` enforcing `MAX_ACTIVE_PER_TARGET = 1` across versions/projects. |
| `0009` | `queue_capacity` | Single-row counter (`id = 1`) mutated inside a `SECURITY DEFINER` trigger (`sync_queue_capacity_on_runs`) enforcing `MAX_QUEUED = 50` safely across tenants under RLS. |
| `0005` | `probe_observations` | **Immutable** bounded (`<= 8192B`) sanitized `P1..P5` observations with canary regex CHECK & `UNIQUE (run_id, attempt_id, ordinal)`. |
| `0005` | `run_results` | **Immutable** authoritative verdict (`vs_core::evaluate`), `observed_violation`, sanitized `evidence_json` (`<= 65536B`), RFC 8785 `evidence_hash`, `signing_status`. |
| `0005` | `evidence_signatures` | **Immutable** W06/W11 signature placeholder table tied to `(project_id, run_id)`. |
| `0005` | `ci_tokens` | Scoped CI credential records storing 32-byte `token_digest`, never raw tokens. |
| `0005` | `audit_events` | **Immutable** append-only audit log with secret-canary regex guard on `metadata_json`. |
| `0005` | `retention_policies` | Retention window configuration (`90`d evidence, `180`d audit). |

## Cross-Tenant Relational Integrity

Every run reference uses composite `(project_id, <entity_id>)` foreign keys (`fk_run_rule_same_project`, `fk_run_target_same_project`, `fk_run_owner_actor_same_project`, `fk_run_challenger_actor_same_project`, `fk_run_deployment_same_project`) plus `fk_run_project_org (org_id, project_id)`. Cross-project mixing fails with SQLSTATE `23503` inside PostgreSQL even before RLS checks run.
