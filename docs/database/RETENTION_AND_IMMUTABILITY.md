# VerifyStack Data Retention & Immutability Architecture (W05)

- **Migrations:** [`0005_observations_results_audit.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0005_observations_results_audit.sql), [`0006_immutability_and_state_triggers.sql`](file:///D:/Verify-Stack/VerifyStack-/database/migrations/0006_immutability_and_state_triggers.sql)

## Retention Windows (SDE Section 15)

| Policy Key | Default Window | Covered Tables | Deletion Authority |
|---|---|---|---|
| `verification_evidence` | `90` days | `probe_observations`, `run_results`, `evidence_signatures`, terminal `runs` | `vs_retention` only (`verifystack.allow_retention = 'on'`) |
| `audit_events` | `180` days | `audit_events` | `vs_retention` only (`verifystack.allow_retention = 'on'`) |

## Append-Only & Immutability Enforcement

Trigger `verifystack.enforce_immutable_row()` attaches `BEFORE UPDATE OR DELETE` on:
- `target_versions`, `actor_versions`, `rule_versions`, `deployments`
- `probe_observations`, `run_results`, `evidence_signatures`, `audit_events`

`vs_api_runtime` holds zero `UPDATE` or `DELETE` SQL grants on these historical tables AND is blocked at trigger level (`SQLSTATE 42501`). Approval/revocation mutability is isolated cleanly in `target_approvals` and `rule_version_approvals` without mutating historical snapshots.
