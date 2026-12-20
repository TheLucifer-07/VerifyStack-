-- Migration 0011: W05.EXT Scalability Indexes Based on Representative Query Patterns & EXPLAIN Analysis

SET LOCAL ROLE vs_schema_owner;

-- 1. Organization-scoped ordered project listing.
CREATE INDEX IF NOT EXISTS idx_projects_org_created
    ON verifystack.projects (org_id, created_at DESC, id DESC);

-- 2. Project-scoped run history filtered by state/outcome with keyset pagination.
CREATE INDEX IF NOT EXISTS idx_runs_project_state_history
    ON verifystack.runs (project_id, state, created_at DESC, id DESC)
    INCLUDE (is_synthetic);

-- 3. Organization-scoped dashboard summary (filtering synthetic flag & grouping by state).
CREATE INDEX IF NOT EXISTS idx_runs_org_synth_state
    ON verifystack.runs (org_id, is_synthetic, state, created_at DESC)
    INCLUDE (project_id);

-- 4. Live non-synthetic runner queue poll index (immune to 120k synthetic history bloat).
CREATE INDEX IF NOT EXISTS idx_runs_live_queue_fifo
    ON verifystack.runs (created_at, id)
    WHERE state = 'QUEUED' AND is_synthetic = false;

-- 5. Project-scoped evidence/result listing & outcome filtering.
CREATE INDEX IF NOT EXISTS idx_run_results_project_outcome
    ON verifystack.run_results (project_id, outcome, created_at DESC, run_id DESC);

-- 6. Rule version lookup by SHA-256 or latest version per rule inside project.
CREATE INDEX IF NOT EXISTS idx_rule_versions_project_sha256
    ON verifystack.rule_versions (project_id, sha256);

CREATE INDEX IF NOT EXISTS idx_rule_versions_project_rule_ver
    ON verifystack.rule_versions (project_id, rule_id, version DESC);

-- 7. Project-scoped audit event keyset pagination without requiring org_id in predicate.
CREATE INDEX IF NOT EXISTS idx_audit_events_project_only_history
    ON verifystack.audit_events (project_id, created_at DESC, id DESC)
    WHERE project_id IS NOT NULL;

-- 8. Retention cleanup window scans (`created_at < cutoff`).
CREATE INDEX IF NOT EXISTS idx_probe_observations_created_at
    ON verifystack.probe_observations (created_at);

CREATE INDEX IF NOT EXISTS idx_run_results_created_at
    ON verifystack.run_results (created_at);

CREATE INDEX IF NOT EXISTS idx_audit_events_created_at
    ON verifystack.audit_events (created_at);

-- 9. Partial index for fast synthetic cleanup & isolation audits.
CREATE INDEX IF NOT EXISTS idx_runs_synthetic_cleanup
    ON verifystack.runs (project_id, id)
    WHERE is_synthetic = true;
