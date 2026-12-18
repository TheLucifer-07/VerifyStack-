-- Migration 0008: Scheduling, Pagination, Lease Recovery & Lookup Indexes (W05.1–W05.3)

SET LOCAL ROLE vs_schema_owner;

-- Queue scheduling claim order (`QUEUED` FIFO by `(created_at, id)`).
CREATE INDEX idx_runs_queue_fifo
    ON verifystack.runs (created_at, id)
    WHERE state = 'QUEUED';

-- Sweeper scan for expired leases and execution deadlines (`RUNNING`).
CREATE INDEX idx_runs_running_lease_deadline
    ON verifystack.runs (lease_expires_at, deadline_at)
    WHERE state = 'RUNNING';

-- Sweeper scan for expired queue deadlines (`QUEUED`).
CREATE INDEX idx_runs_queued_expiry
    ON verifystack.runs (queue_expires_at)
    WHERE state = 'QUEUED';

-- Bounded cursor history pagination `(created_at DESC, id DESC)` per project (limit <= 100).
CREATE INDEX idx_runs_project_history
    ON verifystack.runs (project_id, created_at DESC, id DESC);

-- Audit event project history pagination.
CREATE INDEX idx_audit_events_project_history
    ON verifystack.audit_events (org_id, project_id, created_at DESC, id DESC);

-- Fast active target approval & runner assignment lookups.
CREATE INDEX idx_target_approvals_lookup
    ON verifystack.target_approvals (project_id, target_version_id, expires_at)
    WHERE revoked_at IS NULL;

CREATE INDEX idx_runner_assignments_active
    ON verifystack.runner_assignments (runner_id, project_id, target_version_id)
    WHERE active = true AND revoked_at IS NULL;

CREATE INDEX idx_revoked_tokens_expiry
    ON verifystack.revoked_tokens (expires_at);
