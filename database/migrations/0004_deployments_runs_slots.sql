-- Migration 0004: Deployments, Durable Runs Queue, Global & Per-Target Slots (W05.1–W05.3)

SET LOCAL ROLE vs_schema_owner;

CREATE TABLE verifystack.deployments (
    id                 UUID PRIMARY KEY,
    project_id         UUID NOT NULL,
    target_version_id  UUID NOT NULL,
    artifact_digest    CHAR(64) NOT NULL CHECK (artifact_digest ~ '^[0-9a-f]{64}$'),
    revision           TEXT NOT NULL CHECK (char_length(revision) BETWEEN 1 AND 128),
    source             TEXT NOT NULL CHECK (char_length(source) BETWEEN 1 AND 128),
    provenance_status  verifystack.provenance_status NOT NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    CONSTRAINT fk_deployment_target_same_project
        FOREIGN KEY (project_id, target_version_id) REFERENCES verifystack.target_versions(project_id, id)
);

CREATE TABLE verifystack.runs (
    id                          UUID PRIMARY KEY,
    project_id                  UUID NOT NULL,
    org_id                      UUID NOT NULL,
    rule_version_id             UUID NOT NULL,
    target_version_id           UUID NOT NULL,
    owner_actor_version_id      UUID NOT NULL,
    challenger_actor_version_id UUID NOT NULL,
    deployment_id               UUID NOT NULL,
    concurrency_target_key      TEXT NOT NULL CHECK (char_length(concurrency_target_key) BETWEEN 1 AND 256),
    plan_hash                   CHAR(64) NOT NULL CHECK (plan_hash ~ '^[0-9a-f]{64}$'),
    request_hash                CHAR(64) NOT NULL CHECK (request_hash ~ '^[0-9a-f]{64}$'),
    idempotency_key             TEXT NOT NULL CHECK (char_length(idempotency_key) BETWEEN 1 AND 128 AND idempotency_key !~ '[[:cntrl:]]'),
    state                       verifystack.run_state NOT NULL DEFAULT 'QUEUED',
    worker_id                   TEXT NULL REFERENCES verifystack.runner_principals(runner_id),
    attempt_id                  UUID NULL,
    claimed_at                  TIMESTAMPTZ NULL,
    lease_expires_at            TIMESTAMPTZ NULL,
    deadline_at                 TIMESTAMPTZ NULL,
    queue_expires_at            TIMESTAMPTZ NOT NULL,
    terminal_reason             TEXT NULL CHECK (terminal_reason IS NULL OR char_length(terminal_reason) <= 128),
    terminal_at                 TIMESTAMPTZ NULL,
    created_at                  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    CONSTRAINT uq_run_project_idempotency UNIQUE (project_id, idempotency_key),
    CONSTRAINT ck_distinct_actor_versions CHECK (owner_actor_version_id <> challenger_actor_version_id),
    CONSTRAINT fk_run_project_org
        FOREIGN KEY (org_id, project_id) REFERENCES verifystack.projects(org_id, id),
    CONSTRAINT fk_run_rule_same_project
        FOREIGN KEY (project_id, rule_version_id) REFERENCES verifystack.rule_versions(project_id, id),
    CONSTRAINT fk_run_target_same_project
        FOREIGN KEY (project_id, target_version_id) REFERENCES verifystack.target_versions(project_id, id),
    CONSTRAINT fk_run_owner_actor_same_project
        FOREIGN KEY (project_id, owner_actor_version_id) REFERENCES verifystack.actor_versions(project_id, id),
    CONSTRAINT fk_run_challenger_actor_same_project
        FOREIGN KEY (project_id, challenger_actor_version_id) REFERENCES verifystack.actor_versions(project_id, id),
    CONSTRAINT fk_run_deployment_same_project
        FOREIGN KEY (project_id, deployment_id) REFERENCES verifystack.deployments(project_id, id),
    CONSTRAINT ck_run_claimed_fields CHECK (
        (state = 'QUEUED' AND worker_id IS NULL AND attempt_id IS NULL AND claimed_at IS NULL AND lease_expires_at IS NULL AND deadline_at IS NULL AND terminal_at IS NULL)
        OR (state = 'RUNNING' AND worker_id IS NOT NULL AND attempt_id IS NOT NULL AND claimed_at IS NOT NULL AND lease_expires_at IS NOT NULL AND deadline_at IS NOT NULL AND terminal_at IS NULL)
        OR (state IN ('PASS', 'FAIL', 'INCONCLUSIVE', 'ERROR') AND terminal_at IS NOT NULL)
    )
);

-- SDE Section 7.2 / Section 17: Fixed 2 global execution slot rows.
CREATE TABLE verifystack.execution_slots (
    slot_id          INT2 PRIMARY KEY CHECK (slot_id BETWEEN 1 AND 2),
    assigned_run_id  UUID NULL UNIQUE REFERENCES verifystack.runs(id)
);

INSERT INTO verifystack.execution_slots (slot_id, assigned_run_id)
VALUES (1, NULL), (2, NULL)
ON CONFLICT (slot_id) DO NOTHING;

-- Enforces at most 1 RUNNING execution per underlying approved target across ALL versions/projects.
CREATE TABLE verifystack.active_target_slots (
    concurrency_target_key  TEXT PRIMARY KEY,
    run_id                  UUID NOT NULL UNIQUE REFERENCES verifystack.runs(id),
    acquired_at             TIMESTAMPTZ NOT NULL DEFAULT now()
);
