-- Migration 0005: Observations, Terminal Results, Signatures, CI Digest Tokens, Audit & Retention (W05.1–W05.3)

SET LOCAL ROLE vs_schema_owner;

CREATE TABLE verifystack.probe_observations (
    id              UUID PRIMARY KEY,
    project_id      UUID NOT NULL,
    run_id          UUID NOT NULL,
    attempt_id      UUID NOT NULL,
    ordinal         INT2 NOT NULL CHECK (ordinal BETWEEN 1 AND 5),
    sanitized_json  JSONB NOT NULL CHECK (
        octet_length(sanitized_json::text) <= 8192
        AND sanitized_json::text !~* 'bearer\s+'
        AND sanitized_json::text !~* '(synthetic-local-|vs_ci_|vs_run_)'
    ),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (run_id, attempt_id, ordinal),
    CONSTRAINT fk_obs_run_same_project
        FOREIGN KEY (project_id, run_id) REFERENCES verifystack.runs(project_id, id)
);

CREATE TABLE verifystack.run_results (
    run_id              UUID PRIMARY KEY,
    project_id          UUID NOT NULL,
    attempt_id          UUID NULL,
    outcome             verifystack.verification_outcome NOT NULL,
    reason              TEXT NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 128),
    observed_violation  BOOLEAN NOT NULL,
    evidence_json       JSONB NOT NULL CHECK (
        octet_length(evidence_json::text) <= 65536
        AND evidence_json::text !~* 'bearer\s+'
        AND evidence_json::text !~* '(synthetic-local-|vs_ci_|vs_run_)'
    ),
    evidence_hash       CHAR(64) NOT NULL CHECK (evidence_hash ~ '^[0-9a-f]{64}$'),
    signing_status      verifystack.signing_status NOT NULL DEFAULT 'unsigned',
    created_at          TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_result_run_same_project
        FOREIGN KEY (project_id, run_id) REFERENCES verifystack.runs(project_id, id)
);

-- Separate append-only signature table (signing workflow finalized in W06/W11).
CREATE TABLE verifystack.evidence_signatures (
    run_id      UUID PRIMARY KEY REFERENCES verifystack.run_results(run_id),
    project_id  UUID NOT NULL,
    key_id      TEXT NOT NULL CHECK (char_length(key_id) BETWEEN 1 AND 256),
    algorithm   TEXT NOT NULL CHECK (char_length(algorithm) BETWEEN 1 AND 64),
    signature   TEXT NOT NULL CHECK (char_length(signature) BETWEEN 1 AND 4096),
    signed_at   TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_sig_run_same_project
        FOREIGN KEY (project_id, run_id) REFERENCES verifystack.runs(project_id, id)
);

-- Server-side digest storage ONLY; raw CI tokens are NEVER persisted.
CREATE TABLE verifystack.ci_tokens (
    id            TEXT PRIMARY KEY CHECK (char_length(id) BETWEEN 1 AND 64 AND id ~ '^[A-Za-z0-9_-]+$'),
    org_id        UUID NOT NULL,
    project_id    UUID NOT NULL,
    token_digest  BYTEA NOT NULL CHECK (octet_length(token_digest) = 32),
    allowed_ops   verifystack.ci_op_scope[] NOT NULL CHECK (cardinality(allowed_ops) >= 1),
    expires_at    TIMESTAMPTZ NOT NULL,
    revoked_at    TIMESTAMPTZ NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_ci_project_same_org
        FOREIGN KEY (org_id, project_id) REFERENCES verifystack.projects(org_id, id)
);

CREATE TABLE verifystack.audit_events (
    id             UUID PRIMARY KEY,
    org_id         UUID NOT NULL REFERENCES verifystack.organizations(id),
    project_id     UUID NULL,
    actor_ref      TEXT NOT NULL CHECK (char_length(actor_ref) BETWEEN 1 AND 256),
    action         TEXT NOT NULL CHECK (char_length(action) BETWEEN 1 AND 128),
    object_ref     TEXT NOT NULL CHECK (char_length(object_ref) BETWEEN 1 AND 256),
    metadata_json  JSONB NOT NULL DEFAULT '{}'::jsonb CHECK (
        octet_length(metadata_json::text) <= 8192
        AND metadata_json::text !~* 'bearer\s+'
        AND metadata_json::text !~* '(synthetic-local-|vs_ci_|vs_run_)'
    ),
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_audit_project_same_org
        FOREIGN KEY (org_id, project_id) REFERENCES verifystack.projects(org_id, id)
);

-- SDE Section 15 retention defaults (90 days verification evidence, 180 days audit events).
CREATE TABLE verifystack.retention_policies (
    policy_key      TEXT PRIMARY KEY CHECK (policy_key IN ('verification_evidence', 'audit_events')),
    retention_days  INT4 NOT NULL CHECK (retention_days > 0 AND retention_days <= 3650),
    updated_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO verifystack.retention_policies (policy_key, retention_days)
VALUES
    ('verification_evidence', 90),
    ('audit_events', 180)
ON CONFLICT (policy_key) DO NOTHING;
