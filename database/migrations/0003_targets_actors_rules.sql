-- Migration 0003: Immutable Targets, Approvals, Actors, Rules & Rule Versions (W05.1)

SET LOCAL ROLE vs_schema_owner;

CREATE TABLE verifystack.target_versions (
    id                      UUID PRIMARY KEY,
    project_id              UUID NOT NULL REFERENCES verifystack.projects(id),
    target_key              TEXT NOT NULL CHECK (char_length(target_key) BETWEEN 1 AND 128 AND target_key ~ '^[A-Za-z0-9_.:-]+$'),
    -- Stable concurrency key used across configuration versions / projects targeting the same endpoint.
    concurrency_target_key  TEXT NOT NULL CHECK (char_length(concurrency_target_key) BETWEEN 1 AND 256),
    version                 INT4 NOT NULL CHECK (version >= 1),
    profile                 TEXT NOT NULL CHECK (profile IN ('local', 'aws_demo', 'controlled_pilot')),
    origin                  TEXT NOT NULL CHECK (char_length(origin) BETWEEN 1 AND 512),
    policy_json             JSONB NOT NULL CHECK (octet_length(policy_json::text) <= 32768),
    hash                    CHAR(64) NOT NULL CHECK (hash ~ '^[0-9a-f]{64}$'),
    created_at              TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (project_id, target_key, version)
);

CREATE TABLE verifystack.target_approvals (
    id                 UUID PRIMARY KEY,
    project_id         UUID NOT NULL,
    target_version_id  UUID NOT NULL,
    approver_user_id   UUID NOT NULL REFERENCES verifystack.users(id),
    authorization_ref  TEXT NOT NULL CHECK (char_length(authorization_ref) BETWEEN 1 AND 256),
    approved_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ NULL,
    revocation_reason  TEXT NULL CHECK (revocation_reason IS NULL OR char_length(revocation_reason) <= 256),
    CONSTRAINT ck_target_approval_lifetime CHECK (expires_at > approved_at),
    CONSTRAINT fk_target_approval_same_project
        FOREIGN KEY (project_id, target_version_id) REFERENCES verifystack.target_versions(project_id, id)
);

-- Stores ONLY secret references & expected synthetic identities — NEVER raw actor tokens/keys.
CREATE TABLE verifystack.actor_versions (
    id                UUID PRIMARY KEY,
    project_id        UUID NOT NULL REFERENCES verifystack.projects(id),
    alias             TEXT NOT NULL CHECK (char_length(alias) BETWEEN 1 AND 64 AND alias ~ '^[A-Za-z0-9_-]+$'),
    version           INT4 NOT NULL CHECK (version >= 1),
    provider          TEXT NOT NULL CHECK (provider IN ('local_synthetic', 'aws_secrets_manager')),
    secret_ref        TEXT NOT NULL CHECK (
        char_length(secret_ref) BETWEEN 1 AND 512
        AND secret_ref !~ '[[:cntrl:]\s]'
        AND secret_ref !~* '^(bearer|basic|eyJ|vs_ci_|vs_run_|synthetic-local-|AKIA)'
    ),
    expected_subject  TEXT NOT NULL CHECK (char_length(expected_subject) BETWEEN 1 AND 256),
    expected_tenant   TEXT NOT NULL CHECK (char_length(expected_tenant) BETWEEN 1 AND 256),
    status            verifystack.record_status NOT NULL DEFAULT 'active',
    created_at        TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (project_id, alias, version)
);

CREATE TABLE verifystack.rules (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES verifystack.projects(id),
    rule_key    TEXT NOT NULL CHECK (char_length(rule_key) BETWEEN 1 AND 128 AND rule_key ~ '^[A-Za-z0-9_.:-]+$'),
    title       TEXT NOT NULL CHECK (char_length(title) BETWEEN 1 AND 256),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (project_id, rule_key)
);

-- Strictly immutable versioned rule payloads + canonical RFC 8785 bytes & SHA-256.
CREATE TABLE verifystack.rule_versions (
    id              UUID PRIMARY KEY,
    project_id      UUID NOT NULL,
    rule_id         UUID NOT NULL,
    version         INT4 NOT NULL CHECK (version >= 1),
    canonical_rule  BYTEA NOT NULL CHECK (octet_length(canonical_rule) BETWEEN 2 AND 16384),
    rule_json       JSONB NOT NULL CHECK (octet_length(rule_json::text) <= 32768),
    sha256          CHAR(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    created_by      UUID NULL REFERENCES verifystack.users(id),
    created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (rule_id, version),
    CONSTRAINT fk_rule_version_same_project
        FOREIGN KEY (project_id, rule_id) REFERENCES verifystack.rules(project_id, id)
);

CREATE TABLE verifystack.rule_version_approvals (
    id               UUID PRIMARY KEY,
    project_id       UUID NOT NULL,
    rule_version_id  UUID NOT NULL,
    approved_by      UUID NOT NULL REFERENCES verifystack.users(id),
    approval_ref     TEXT NOT NULL CHECK (char_length(approval_ref) BETWEEN 1 AND 256),
    approved_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
    revoked_at       TIMESTAMPTZ NULL,
    CONSTRAINT fk_rule_approval_same_project
        FOREIGN KEY (project_id, rule_version_id) REFERENCES verifystack.rule_versions(project_id, id)
);

-- Project & target scoped runner assignments linked directly to immutable target_versions.
CREATE TABLE verifystack.runner_assignments (
    id                 UUID PRIMARY KEY,
    runner_id          TEXT NOT NULL REFERENCES verifystack.runner_principals(runner_id),
    org_id             UUID NOT NULL,
    project_id         UUID NOT NULL,
    target_version_id  UUID NOT NULL,
    allowed_ops        verifystack.runner_op_scope[] NOT NULL CHECK (cardinality(allowed_ops) >= 1),
    active             BOOLEAN NOT NULL DEFAULT true,
    expires_at         TIMESTAMPTZ NOT NULL,
    revoked_at         TIMESTAMPTZ NULL,
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    CONSTRAINT fk_runner_assign_project_org
        FOREIGN KEY (org_id, project_id) REFERENCES verifystack.projects(org_id, id),
    CONSTRAINT fk_runner_assign_target_same_project
        FOREIGN KEY (project_id, target_version_id) REFERENCES verifystack.target_versions(project_id, id)
);
