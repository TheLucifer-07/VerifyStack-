-- Migration 0002: Identity, Organizations, Memberships, Runner & Revocation Entities (W05.1)

SET LOCAL ROLE vs_schema_owner;

CREATE TABLE verifystack.organizations (
    id          UUID PRIMARY KEY,
    slug        TEXT NOT NULL CHECK (char_length(slug) BETWEEN 1 AND 128 AND slug ~ '^[A-Za-z0-9_.:-]+$'),
    name        TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 256),
    status      verifystack.record_status NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (slug)
);

CREATE TABLE verifystack.users (
    id          UUID PRIMARY KEY,
    issuer      TEXT NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512),
    subject     TEXT NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 256),
    status      verifystack.record_status NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (issuer, subject)
);

CREATE TABLE verifystack.memberships (
    org_id      UUID NOT NULL REFERENCES verifystack.organizations(id),
    user_id     UUID NOT NULL REFERENCES verifystack.users(id),
    role        verifystack.principal_role NOT NULL,
    revoked_at  TIMESTAMPTZ NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (org_id, user_id)
);

CREATE TABLE verifystack.projects (
    id          UUID PRIMARY KEY,
    org_id      UUID NOT NULL REFERENCES verifystack.organizations(id),
    slug        TEXT NOT NULL CHECK (char_length(slug) BETWEEN 1 AND 128 AND slug ~ '^[A-Za-z0-9_.:-]+$'),
    name        TEXT NOT NULL CHECK (char_length(name) BETWEEN 1 AND 256),
    status      verifystack.record_status NOT NULL DEFAULT 'active',
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (org_id, slug),
    UNIQUE (org_id, id)
);

-- Enforce that every project member belongs to the SAME parent organization (`memberships`) and project (`projects`).
CREATE TABLE verifystack.project_members (
    project_id  UUID NOT NULL,
    org_id      UUID NOT NULL,
    user_id     UUID NOT NULL,
    role        verifystack.principal_role NOT NULL,
    revoked_at  TIMESTAMPTZ NULL,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (project_id, user_id),
    CONSTRAINT fk_pm_project_same_org
        FOREIGN KEY (org_id, project_id) REFERENCES verifystack.projects(org_id, id),
    CONSTRAINT fk_pm_org_membership
        FOREIGN KEY (org_id, user_id) REFERENCES verifystack.memberships(org_id, user_id)
);

CREATE TABLE verifystack.runner_principals (
    runner_id     TEXT PRIMARY KEY CHECK (char_length(runner_id) BETWEEN 1 AND 128 AND runner_id ~ '^[A-Za-z0-9_.:-]+$'),
    org_id        UUID NOT NULL REFERENCES verifystack.organizations(id),
    secret_digest BYTEA NOT NULL CHECK (octet_length(secret_digest) = 32),
    status        verifystack.record_status NOT NULL DEFAULT 'active',
    revoked_at    TIMESTAMPTZ NULL,
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);

CREATE TABLE verifystack.revoked_tokens (
    token_key   TEXT PRIMARY KEY CHECK (char_length(token_key) BETWEEN 1 AND 256),
    issuer      TEXT NOT NULL CHECK (char_length(issuer) BETWEEN 1 AND 512),
    subject     TEXT NOT NULL CHECK (char_length(subject) BETWEEN 1 AND 256),
    reason      TEXT NOT NULL CHECK (char_length(reason) BETWEEN 1 AND 256),
    revoked_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    expires_at  TIMESTAMPTZ NOT NULL
);
