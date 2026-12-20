-- Migration 0012: AWS Cedar Immutable Policies, Release Mandatory Rules & Run Cedar Binding (W06/W09)

SET LOCAL ROLE vs_schema_owner;

CREATE TABLE IF NOT EXISTS verifystack.cedar_policies (
    id          UUID PRIMARY KEY,
    project_id  UUID NOT NULL REFERENCES verifystack.projects(id),
    policy_key  TEXT NOT NULL CHECK (char_length(policy_key) BETWEEN 1 AND 128 AND policy_key ~ '^[A-Za-z0-9_.:-]+$'),
    version     INT4 NOT NULL CHECK (version >= 1),
    policy_text TEXT NOT NULL CHECK (octet_length(policy_text) BETWEEN 1 AND 32768),
    schema_json JSONB NOT NULL CHECK (octet_length(schema_json::text) BETWEEN 2 AND 32768),
    sha256      CHAR(64) NOT NULL CHECK (sha256 ~ '^[0-9a-f]{64}$'),
    created_by  UUID NULL REFERENCES verifystack.users(id),
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, id),
    UNIQUE (project_id, policy_key, version)
);

CREATE TABLE IF NOT EXISTS verifystack.deployment_mandatory_rules (
    id                       UUID PRIMARY KEY,
    project_id               UUID NOT NULL,
    deployment_id            UUID NOT NULL,
    rule_version_id          UUID NOT NULL,
    cedar_policy_id          UUID NULL,
    freshness_window_seconds INT4 NOT NULL DEFAULT 900 CHECK (freshness_window_seconds BETWEEN 60 AND 86400),
    require_signature        BOOLEAN NOT NULL DEFAULT false,
    created_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (project_id, deployment_id, rule_version_id),
    CONSTRAINT fk_dmr_deployment_same_project
        FOREIGN KEY (project_id, deployment_id) REFERENCES verifystack.deployments(project_id, id),
    CONSTRAINT fk_dmr_rule_same_project
        FOREIGN KEY (project_id, rule_version_id) REFERENCES verifystack.rule_versions(project_id, id),
    CONSTRAINT fk_dmr_cedar_same_project
        FOREIGN KEY (project_id, cedar_policy_id) REFERENCES verifystack.cedar_policies(project_id, id)
);

ALTER TABLE verifystack.runs
    ADD COLUMN IF NOT EXISTS cedar_policy_id UUID NULL;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'fk_run_cedar_same_project'
          AND conrelid = 'verifystack.runs'::regclass
    ) THEN
        ALTER TABLE verifystack.runs
            ADD CONSTRAINT fk_run_cedar_same_project
            FOREIGN KEY (project_id, cedar_policy_id) REFERENCES verifystack.cedar_policies(project_id, id);
    END IF;
END
$$;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger WHERE tgname = 'trg_immutable_cedar_policies'
    ) THEN
        CREATE TRIGGER trg_immutable_cedar_policies
            BEFORE UPDATE OR DELETE ON verifystack.cedar_policies
            FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();
    END IF;

    IF NOT EXISTS (
        SELECT 1 FROM pg_trigger WHERE tgname = 'trg_immutable_deployment_mandatory_rules'
    ) THEN
        CREATE TRIGGER trg_immutable_deployment_mandatory_rules
            BEFORE UPDATE OR DELETE ON verifystack.deployment_mandatory_rules
            FOR EACH ROW EXECUTE FUNCTION verifystack.enforce_immutable_row();
    END IF;
END
$$;

ALTER TABLE verifystack.cedar_policies ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.cedar_policies FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.deployment_mandatory_rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.deployment_mandatory_rules FORCE ROW LEVEL SECURITY;

DROP POLICY IF EXISTS rls_cedar_policies_tenant ON verifystack.cedar_policies;
CREATE POLICY rls_cedar_policies_tenant ON verifystack.cedar_policies
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

DROP POLICY IF EXISTS rls_deployment_mandatory_rules_tenant ON verifystack.deployment_mandatory_rules;
CREATE POLICY rls_deployment_mandatory_rules_tenant ON verifystack.deployment_mandatory_rules
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

CREATE INDEX IF NOT EXISTS idx_cedar_policies_project_key_ver
    ON verifystack.cedar_policies (project_id, policy_key, version DESC);

CREATE INDEX IF NOT EXISTS idx_dmr_project_deployment
    ON verifystack.deployment_mandatory_rules (project_id, deployment_id);

GRANT SELECT, INSERT ON
    verifystack.cedar_policies,
    verifystack.deployment_mandatory_rules
    TO vs_api_runtime;

GRANT SELECT ON
    verifystack.cedar_policies,
    verifystack.deployment_mandatory_rules
    TO vs_readonly;
