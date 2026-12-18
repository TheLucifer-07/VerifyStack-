-- Migration 0007: Transaction-Local RLS Context Helpers, Forced RLS Policies & Minimal Role Grants (W05.1)
-- NOTE: Never uses Supabase `auth.uid()`. Uses strictly transaction-local `set_config(..., ..., true)`.
-- SECURITY DEFINER membership helpers pin `search_path = pg_catalog, verifystack` and restrict EXECUTE.

SET LOCAL ROLE vs_schema_owner;

CREATE OR REPLACE FUNCTION verifystack.ctx_text(setting_name TEXT)
RETURNS TEXT
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT NULLIF(pg_catalog.current_setting(setting_name, true), '');
$$;

CREATE OR REPLACE FUNCTION verifystack.ctx_uuid(setting_name TEXT)
RETURNS UUID
LANGUAGE plpgsql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, verifystack
AS $$
DECLARE
    raw_val TEXT := NULLIF(pg_catalog.current_setting(setting_name, true), '');
BEGIN
    IF raw_val IS NULL THEN
        RETURN NULL;
    END IF;
    IF raw_val !~ '^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$' THEN
        RETURN NULL;
    END IF;
    RETURN raw_val::uuid;
END;
$$;

-- Non-recursive SECURITY DEFINER active membership verifier (reads users + memberships + project_members + projects + orgs).
CREATE OR REPLACE FUNCTION verifystack.has_active_project_access(
    p_org_id UUID,
    p_project_id UUID,
    p_user_id UUID
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM verifystack.organizations o
        JOIN verifystack.projects p ON p.org_id = o.id
        JOIN verifystack.users u ON u.id = p_user_id
        JOIN verifystack.memberships m ON m.org_id = o.id AND m.user_id = u.id
        JOIN verifystack.project_members pm ON pm.org_id = o.id AND pm.project_id = p.id AND pm.user_id = u.id
        WHERE o.id = p_org_id
          AND p.id = p_project_id
          AND o.status = 'active'
          AND p.status = 'active'
          AND u.status = 'active'
          AND m.revoked_at IS NULL
          AND pm.revoked_at IS NULL
    );
$$;

CREATE OR REPLACE FUNCTION verifystack.has_active_ci_access(
    p_org_id UUID,
    p_project_id UUID,
    p_token_id TEXT
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM verifystack.organizations o
        JOIN verifystack.projects p ON p.org_id = o.id
        JOIN verifystack.ci_tokens c ON c.org_id = o.id AND c.project_id = p.id
        WHERE o.id = p_org_id
          AND p.id = p_project_id
          AND c.id = p_token_id
          AND o.status = 'active'
          AND p.status = 'active'
          AND c.revoked_at IS NULL
          AND c.expires_at > pg_catalog.now()
    );
$$;

CREATE OR REPLACE FUNCTION verifystack.has_active_runner_access(
    p_org_id UUID,
    p_project_id UUID,
    p_runner_id TEXT
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM verifystack.organizations o
        JOIN verifystack.projects p ON p.org_id = o.id
        JOIN verifystack.runner_principals rp ON rp.runner_id = p_runner_id AND rp.org_id = o.id
        JOIN verifystack.runner_assignments ra
          ON ra.runner_id = rp.runner_id
         AND ra.org_id = o.id
         AND ra.project_id = p.id
        WHERE o.id = p_org_id
          AND p.id = p_project_id
          AND o.status = 'active'
          AND p.status = 'active'
          AND rp.status = 'active'
          AND rp.revoked_at IS NULL
          AND ra.active = true
          AND ra.revoked_at IS NULL
          AND ra.expires_at > pg_catalog.now()
    );
$$;

CREATE OR REPLACE FUNCTION verifystack.tenant_match(
    p_org_id UUID,
    p_project_id UUID
)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY INVOKER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
            AND p_org_id = verifystack.ctx_uuid('verifystack.org_id')
            AND p_project_id = verifystack.ctx_uuid('verifystack.project_id')
            AND (
                CASE verifystack.ctx_text('verifystack.principal_kind')
                    WHEN 'human' THEN verifystack.has_active_project_access(
                        p_org_id, p_project_id, verifystack.ctx_uuid('verifystack.user_id')
                    )
                    WHEN 'ci' THEN verifystack.has_active_ci_access(
                        p_org_id, p_project_id, verifystack.ctx_text('verifystack.ci_token_id')
                    )
                    WHEN 'runner' THEN verifystack.has_active_runner_access(
                        p_org_id, p_project_id, verifystack.ctx_text('verifystack.runner_id')
                    )
                    ELSE false
                END
            )
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'worker_claim'
            AND verifystack.ctx_text('verifystack.principal_kind') = 'runner'
            AND (
                verifystack.ctx_uuid('verifystack.project_id') IS NULL
                OR p_project_id = verifystack.ctx_uuid('verifystack.project_id')
            )
            AND verifystack.has_active_runner_access(
                p_org_id, p_project_id, verifystack.ctx_text('verifystack.runner_id')
            )
        );
$$;

CREATE OR REPLACE FUNCTION verifystack.tenant_match_project(p_project_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM verifystack.projects p
        WHERE p.id = p_project_id
          AND verifystack.tenant_match(p.org_id, p.id)
    );
$$;

-- Helper for read-only org-level membership lookups when principal resolves project.
CREATE OR REPLACE FUNCTION verifystack.is_org_member(p_org_id UUID, p_user_id UUID)
RETURNS BOOLEAN
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT EXISTS (
        SELECT 1
        FROM verifystack.memberships m
        JOIN verifystack.users u ON u.id = m.user_id
        WHERE m.org_id = p_org_id
          AND m.user_id = p_user_id
          AND u.status = 'active'
          AND m.revoked_at IS NULL
    );
$$;

-- Lock down SECURITY DEFINER function execution strictly.
REVOKE ALL ON FUNCTION verifystack.ctx_text(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION verifystack.ctx_uuid(TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION verifystack.has_active_project_access(UUID, UUID, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION verifystack.has_active_ci_access(UUID, UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION verifystack.has_active_runner_access(UUID, UUID, TEXT) FROM PUBLIC;
REVOKE ALL ON FUNCTION verifystack.tenant_match(UUID, UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION verifystack.tenant_match_project(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION verifystack.is_org_member(UUID, UUID) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION verifystack.ctx_text(TEXT) TO vs_api_runtime, vs_scheduler, vs_retention, vs_readonly;
GRANT EXECUTE ON FUNCTION verifystack.ctx_uuid(TEXT) TO vs_api_runtime, vs_scheduler, vs_retention, vs_readonly;
GRANT EXECUTE ON FUNCTION verifystack.has_active_project_access(UUID, UUID, UUID) TO vs_api_runtime, vs_scheduler;
GRANT EXECUTE ON FUNCTION verifystack.has_active_ci_access(UUID, UUID, TEXT) TO vs_api_runtime, vs_scheduler;
GRANT EXECUTE ON FUNCTION verifystack.has_active_runner_access(UUID, UUID, TEXT) TO vs_api_runtime, vs_scheduler;
GRANT EXECUTE ON FUNCTION verifystack.tenant_match(UUID, UUID) TO vs_api_runtime, vs_scheduler;
GRANT EXECUTE ON FUNCTION verifystack.tenant_match_project(UUID) TO vs_api_runtime, vs_scheduler;
GRANT EXECUTE ON FUNCTION verifystack.is_org_member(UUID, UUID) TO vs_api_runtime, vs_scheduler;

-- Enable AND Force RLS on every VerifyStack table (zero owner/runtime bypass).
ALTER TABLE verifystack.organizations ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.organizations FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.users ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.users FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.memberships ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.memberships FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.projects ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.projects FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.project_members ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.project_members FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.runner_principals ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.runner_principals FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.runner_assignments ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.runner_assignments FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.revoked_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.revoked_tokens FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.target_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.target_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.target_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.target_approvals FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.actor_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.actor_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.rules ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.rules FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.rule_versions ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.rule_versions FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.rule_version_approvals ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.rule_version_approvals FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.deployments ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.deployments FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.ci_tokens ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.ci_tokens FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.runs ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.runs FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.execution_slots ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.execution_slots FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.active_target_slots ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.active_target_slots FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.probe_observations ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.probe_observations FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.run_results ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.run_results FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.evidence_signatures ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.evidence_signatures FORCE ROW LEVEL SECURITY;
ALTER TABLE verifystack.audit_events ENABLE ROW LEVEL SECURITY;
ALTER TABLE verifystack.audit_events FORCE ROW LEVEL SECURITY;

-- Auth lookup policies (strictly pinned to single key inside `auth_lookup` tx_scope).
CREATE POLICY rls_users_auth_lookup ON verifystack.users
    FOR SELECT
    USING (
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'auth_lookup'
            AND issuer = verifystack.ctx_text('verifystack.lookup_issuer')
            AND subject = verifystack.ctx_text('verifystack.lookup_subject')
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
            AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
            AND id = verifystack.ctx_uuid('verifystack.user_id')
        )
    );

CREATE POLICY rls_revoked_tokens_lookup ON verifystack.revoked_tokens
    FOR ALL
    USING (
        verifystack.ctx_text('verifystack.tx_scope') IN ('auth_lookup', 'tenant_op')
        AND token_key = verifystack.ctx_text('verifystack.lookup_revoked_key')
    )
    WITH CHECK (
        verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND verifystack.has_active_project_access(
            verifystack.ctx_uuid('verifystack.org_id'),
            verifystack.ctx_uuid('verifystack.project_id'),
            verifystack.ctx_uuid('verifystack.user_id')
        )
    );

CREATE POLICY rls_orgs_select ON verifystack.organizations
    FOR SELECT
    USING (
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
            AND id = verifystack.ctx_uuid('verifystack.org_id')
            AND (
                (
                    verifystack.ctx_text('verifystack.principal_kind') = 'human'
                    AND verifystack.is_org_member(id, verifystack.ctx_uuid('verifystack.user_id'))
                )
                OR (
                    verifystack.ctx_text('verifystack.principal_kind') = 'ci'
                    AND EXISTS (
                        SELECT 1
                        FROM verifystack.ci_tokens c
                        WHERE c.id = verifystack.ctx_text('verifystack.ci_token_id')
                          AND c.org_id = organizations.id
                          AND c.revoked_at IS NULL
                          AND c.expires_at > pg_catalog.now()
                    )
                )
                OR (
                    verifystack.ctx_text('verifystack.principal_kind') = 'runner'
                    AND EXISTS (
                        SELECT 1
                        FROM verifystack.runner_principals rp
                        WHERE rp.org_id = organizations.id
                          AND rp.runner_id = verifystack.ctx_text('verifystack.runner_id')
                          AND rp.status = 'active'
                          AND rp.revoked_at IS NULL
                    )
                )
            )
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'worker_claim'
            AND verifystack.ctx_text('verifystack.principal_kind') = 'runner'
            AND EXISTS (
                SELECT 1
                FROM verifystack.runner_principals rp
                WHERE rp.org_id = organizations.id
                  AND rp.runner_id = verifystack.ctx_text('verifystack.runner_id')
                  AND rp.status = 'active'
                  AND rp.revoked_at IS NULL
            )
        )
    );

CREATE POLICY rls_memberships_select ON verifystack.memberships
    FOR SELECT
    USING (
        verifystack.ctx_text('verifystack.tx_scope') IN ('auth_lookup', 'tenant_op')
        AND org_id = verifystack.ctx_uuid('verifystack.org_id')
        AND user_id = verifystack.ctx_uuid('verifystack.user_id')
    );

CREATE POLICY rls_projects_select ON verifystack.projects
    FOR SELECT
    USING (
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'auth_lookup'
            AND id = verifystack.ctx_uuid('verifystack.project_id')
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
            AND org_id = verifystack.ctx_uuid('verifystack.org_id')
            AND id = verifystack.ctx_uuid('verifystack.project_id')
            AND status = 'active'
            AND (
                (
                    verifystack.ctx_text('verifystack.principal_kind') = 'human'
                    AND EXISTS (
                        SELECT 1
                        FROM verifystack.users u
                        JOIN verifystack.memberships m ON m.user_id = u.id
                        JOIN verifystack.project_members pm ON pm.user_id = u.id
                        WHERE u.id = verifystack.ctx_uuid('verifystack.user_id')
                          AND u.status = 'active'
                          AND m.org_id = projects.org_id
                          AND m.revoked_at IS NULL
                          AND pm.org_id = projects.org_id
                          AND pm.project_id = projects.id
                          AND pm.revoked_at IS NULL
                    )
                )
                OR (
                    verifystack.ctx_text('verifystack.principal_kind') = 'ci'
                    AND EXISTS (
                        SELECT 1
                        FROM verifystack.ci_tokens c
                        WHERE c.id = verifystack.ctx_text('verifystack.ci_token_id')
                          AND c.org_id = projects.org_id
                          AND c.project_id = projects.id
                          AND c.revoked_at IS NULL
                          AND c.expires_at > pg_catalog.now()
                    )
                )
                OR (
                    verifystack.ctx_text('verifystack.principal_kind') = 'runner'
                    AND EXISTS (
                        SELECT 1
                        FROM verifystack.runner_principals rp
                        JOIN verifystack.runner_assignments ra ON ra.runner_id = rp.runner_id
                        WHERE rp.runner_id = verifystack.ctx_text('verifystack.runner_id')
                          AND rp.org_id = projects.org_id
                          AND rp.status = 'active'
                          AND rp.revoked_at IS NULL
                          AND ra.org_id = projects.org_id
                          AND ra.project_id = projects.id
                          AND ra.active = true
                          AND ra.revoked_at IS NULL
                          AND ra.expires_at > pg_catalog.now()
                    )
                )
            )
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'worker_claim'
            AND verifystack.ctx_text('verifystack.principal_kind') = 'runner'
            AND status = 'active'
            AND (
                verifystack.ctx_uuid('verifystack.project_id') IS NULL
                OR id = verifystack.ctx_uuid('verifystack.project_id')
            )
            AND EXISTS (
                SELECT 1
                FROM verifystack.runner_principals rp
                JOIN verifystack.runner_assignments ra ON ra.runner_id = rp.runner_id
                WHERE rp.runner_id = verifystack.ctx_text('verifystack.runner_id')
                  AND rp.org_id = projects.org_id
                  AND rp.status = 'active'
                  AND rp.revoked_at IS NULL
                  AND ra.org_id = projects.org_id
                  AND ra.project_id = projects.id
                  AND ra.active = true
                  AND ra.revoked_at IS NULL
                  AND ra.expires_at > pg_catalog.now()
            )
        )
    );

CREATE POLICY rls_project_members_select ON verifystack.project_members
    FOR SELECT
    USING (
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'auth_lookup'
            AND project_id = verifystack.ctx_uuid('verifystack.project_id')
            AND user_id = verifystack.ctx_uuid('verifystack.user_id')
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') IN ('tenant_op', 'worker_claim')
            AND org_id = verifystack.ctx_uuid('verifystack.org_id')
            AND project_id = verifystack.ctx_uuid('verifystack.project_id')
            AND user_id = verifystack.ctx_uuid('verifystack.user_id')
        )
    );

CREATE POLICY rls_project_members_write ON verifystack.project_members
    FOR INSERT
    WITH CHECK (verifystack.tenant_match(org_id, project_id));

CREATE POLICY rls_runner_principals_auth ON verifystack.runner_principals
    FOR SELECT
    USING (
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'auth_lookup'
            AND runner_id = verifystack.ctx_text('verifystack.lookup_runner_id')
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') IN ('tenant_op', 'worker_claim')
            AND verifystack.ctx_text('verifystack.principal_kind') = 'runner'
            AND runner_id = verifystack.ctx_text('verifystack.runner_id')
        )
    );

CREATE POLICY rls_runner_assignments_auth ON verifystack.runner_assignments
    FOR SELECT
    USING (
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'auth_lookup'
            AND runner_id = verifystack.ctx_text('verifystack.lookup_runner_id')
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') IN ('tenant_op', 'worker_claim')
            AND verifystack.ctx_text('verifystack.principal_kind') = 'runner'
            AND runner_id = verifystack.ctx_text('verifystack.runner_id')
        )
    );

CREATE POLICY rls_ci_tokens_auth_and_tenant ON verifystack.ci_tokens
    FOR SELECT
    USING (
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'auth_lookup'
            AND id = verifystack.ctx_text('verifystack.lookup_ci_token_id')
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
            AND verifystack.ctx_text('verifystack.principal_kind') = 'ci'
            AND id = verifystack.ctx_text('verifystack.ci_token_id')
            AND org_id = verifystack.ctx_uuid('verifystack.org_id')
            AND project_id = verifystack.ctx_uuid('verifystack.project_id')
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
            AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
            AND verifystack.has_active_project_access(org_id, project_id, verifystack.ctx_uuid('verifystack.user_id'))
        )
    );

CREATE POLICY rls_ci_tokens_write ON verifystack.ci_tokens
    FOR ALL
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND verifystack.has_active_project_access(org_id, project_id, verifystack.ctx_uuid('verifystack.user_id'))
    )
    WITH CHECK (
        verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND verifystack.has_active_project_access(org_id, project_id, verifystack.ctx_uuid('verifystack.user_id'))
    );

-- Project-scoped configuration & immutable version policies
CREATE POLICY rls_target_versions_tenant ON verifystack.target_versions
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

CREATE POLICY rls_target_approvals_tenant ON verifystack.target_approvals
    FOR ALL
    USING (
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'auth_lookup'
            AND target_version_id = verifystack.ctx_uuid('verifystack.lookup_target_id')
        )
        OR verifystack.tenant_match_project(project_id)
    )
    WITH CHECK (verifystack.tenant_match_project(project_id));

CREATE POLICY rls_actor_versions_tenant ON verifystack.actor_versions
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

CREATE POLICY rls_rules_tenant ON verifystack.rules
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

CREATE POLICY rls_rule_versions_tenant ON verifystack.rule_versions
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

CREATE POLICY rls_rule_approvals_tenant ON verifystack.rule_version_approvals
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

CREATE POLICY rls_deployments_tenant ON verifystack.deployments
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

-- Runs & scheduling policies (`auth_lookup` scoped strictly to run_id for org/project resolution,
-- `tenant_op`, `worker_claim` scoped to active runner, and bounded `sweeper`).
CREATE POLICY rls_runs_tenant ON verifystack.runs
    FOR ALL
    USING (
        (
            verifystack.ctx_text('verifystack.tx_scope') = 'auth_lookup'
            AND id = verifystack.ctx_uuid('verifystack.lookup_run_id')
        )
        OR verifystack.tenant_match(org_id, project_id)
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'sweeper'
            AND (
                (state = 'QUEUED' AND queue_expires_at <= pg_catalog.now())
                OR (state = 'RUNNING' AND (lease_expires_at <= pg_catalog.now() OR deadline_at <= pg_catalog.now()))
                OR (state = 'ERROR' AND terminal_at >= pg_catalog.now() - interval '1 minute')
            )
        )
    )
    WITH CHECK (
        verifystack.tenant_match(org_id, project_id)
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'sweeper'
            AND state = 'ERROR'
        )
    );

CREATE POLICY rls_execution_slots_ops ON verifystack.execution_slots
    FOR ALL
    USING (verifystack.ctx_text('verifystack.tx_scope') IN ('tenant_op', 'worker_claim', 'sweeper'))
    WITH CHECK (verifystack.ctx_text('verifystack.tx_scope') IN ('tenant_op', 'worker_claim', 'sweeper'));

CREATE POLICY rls_active_target_slots_ops ON verifystack.active_target_slots
    FOR ALL
    USING (verifystack.ctx_text('verifystack.tx_scope') IN ('tenant_op', 'worker_claim', 'sweeper'))
    WITH CHECK (verifystack.ctx_text('verifystack.tx_scope') IN ('tenant_op', 'worker_claim', 'sweeper'));

CREATE POLICY rls_probe_observations_tenant ON verifystack.probe_observations
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

CREATE POLICY rls_run_results_tenant ON verifystack.run_results
    FOR ALL
    USING (
        verifystack.tenant_match_project(project_id)
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'sweeper'
            AND outcome = 'ERROR'
        )
    )
    WITH CHECK (
        verifystack.tenant_match_project(project_id)
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'sweeper'
            AND outcome = 'ERROR'
        )
    );

CREATE POLICY rls_evidence_signatures_tenant ON verifystack.evidence_signatures
    FOR ALL
    USING (verifystack.tenant_match_project(project_id))
    WITH CHECK (verifystack.tenant_match_project(project_id));

CREATE POLICY rls_audit_events_tenant ON verifystack.audit_events
    FOR ALL
    USING (
        (
            project_id IS NOT NULL
            AND verifystack.tenant_match(org_id, project_id)
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
            AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
            AND org_id = verifystack.ctx_uuid('verifystack.org_id')
            AND project_id IS NULL
            AND verifystack.is_org_member(org_id, verifystack.ctx_uuid('verifystack.user_id'))
        )
        OR verifystack.ctx_text('verifystack.tx_scope') = 'sweeper'
    )
    WITH CHECK (
        (
            project_id IS NOT NULL
            AND verifystack.tenant_match(org_id, project_id)
        )
        OR (
            verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
            AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
            AND org_id = verifystack.ctx_uuid('verifystack.org_id')
            AND project_id IS NULL
            AND verifystack.is_org_member(org_id, verifystack.ctx_uuid('verifystack.user_id'))
        )
        OR verifystack.ctx_text('verifystack.tx_scope') = 'sweeper'
    );

-- Retention role bypasses RLS ONLY on deletion when explicitly enabled inside retention task.
CREATE POLICY rls_retention_delete_results ON verifystack.run_results
    FOR DELETE USING (current_user = 'vs_retention');
CREATE POLICY rls_retention_delete_obs ON verifystack.probe_observations
    FOR DELETE USING (current_user = 'vs_retention');
CREATE POLICY rls_retention_delete_audit ON verifystack.audit_events
    FOR DELETE USING (current_user = 'vs_retention');

-- Minimal privilege grants (revoke PUBLIC first, never grant TRUNCATE or DDL to runtime roles).
REVOKE ALL ON ALL TABLES IN SCHEMA verifystack FROM PUBLIC;
REVOKE ALL ON ALL SEQUENCES IN SCHEMA verifystack FROM PUBLIC;

GRANT SELECT ON
    verifystack.organizations,
    verifystack.users,
    verifystack.memberships,
    verifystack.projects,
    verifystack.runner_principals,
    verifystack.runner_assignments,
    verifystack.retention_policies
    TO vs_api_runtime;

GRANT SELECT, INSERT ON
    verifystack.target_versions,
    verifystack.actor_versions,
    verifystack.rules,
    verifystack.rule_versions,
    verifystack.deployments,
    verifystack.probe_observations,
    verifystack.run_results,
    verifystack.evidence_signatures,
    verifystack.audit_events
    TO vs_api_runtime;

GRANT SELECT, INSERT, UPDATE ON
    verifystack.project_members,
    verifystack.target_approvals,
    verifystack.rule_version_approvals,
    verifystack.ci_tokens,
    verifystack.revoked_tokens,
    verifystack.runs,
    verifystack.execution_slots
    TO vs_api_runtime;

GRANT SELECT, INSERT, DELETE ON verifystack.active_target_slots TO vs_api_runtime;

-- Dedicated scheduler grants (sweeper recovery only)
GRANT SELECT, UPDATE ON verifystack.runs, verifystack.execution_slots TO vs_scheduler;
GRANT SELECT, DELETE ON verifystack.active_target_slots TO vs_scheduler;
GRANT INSERT ON verifystack.run_results, verifystack.audit_events TO vs_scheduler;

-- Retention role grants (bounded historical deletion only)
GRANT SELECT, DELETE ON
    verifystack.evidence_signatures,
    verifystack.run_results,
    verifystack.probe_observations,
    verifystack.audit_events
    TO vs_retention;
GRANT SELECT, INSERT ON verifystack.audit_events TO vs_retention;

-- Read-only reporting role
GRANT SELECT ON ALL TABLES IN SCHEMA verifystack TO vs_readonly;
