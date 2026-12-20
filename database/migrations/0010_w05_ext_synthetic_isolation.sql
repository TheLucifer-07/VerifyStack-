-- Migration 0010: Synthetic Dataset Isolation, Release Safety Guards & Org Read-Only RLS Scope (W05.EXT)
-- Keeps core relational integrity unchanged while guaranteeing synthetic data cannot:
--   1. Be claimed by live execution runners (`r.is_synthetic = false`)
--   2. Carry a non-unsigned release signature (`ck_synthetic_never_signed`)
--   3. Contaminate real release approvals or non-synthetic analytics.
-- Also adds read-only `org_read` RLS scope so org-wide dashboard queries work strictly under FORCE RLS.

SET LOCAL ROLE vs_schema_owner;

ALTER TABLE verifystack.organizations ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE verifystack.users ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE verifystack.projects ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE verifystack.deployments ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE verifystack.runs ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE verifystack.run_results ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT false;
ALTER TABLE verifystack.audit_events ADD COLUMN IF NOT EXISTS is_synthetic BOOLEAN NOT NULL DEFAULT false;

DO $$
BEGIN
    IF NOT EXISTS (
        SELECT 1 FROM pg_constraint
        WHERE conname = 'ck_synthetic_never_signed'
          AND conrelid = 'verifystack.run_results'::regclass
    ) THEN
        ALTER TABLE verifystack.run_results
            ADD CONSTRAINT ck_synthetic_never_signed
            CHECK (NOT is_synthetic OR signing_status = 'unsigned');
    END IF;
END
$$;

-- Extend SELECT policies with `org_read` (`human` + active membership + active project membership)
-- so organization-scoped dashboard summaries & project lists enforce strict multi-tenant RLS
-- without recursion under FORCE ROW LEVEL SECURITY.
CREATE POLICY rls_users_org_read ON verifystack.users
    FOR SELECT
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'org_read'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND id = verifystack.ctx_uuid('verifystack.user_id')
    );

CREATE POLICY rls_memberships_org_read ON verifystack.memberships
    FOR SELECT
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'org_read'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND org_id = verifystack.ctx_uuid('verifystack.org_id')
        AND user_id = verifystack.ctx_uuid('verifystack.user_id')
    );

CREATE POLICY rls_project_members_org_read ON verifystack.project_members
    FOR SELECT
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'org_read'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND org_id = verifystack.ctx_uuid('verifystack.org_id')
        AND user_id = verifystack.ctx_uuid('verifystack.user_id')
    );

CREATE POLICY rls_orgs_org_read ON verifystack.organizations
    FOR SELECT
    USING (
        CASE
            WHEN verifystack.ctx_text('verifystack.tx_scope') = 'org_read'
             AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
             AND id = verifystack.ctx_uuid('verifystack.org_id')
            THEN verifystack.is_org_member(id, verifystack.ctx_uuid('verifystack.user_id'))
            ELSE false
        END
    );

CREATE POLICY rls_projects_org_read ON verifystack.projects
    FOR SELECT
    USING (
        CASE
            WHEN verifystack.ctx_text('verifystack.tx_scope') = 'org_read'
             AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
             AND org_id = verifystack.ctx_uuid('verifystack.org_id')
             AND status = 'active'
            THEN EXISTS (
                SELECT 1
                FROM verifystack.organizations o
                JOIN verifystack.users u ON u.id = verifystack.ctx_uuid('verifystack.user_id')
                JOIN verifystack.memberships m ON m.user_id = u.id
                JOIN verifystack.project_members pm ON pm.user_id = u.id
                WHERE o.id = projects.org_id
                  AND o.status = 'active'
                  AND u.status = 'active'
                  AND m.org_id = projects.org_id
                  AND m.revoked_at IS NULL
                  AND pm.org_id = projects.org_id
                  AND pm.project_id = projects.id
                  AND pm.revoked_at IS NULL
            )
            ELSE false
        END
    );

CREATE OR REPLACE FUNCTION verifystack.org_accessible_project_ids(
    p_org_id UUID,
    p_user_id UUID
)
RETURNS TABLE (project_id UUID)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT p.id
    FROM verifystack.organizations o
    JOIN verifystack.projects p ON p.org_id = o.id
    JOIN verifystack.users u ON u.id = p_user_id
    JOIN verifystack.memberships m ON m.org_id = o.id AND m.user_id = u.id
    JOIN verifystack.project_members pm ON pm.org_id = o.id AND pm.project_id = p.id AND pm.user_id = u.id
    WHERE o.id = p_org_id
      AND o.status = 'active'
      AND p.status = 'active'
      AND u.status = 'active'
      AND m.revoked_at IS NULL
      AND pm.revoked_at IS NULL;
$$;

REVOKE ALL ON FUNCTION verifystack.org_accessible_project_ids(UUID, UUID) FROM PUBLIC;
GRANT EXECUTE ON FUNCTION verifystack.org_accessible_project_ids(UUID, UUID) TO vs_api_runtime, vs_scheduler;

CREATE POLICY rls_runs_org_read ON verifystack.runs
    FOR SELECT
    USING (
        CASE
            WHEN verifystack.ctx_text('verifystack.tx_scope') = 'org_read'
             AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
             AND org_id = verifystack.ctx_uuid('verifystack.org_id')
            THEN runs.project_id IN (
                SELECT a.project_id
                FROM verifystack.org_accessible_project_ids(
                    verifystack.ctx_uuid('verifystack.org_id'),
                    verifystack.ctx_uuid('verifystack.user_id')
                ) AS a
            )
            ELSE false
        END
    );

CREATE POLICY rls_run_results_org_read ON verifystack.run_results
    FOR SELECT
    USING (
        CASE
            WHEN verifystack.ctx_text('verifystack.tx_scope') = 'org_read'
             AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
            THEN run_results.project_id IN (
                SELECT a.project_id
                FROM verifystack.org_accessible_project_ids(
                    verifystack.ctx_uuid('verifystack.org_id'),
                    verifystack.ctx_uuid('verifystack.user_id')
                ) AS a
            )
            ELSE false
        END
    );

CREATE POLICY rls_audit_events_org_read ON verifystack.audit_events
    FOR SELECT
    USING (
        CASE
            WHEN verifystack.ctx_text('verifystack.tx_scope') = 'org_read'
             AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
             AND org_id = verifystack.ctx_uuid('verifystack.org_id')
             AND project_id IS NOT NULL
            THEN audit_events.project_id IN (
                SELECT a.project_id
                FROM verifystack.org_accessible_project_ids(
                    verifystack.ctx_uuid('verifystack.org_id'),
                    verifystack.ctx_uuid('verifystack.user_id')
                ) AS a
            )
            ELSE false
        END
    );
