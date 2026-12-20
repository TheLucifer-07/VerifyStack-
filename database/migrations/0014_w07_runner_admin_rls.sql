-- Migration 0014: Admin-Scoped Runner Registration RLS Policy for Schema Owner / Migrator (W07)
-- Keeps `vs_api_runtime` read-only on `runner_principals` and `runner_assignments` while allowing
-- authorized org-admin bootstrap (`vs_migrator` / `vs_schema_owner`) under `tenant_op` context.

SET LOCAL ROLE vs_schema_owner;

DROP POLICY IF EXISTS rls_runner_principals_admin_write ON verifystack.runner_principals;
CREATE POLICY rls_runner_principals_admin_write ON verifystack.runner_principals
    FOR ALL
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND org_id = verifystack.ctx_uuid('verifystack.org_id')
        AND EXISTS (
            SELECT 1 FROM verifystack.memberships m
            JOIN verifystack.users u ON u.id = m.user_id
            WHERE m.org_id = runner_principals.org_id
              AND m.user_id = verifystack.ctx_uuid('verifystack.user_id')
              AND m.role = 'admin'
              AND m.revoked_at IS NULL
              AND u.status = 'active'
        )
    )
    WITH CHECK (
        verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND org_id = verifystack.ctx_uuid('verifystack.org_id')
        AND EXISTS (
            SELECT 1 FROM verifystack.memberships m
            JOIN verifystack.users u ON u.id = m.user_id
            WHERE m.org_id = runner_principals.org_id
              AND m.user_id = verifystack.ctx_uuid('verifystack.user_id')
              AND m.role = 'admin'
              AND m.revoked_at IS NULL
              AND u.status = 'active'
        )
    );

DROP POLICY IF EXISTS rls_runner_assignments_admin_write ON verifystack.runner_assignments;
CREATE POLICY rls_runner_assignments_admin_write ON verifystack.runner_assignments
    FOR ALL
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND org_id = verifystack.ctx_uuid('verifystack.org_id')
        AND project_id = verifystack.ctx_uuid('verifystack.project_id')
        AND EXISTS (
            SELECT 1 FROM verifystack.project_members pm
            JOIN verifystack.memberships m ON m.org_id = pm.org_id AND m.user_id = pm.user_id
            JOIN verifystack.users u ON u.id = pm.user_id
            WHERE pm.org_id = runner_assignments.org_id
              AND pm.project_id = runner_assignments.project_id
              AND pm.user_id = verifystack.ctx_uuid('verifystack.user_id')
              AND pm.role = 'admin'
              AND pm.revoked_at IS NULL
              AND m.revoked_at IS NULL
              AND u.status = 'active'
        )
    )
    WITH CHECK (
        verifystack.ctx_text('verifystack.tx_scope') = 'tenant_op'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND org_id = verifystack.ctx_uuid('verifystack.org_id')
        AND project_id = verifystack.ctx_uuid('verifystack.project_id')
        AND EXISTS (
            SELECT 1 FROM verifystack.project_members pm
            JOIN verifystack.memberships m ON m.org_id = pm.org_id AND m.user_id = pm.user_id
            JOIN verifystack.users u ON u.id = pm.user_id
            WHERE pm.org_id = runner_assignments.org_id
              AND pm.project_id = runner_assignments.project_id
              AND pm.user_id = verifystack.ctx_uuid('verifystack.user_id')
              AND pm.role = 'admin'
              AND pm.revoked_at IS NULL
              AND m.revoked_at IS NULL
              AND u.status = 'active'
        )
    );
