-- Migration 0015: Least-Privilege User Project Discovery RLS Scope (`user_discovery`) (W07)

SET LOCAL ROLE vs_schema_owner;

DROP POLICY IF EXISTS rls_users_user_discovery ON verifystack.users;
CREATE POLICY rls_users_user_discovery ON verifystack.users
    FOR SELECT
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'user_discovery'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND id = verifystack.ctx_uuid('verifystack.user_id')
        AND status = 'active'
    );

DROP POLICY IF EXISTS rls_memberships_user_discovery ON verifystack.memberships;
CREATE POLICY rls_memberships_user_discovery ON verifystack.memberships
    FOR SELECT
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'user_discovery'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND user_id = verifystack.ctx_uuid('verifystack.user_id')
        AND revoked_at IS NULL
    );

DROP POLICY IF EXISTS rls_project_members_user_discovery ON verifystack.project_members;
CREATE POLICY rls_project_members_user_discovery ON verifystack.project_members
    FOR SELECT
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'user_discovery'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND user_id = verifystack.ctx_uuid('verifystack.user_id')
        AND revoked_at IS NULL
    );

DROP POLICY IF EXISTS rls_orgs_user_discovery ON verifystack.organizations;
CREATE POLICY rls_orgs_user_discovery ON verifystack.organizations
    FOR SELECT
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'user_discovery'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND status = 'active'
        AND EXISTS (
            SELECT 1
            FROM verifystack.memberships m
            JOIN verifystack.users u ON u.id = m.user_id
            WHERE m.org_id = organizations.id
              AND m.user_id = verifystack.ctx_uuid('verifystack.user_id')
              AND u.status = 'active'
              AND m.revoked_at IS NULL
        )
    );

DROP POLICY IF EXISTS rls_projects_user_discovery ON verifystack.projects;
CREATE POLICY rls_projects_user_discovery ON verifystack.projects
    FOR SELECT
    USING (
        verifystack.ctx_text('verifystack.tx_scope') = 'user_discovery'
        AND verifystack.ctx_text('verifystack.principal_kind') = 'human'
        AND status = 'active'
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
    );
