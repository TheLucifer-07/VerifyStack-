-- Migration 0013: Least-Privilege Project & Runner Discovery Helpers for Control API (W07)

SET LOCAL ROLE vs_schema_owner;

CREATE OR REPLACE FUNCTION verifystack.list_user_accessible_projects(p_user_id UUID)
RETURNS TABLE (
    project_id  UUID,
    org_id      UUID,
    slug        TEXT,
    name        TEXT,
    status      TEXT,
    role        TEXT,
    created_at  TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT p.id, p.org_id, p.slug, p.name, p.status::text, pm.role::text, p.created_at
    FROM verifystack.users u
    JOIN verifystack.memberships m ON m.user_id = u.id
    JOIN verifystack.organizations o ON o.id = m.org_id
    JOIN verifystack.project_members pm ON pm.org_id = o.id AND pm.user_id = u.id
    JOIN verifystack.projects p ON p.org_id = o.id AND p.id = pm.project_id
    WHERE u.id = p_user_id
      AND u.status = 'active'
      AND o.status = 'active'
      AND p.status = 'active'
      AND p.is_synthetic = false
      AND m.revoked_at IS NULL
      AND pm.revoked_at IS NULL
    ORDER BY p.created_at DESC, p.id DESC
    LIMIT 100;
$$;

CREATE OR REPLACE FUNCTION verifystack.list_project_runners_safe(
    p_org_id UUID,
    p_project_id UUID,
    p_user_id UUID
)
RETURNS TABLE (
    runner_id          TEXT,
    status             TEXT,
    target_version_id  UUID,
    expires_at         TIMESTAMPTZ,
    active_run_id      UUID,
    last_heartbeat_at  TIMESTAMPTZ
)
LANGUAGE sql
STABLE
SECURITY DEFINER
SET search_path = pg_catalog, verifystack
AS $$
    SELECT DISTINCT ON (rp.runner_id)
        rp.runner_id,
        CASE
            WHEN rp.status <> 'active' OR rp.revoked_at IS NOT NULL OR ra.revoked_at IS NOT NULL OR NOT ra.active THEN 'offline'
            WHEN EXISTS (
                SELECT 1 FROM verifystack.runs r
                WHERE r.worker_id = rp.runner_id AND r.project_id = p_project_id AND r.state = 'RUNNING'
            ) THEN 'healthy'
            ELSE 'idle'
        END AS status,
        ra.target_version_id,
        ra.expires_at,
        (
            SELECT r.id FROM verifystack.runs r
            WHERE r.worker_id = rp.runner_id AND r.project_id = p_project_id AND r.state = 'RUNNING'
            ORDER BY r.claimed_at DESC
            LIMIT 1
        ) AS active_run_id,
        (
            SELECT MAX(COALESCE(r.terminal_at, r.claimed_at))
            FROM verifystack.runs r
            WHERE r.worker_id = rp.runner_id AND r.project_id = p_project_id
        ) AS last_heartbeat_at
    FROM verifystack.runner_principals rp
    JOIN verifystack.runner_assignments ra
      ON ra.runner_id = rp.runner_id
     AND ra.org_id = p_org_id
     AND ra.project_id = p_project_id
    WHERE verifystack.has_active_project_access(p_org_id, p_project_id, p_user_id)
      AND rp.org_id = p_org_id
    ORDER BY rp.runner_id ASC, ra.active DESC, ra.expires_at DESC
    LIMIT 50;
$$;

REVOKE ALL ON FUNCTION verifystack.list_user_accessible_projects(UUID) FROM PUBLIC;
REVOKE ALL ON FUNCTION verifystack.list_project_runners_safe(UUID, UUID, UUID) FROM PUBLIC;

GRANT EXECUTE ON FUNCTION verifystack.list_user_accessible_projects(UUID) TO vs_api_runtime;
GRANT EXECUTE ON FUNCTION verifystack.list_project_runners_safe(UUID, UUID, UUID) TO vs_api_runtime;
