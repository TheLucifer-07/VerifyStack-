-- VerifyStack Tenant-Scoped Demo Target & Runner Registration (Winter Relief + Invoices)
-- Executes strictly under `tenant_op` admin RLS context for project `33333333-3333-4333-8333-333333333331`.
-- Requires psql variable `runner_digest_hex` (64-hex SHA-256 of runner-local-01 token).

BEGIN;

SELECT
    set_config('verifystack.tx_scope', 'tenant_op', true),
    set_config('verifystack.principal_kind', 'human', true),
    set_config('verifystack.org_id', '11111111-1111-4111-8111-111111111111', true),
    set_config('verifystack.project_id', '33333333-3333-4333-8333-333333333331', true),
    set_config('verifystack.user_id', '22222222-2222-4222-8222-222222222221', true);

INSERT INTO verifystack.target_versions (id, project_id, target_key, concurrency_target_key, version, profile, origin, policy_json, hash)
VALUES (
    '44444444-4444-4444-8444-444444444442',
    '33333333-3333-4333-8333-333333333331',
    'local-demo-api',
    'local:http://127.0.0.1:8081',
    2,
    'local',
    'http://127.0.0.1:8081',
    '{"allowed_paths":["/api/invoices/inv_a_001","/api/invoices/inv_b_001","/api/winter-relief/allocations/wr_a_001","/api/winter-relief/allocations/wr_b_001","/api/context/identity"]}'::jsonb,
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaab'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.target_approvals (id, project_id, target_version_id, approver_user_id, authorization_ref, approved_at, expires_at)
VALUES (
    '55555555-5555-4555-8555-555555555552',
    '33333333-3333-4333-8333-333333333331',
    '44444444-4444-4444-8444-444444444442',
    '22222222-2222-4222-8222-222222222221',
    'LOCAL-SYNTHETIC-APPROVAL-WR-002',
    now(),
    now() + interval '365 days'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.runner_principals (runner_id, org_id, secret_digest, status)
VALUES (
    'runner-local-01',
    '11111111-1111-4111-8111-111111111111',
    decode(:'runner_digest_hex', 'hex'),
    'active'
)
ON CONFLICT (runner_id) DO UPDATE
SET secret_digest = EXCLUDED.secret_digest,
    status = 'active',
    revoked_at = NULL;

INSERT INTO verifystack.runner_assignments (id, runner_id, org_id, project_id, target_version_id, allowed_ops, active, expires_at)
VALUES
    (
        'dddddddd-dddd-4ddd-8ddd-ddddddddddd1',
        'runner-local-01',
        '11111111-1111-4111-8111-111111111111',
        '33333333-3333-4333-8333-333333333331',
        '44444444-4444-4444-8444-444444444441',
        ARRAY['claim_execution_jobs', 'heartbeat_execution', 'submit_execution_observations']::verifystack.runner_op_scope[],
        true,
        now() + interval '365 days'
    ),
    (
        'dddddddd-dddd-4ddd-8ddd-ddddddddddd2',
        'runner-local-01',
        '11111111-1111-4111-8111-111111111111',
        '33333333-3333-4333-8333-333333333331',
        '44444444-4444-4444-8444-444444444442',
        ARRAY['claim_execution_jobs', 'heartbeat_execution', 'submit_execution_observations']::verifystack.runner_op_scope[],
        true,
        now() + interval '365 days'
    )
ON CONFLICT (id) DO NOTHING;

COMMIT;
