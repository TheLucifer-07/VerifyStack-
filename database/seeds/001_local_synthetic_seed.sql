-- Local Synthetic Development Seed Fixture (W05 — APP_ENV=local ONLY)
-- Contains synthetic identifiers and dummy SHA-256 hashes ONLY (zero real secrets or credentials).
-- Execute ONLY under an isolated local PostgreSQL instance with privileged bootstrap role (BYPASSRLS).

BEGIN;

INSERT INTO verifystack.organizations (id, slug, name, status)
VALUES ('11111111-1111-4111-8111-111111111111', 'org-local-demo', 'VerifyStack Local Synthetic Org', 'active')
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.users (id, issuer, subject, status)
VALUES
    ('22222222-2222-4222-8222-222222222221', 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_LocalStub', 'local-admin-sub', 'active'),
    ('22222222-2222-4222-8222-222222222222', 'https://cognito-idp.us-east-1.amazonaws.com/us-east-1_LocalStub', 'local-dev-sub', 'active')
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.memberships (org_id, user_id, role)
VALUES
    ('11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222221', 'admin'),
    ('11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', 'developer')
ON CONFLICT (org_id, user_id) DO NOTHING;

INSERT INTO verifystack.projects (id, org_id, slug, name, status)
VALUES ('33333333-3333-4333-8333-333333333331', '11111111-1111-4111-8111-111111111111', 'demo-tenant-isolation', 'Local Synthetic Fixture Project', 'active')
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.project_members (project_id, org_id, user_id, role)
VALUES
    ('33333333-3333-4333-8333-333333333331', '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222221', 'admin'),
    ('33333333-3333-4333-8333-333333333331', '11111111-1111-4111-8111-111111111111', '22222222-2222-4222-8222-222222222222', 'developer')
ON CONFLICT (project_id, user_id) DO NOTHING;

INSERT INTO verifystack.target_versions (id, project_id, target_key, concurrency_target_key, version, profile, origin, policy_json, hash)
VALUES (
    '44444444-4444-4444-8444-444444444441',
    '33333333-3333-4333-8333-333333333331',
    'local-demo-api',
    'local:http://127.0.0.1:8081',
    1,
    'local',
    'http://127.0.0.1:8081',
    '{"allowed_paths":["/api/invoices/inv_a_001","/api/invoices/inv_b_001","/api/context/identity"]}'::jsonb,
    'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.target_approvals (id, project_id, target_version_id, approver_user_id, authorization_ref, approved_at, expires_at)
VALUES (
    '55555555-5555-4555-8555-555555555551',
    '33333333-3333-4333-8333-333333333331',
    '44444444-4444-4444-8444-444444444441',
    '22222222-2222-4222-8222-222222222221',
    'LOCAL-SYNTHETIC-APPROVAL-001',
    now(),
    now() + interval '365 days'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.actor_versions (id, project_id, alias, version, provider, secret_ref, expected_subject, expected_tenant)
VALUES
    (
        '66666666-6666-4666-8666-666666666661',
        '33333333-3333-4333-8333-333333333331',
        'TENANT_B',
        1,
        'local_synthetic',
        'local-env:DEMO_API_OWNER_TOKEN',
        'sub_tenant_b_001',
        'tenant_b'
    ),
    (
        '66666666-6666-4666-8666-666666666662',
        '33333333-3333-4333-8333-333333333331',
        'TENANT_A',
        1,
        'local_synthetic',
        'local-env:DEMO_API_CHALLENGER_TOKEN',
        'sub_tenant_a_001',
        'tenant_a'
    )
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.rules (id, project_id, rule_key, title)
VALUES ('77777777-7777-4777-8777-777777777771', '33333333-3333-4333-8333-333333333331', 'TI-001', 'Synthetic Invoice Cross-Tenant Isolation')
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.rule_versions (id, project_id, rule_id, version, canonical_rule, rule_json, sha256, created_by)
VALUES (
    '88888888-8888-4888-8888-888888888881',
    '33333333-3333-4333-8333-333333333331',
    '77777777-7777-4777-8777-777777777771',
    1,
    '{"rule_key":"TI-001"}'::bytea,
    '{"schema_version":2,"kind":"tenant_isolation_get","rule_key":"TI-001"}'::jsonb,
    '394f70c2114ba1595a851c957ead206e0a9e37c192fda90d91ae71f78acf529a',
    '22222222-2222-4222-8222-222222222221'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.rule_version_approvals (id, project_id, rule_version_id, approved_by, approval_ref)
VALUES (
    '99999999-9999-4999-8999-999999999991',
    '33333333-3333-4333-8333-333333333331',
    '88888888-8888-4888-8888-888888888881',
    '22222222-2222-4222-8222-222222222221',
    'RULE-APPROVAL-LOCAL-001'
)
ON CONFLICT (id) DO NOTHING;

INSERT INTO verifystack.deployments (id, project_id, target_version_id, artifact_digest, revision, source, provenance_status)
VALUES (
    'aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1',
    '33333333-3333-4333-8333-333333333331',
    '44444444-4444-4444-8444-444444444441',
    'bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb',
    'demo-v2',
    'local-compose-fixture',
    'local_untrusted'
)
ON CONFLICT (id) DO NOTHING;

COMMIT;
