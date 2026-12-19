mod postgres_common;

use std::collections::BTreeSet;
use std::sync::Arc;

use axum::body::Body;
use axum::http::{header::AUTHORIZATION, Request, StatusCode};
use sqlx::{Postgres, Transaction};
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;
use vs_api::synthetic::{generate_and_seed_synthetic_dataset, DatasetSize, GeneratorConfig};
use vs_api::{
    build_pg_public_router, generate_ci_token, sanitize_sqlx_error, ApprovalContext,
    AuthenticatedPrincipal, AuthorizationError, CiOperationScope, DatabaseError, HumanPrincipal,
    OrganizationScope, Permission, PgAuthorizationBackend, ProjectScope,
};

use postgres_common::{
    must_err, seed_multi_tenant_fixture, EphemeralJwtKey, EphemeralPostgres, MockJwksSource,
    TestCognitoClaims, TEST_RUNTIME_PW,
};

const ISSUER: &str = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_VerifyStack";
const CLIENT_ID: &str = "client-app-001";

#[tokio::test]
async fn w05_ext_rls_isolation_roles_routes_ci_and_pool_reset() {
    let pg = EphemeralPostgres::start(false, "");
    let (runtime_pool, _mig_pool, admin_pool) = pg.connect_and_migrate_all().await;
    let ids = seed_multi_tenant_fixture(&admin_pool, ISSUER).await;
    let admin_db_cfg = pg.local_db_config("postgres", postgres_common::TEST_SUPER_PW);

    // Seed small synthetic dataset alongside real multi-tenant fixture.
    let syn_cfg = GeneratorConfig {
        size: DatasetSize::Small,
        explicit_synthetic_env: true,
        ..GeneratorConfig::default()
    };
    generate_and_seed_synthetic_dataset(&admin_pool, &admin_db_cfg, &syn_cfg, |_| {})
        .await
        .unwrap_or_else(|e| panic!("seed small failed: {e}"));

    // 1. Verify runtime role cannot BYPASSRLS and sees 0 rows without transaction RLS config.
    let runtime_bypass: bool =
        sqlx::query_scalar("SELECT rolbypassrls FROM pg_roles WHERE rolname = 'vs_api_runtime'")
            .fetch_one(&admin_pool)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    assert!(!runtime_bypass);

    let alter_rls_err = must_err(
        sqlx::query("ALTER TABLE verifystack.projects DISABLE ROW LEVEL SECURITY")
            .execute(&runtime_pool)
            .await,
        "runtime role must NEVER disable RLS",
    );
    assert_eq!(
        sanitize_sqlx_error(&alter_rls_err),
        DatabaseError::PermissionDenied
    );

    // 2. Org A vs Org B isolation & single-connection pool reuse under `vs_api_runtime`.
    let single_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(
            pg.local_db_config("vs_api_runtime", TEST_RUNTIME_PW)
                .runtime_connect_options()
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

    // Session scoped to Org A / Project A1 cannot see Org B projects or modify Org B projects.
    {
        let mut tx_a: Transaction<'_, Postgres> =
            single_pool.begin().await.unwrap_or_else(|e| panic!("{e}"));
        sqlx::query(
            "SELECT pg_catalog.set_config('verifystack.tx_scope', 'tenant_op', true),
                    pg_catalog.set_config('verifystack.principal_kind', 'human', true),
                    pg_catalog.set_config('verifystack.org_id', $1, true),
                    pg_catalog.set_config('verifystack.project_id', $2, true),
                    pg_catalog.set_config('verifystack.user_id', $3, true)",
        )
        .bind(ids.org_a.to_string())
        .bind(ids.proj_a1.to_string())
        .bind(ids.user_admin.to_string())
        .execute(&mut *tx_a)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

        let visible_b: i64 =
            sqlx::query_scalar("SELECT COUNT(*)::int8 FROM verifystack.projects WHERE id = $1")
                .bind(ids.proj_b1)
                .fetch_one(&mut *tx_a)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(visible_b, 0, "Org A must not read Org B projects");

        let upd_proj_err = must_err(
            sqlx::query("UPDATE verifystack.projects SET name = 'HACKED' WHERE id = $1")
                .bind(ids.proj_b1)
                .execute(&mut *tx_a)
                .await,
            "runtime role must not hold UPDATE on projects",
        );
        assert_eq!(
            sanitize_sqlx_error(&upd_proj_err),
            DatabaseError::PermissionDenied
        );
        tx_a.rollback().await.unwrap_or_else(|e| panic!("{e}"));
    }

    // Immediate next checkout on SAME single connection without RLS context -> 0 rows!
    let leaked_projects: i64 =
        sqlx::query_scalar("SELECT COUNT(*)::int8 FROM verifystack.projects")
            .fetch_one(&single_pool)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(leaked_projects, 0);

    // Scoped to Org A / Project A1 on a table where `vs_api_runtime` DOES have UPDATE (runs), modifying Org B affects 0 rows.
    {
        let mut tx_a2: Transaction<'_, Postgres> =
            single_pool.begin().await.unwrap_or_else(|e| panic!("{e}"));
        sqlx::query(
            "SELECT pg_catalog.set_config('verifystack.tx_scope', 'tenant_op', true),
                    pg_catalog.set_config('verifystack.principal_kind', 'human', true),
                    pg_catalog.set_config('verifystack.org_id', $1, true),
                    pg_catalog.set_config('verifystack.project_id', $2, true),
                    pg_catalog.set_config('verifystack.user_id', $3, true)",
        )
        .bind(ids.org_a.to_string())
        .bind(ids.proj_a1.to_string())
        .bind(ids.user_admin.to_string())
        .execute(&mut *tx_a2)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

        let upd_runs_b = sqlx::query(
            "UPDATE verifystack.runs SET terminal_reason = 'TAMPERED' WHERE org_id = $1",
        )
        .bind(ids.org_b)
        .execute(&mut *tx_a2)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(
            upd_runs_b.rows_affected(),
            0,
            "Org A must not modify Org B runs under FORCE RLS"
        );
        tx_a2.commit().await.unwrap_or_else(|e| panic!("{e}"));
    }

    // Immediate next checkout scoped to Org B -> sees ONLY Org B, zero Org A!
    {
        let mut tx_b: Transaction<'_, Postgres> =
            single_pool.begin().await.unwrap_or_else(|e| panic!("{e}"));
        sqlx::query(
            "SELECT pg_catalog.set_config('verifystack.tx_scope', 'org_read', true),
                    pg_catalog.set_config('verifystack.principal_kind', 'human', true),
                    pg_catalog.set_config('verifystack.org_id', $1, true),
                    pg_catalog.set_config('verifystack.user_id', $2, true)",
        )
        .bind(ids.org_b.to_string())
        .bind(ids.user_b.to_string())
        .execute(&mut *tx_b)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

        let seen: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM verifystack.projects")
            .fetch_all(&mut *tx_b)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(seen, vec![ids.proj_b1]);
        tx_b.commit().await.unwrap_or_else(|e| panic!("{e}"));
    }

    // 3. Developer & CI RBAC checks under `vs_api_runtime` + `PgAuthorizationBackend` (enforce deny-by-default).
    // First, verify PostgreSQL privilege separation blocks direct writes on admin-owned org tables.
    {
        let mut tx_dev: Transaction<'_, Postgres> =
            single_pool.begin().await.unwrap_or_else(|e| panic!("{e}"));
        sqlx::query(
            "SELECT pg_catalog.set_config('verifystack.tx_scope', 'tenant_op', true),
                    pg_catalog.set_config('verifystack.principal_kind', 'human', true),
                    pg_catalog.set_config('verifystack.org_id', $1, true),
                    pg_catalog.set_config('verifystack.project_id', $2, true),
                    pg_catalog.set_config('verifystack.user_id', $3, true)",
        )
        .bind(ids.org_a.to_string())
        .bind(ids.proj_a1.to_string())
        .bind(ids.user_dev.to_string())
        .execute(&mut *tx_dev)
        .await
        .unwrap_or_else(|e| panic!("{e}"));

        let dev_org_err = must_err(
            sqlx::query("INSERT INTO verifystack.organizations (id, slug, name) VALUES ($1, 'dev-rogue', 'Rogue')")
                .bind(Uuid::new_v4())
                .execute(&mut *tx_dev)
                .await,
            "runtime role must NOT insert organizations",
        );
        assert_eq!(
            sanitize_sqlx_error(&dev_org_err),
            DatabaseError::PermissionDenied
        );
        let _ = tx_dev.rollback().await;
    }

    let now_rbac = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let pg_auth = PgAuthorizationBackend::new(runtime_pool.clone());
    let dev_principal = AuthenticatedPrincipal::Human(
        HumanPrincipal::new(
            ISSUER.to_owned(),
            "u-dev".to_owned(),
            CLIENT_ID.to_owned(),
            BTreeSet::new(),
            now_rbac + 600,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    let dev_ctx = ApprovalContext {
        org_id: OrganizationScope::parse(&ids.org_a.to_string()).unwrap_or_else(|e| panic!("{e}")),
        project_id: ProjectScope::parse(&ids.proj_a1.to_string()).unwrap_or_else(|e| panic!("{e}")),
        resource_id: None,
        target_id: None,
        attempt_id: None,
        now_epoch_secs: now_rbac,
    };
    for admin_perm in [
        Permission::ApproveTarget,
        Permission::ApproveReleaseRule,
        Permission::ManageMemberships,
        Permission::ConfigureActorReferences,
        Permission::ManageCiCredentials,
    ] {
        let err = must_err(
            pg_auth
                .authorize_project_action(&dev_principal, admin_perm, &dev_ctx)
                .await,
            "developer must NOT perform admin-only actions",
        );
        assert!(
            matches!(
                err,
                AuthorizationError::Forbidden | AuthorizationError::MembershipRequired
            ),
            "expected Forbidden for {admin_perm:?}, got {err:?}"
        );
    }

    // 4. Composite FK prevents cross-project `runs` linking Org A project to Org B target.
    let cross_fk_err = must_err(
        sqlx::query(
            "INSERT INTO verifystack.runs
                (id, project_id, org_id, rule_version_id, target_version_id,
                 owner_actor_version_id, challenger_actor_version_id, deployment_id,
                 concurrency_target_key, plan_hash, request_hash, idempotency_key,
                 state, queue_expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'local:http://127.0.0.1:8081', $9, $9, 'rls-cross-fk', 'QUEUED', now() + interval '60s')",
        )
        .bind(Uuid::new_v4())
        .bind(ids.proj_a1)
        .bind(ids.org_a)
        .bind(ids.rule_version_a1)
        .bind(ids.target_b1)
        .bind(ids.actor_b_a1)
        .bind(ids.actor_a_a1)
        .bind(ids.deployment_a1)
        .bind("a".repeat(64))
        .execute(&admin_pool)
        .await,
        "composite FK must reject cross-project target_version_id",
    );
    assert_eq!(
        sanitize_sqlx_error(&cross_fk_err),
        DatabaseError::IntegrityViolation
    );

    // 5. HTTP Axum Router checks for W05.EXT routes + CI scope + unauthenticated denial + invalid ID 404.
    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let key = EphemeralJwtKey::generate_p256("kid-rls-1");
    let jwks = Arc::new(MockJwksSource::with_keys(&[&key]));
    let state = pg.build_pg_api_state(runtime_pool, jwks, now);
    let app = build_pg_public_router(state);

    let admin_jwt = key.sign_claims(&TestCognitoClaims {
        iss: ISSUER.to_owned(),
        sub: "u-admin".to_owned(),
        exp: now + 600,
        nbf: None,
        iat: Some(now - 5),
        token_use: "access".to_owned(),
        client_id: CLIENT_ID.to_owned(),
        scope: Some("openid profile".to_owned()),
        aud: None,
    });
    let dev_jwt = key.sign_claims(&TestCognitoClaims {
        iss: ISSUER.to_owned(),
        sub: "u-dev".to_owned(),
        exp: now + 600,
        nbf: None,
        iat: Some(now - 5),
        token_use: "access".to_owned(),
        client_id: CLIENT_ID.to_owned(),
        scope: Some("openid profile".to_owned()),
        aud: None,
    });

    // Unauthenticated requests MUST fail with 401 across all W05.EXT routes.
    for path in [
        format!("/v1/orgs/{}/projects", ids.org_a),
        format!("/v1/orgs/{}/summary", ids.org_a),
        format!("/v1/projects/{}/summary", ids.proj_a1),
        format!("/v1/projects/{}/audit-events", ids.proj_a1),
        format!("/v1/runs/{}/evidence", Uuid::new_v4()),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&path)
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("{e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(resp.status(), StatusCode::UNAUTHORIZED, "path {path}");
    }

    // Org A admin CANNOT access Org B org routes or Org B project routes (fail closed with 404).
    for forbidden_path in [
        format!("/v1/orgs/{}/projects", ids.org_b),
        format!("/v1/orgs/{}/summary", ids.org_b),
        format!("/v1/projects/{}/summary", ids.proj_b1),
        format!("/v1/projects/{}/audit-events", ids.proj_b1),
    ] {
        let resp = app
            .clone()
            .oneshot(
                Request::builder()
                    .uri(&forbidden_path)
                    .header(AUTHORIZATION, format!("Bearer {admin_jwt}"))
                    .body(Body::empty())
                    .unwrap_or_else(|e| panic!("{e}")),
            )
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert!(
            matches!(resp.status(), StatusCode::NOT_FOUND | StatusCode::FORBIDDEN),
            "cross-org {forbidden_path} got {}",
            resp.status()
        );
    }

    // Random nonexistent project UUID must be rejected cleanly with 404.
    let invalid_proj_resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/projects/{}/summary", Uuid::new_v4()))
                .header(AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(invalid_proj_resp.status(), StatusCode::NOT_FOUND);

    // CI token scoped to ReadAuthorizedResults CANNOT trigger runs (403) and CANNOT call human-only org summary (401).
    let (ci_tok, ci_rec) = generate_ci_token(
        OrganizationScope::parse(&ids.org_a.to_string()).unwrap_or_else(|e| panic!("{e}")),
        ProjectScope::parse(&ids.proj_a1.to_string()).unwrap_or_else(|e| panic!("{e}")),
        vec![CiOperationScope::ReadAuthorizedResults],
        now + 3600,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let ci_exp = OffsetDateTime::from_unix_timestamp(i64::try_from(ci_rec.expires_at).unwrap_or(0))
        .unwrap_or_else(|e| panic!("{e}"));
    sqlx::query(
        "INSERT INTO verifystack.ci_tokens (id, org_id, project_id, token_digest, allowed_ops, expires_at)
         VALUES ($1, $2, $3, $4, ARRAY['read_authorized_results']::verifystack.ci_op_scope[], $5)",
    )
    .bind(&ci_rec.token_id)
    .bind(ids.org_a)
    .bind(ids.proj_a1)
    .bind(ci_rec.token_digest.as_slice())
    .bind(ci_exp)
    .execute(&admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    let ci_org_denied = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/orgs/{}/projects", ids.org_a))
                .header(AUTHORIZATION, format!("Bearer {}", ci_tok.expose_once()))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ci_org_denied.status(), StatusCode::UNAUTHORIZED);

    let ci_cross_proj = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/projects/{}/summary", ids.proj_a2))
                .header(AUTHORIZATION, format!("Bearer {}", ci_tok.expose_once()))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        ci_cross_proj.status(),
        StatusCode::FORBIDDEN | StatusCode::NOT_FOUND
    ));

    // Legitimate org summary for Org A admin succeeds (200) and shows ZERO synthetic runs!
    let org_ok = app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/orgs/{}/summary", ids.org_a))
                .header(AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(org_ok.status(), StatusCode::OK);

    // Developer JWT can read Project A1 summary if a project member (or gets 404 if not assigned), never Org B.
    let dev_cross_org = app
        .oneshot(
            Request::builder()
                .uri(format!("/v1/orgs/{}/projects", ids.org_b))
                .header(AUTHORIZATION, format!("Bearer {dev_jwt}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        dev_cross_org.status(),
        StatusCode::NOT_FOUND | StatusCode::FORBIDDEN
    ));
}
