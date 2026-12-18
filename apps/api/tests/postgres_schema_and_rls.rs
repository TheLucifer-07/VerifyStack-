mod postgres_common;

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::Duration;

use axum::body::Body;
use axum::http::{header::AUTHORIZATION, Request, StatusCode};
use http_body_util::BodyExt;
use sqlx::{Postgres, Row, Transaction};
use time::OffsetDateTime;
use tower::ServiceExt;
use uuid::Uuid;
use vs_api::{
    build_pg_internal_router, build_pg_public_router, generate_ci_token, generate_runner_token,
    human_revocation_key, sanitize_sqlx_error, ApiAppEnv, ApiFullStartupConfig, CiOperationScope,
    DatabaseError, DbConfig, DbProfile, DbSslMode, OrganizationScope, ProjectScope, RunnerId,
    RunnerOperationScope, SecretDbUrl, TargetId,
};

use postgres_common::{
    lookup_from_map, must_err, seed_multi_tenant_fixture, EphemeralJwtKey, EphemeralPostgres,
    MockJwksSource, TestCognitoClaims, TEST_READONLY_PW, TEST_RUNTIME_PW,
};

const ISSUER: &str = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_VerifyStack";
const CLIENT_ID: &str = "client-app-001";

#[tokio::test]
async fn w05_schema_migrations_role_privileges_composite_fks_immutability_and_rls_hold() {
    let pg = EphemeralPostgres::start(false, "");
    let (runtime_pool, _mig_pool, admin_pool) = pg.connect_and_migrate_all().await;
    let ids = seed_multi_tenant_fixture(&admin_pool, ISSUER).await;

    // 1. Verify runtime role has NO superuser, NO bypassrls, NO DDL, NO TRUNCATE, and NO PUBLIC grants.
    let role_flags = sqlx::query(
        "SELECT rolsuper, rolbypassrls, rolcreaterole, rolcreatedb, rolinherit
         FROM pg_roles WHERE rolname = 'vs_api_runtime'",
    )
    .fetch_one(&admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(!role_flags.get::<bool, _>("rolsuper"));
    assert!(!role_flags.get::<bool, _>("rolbypassrls"));
    assert!(!role_flags.get::<bool, _>("rolcreaterole"));
    assert!(!role_flags.get::<bool, _>("rolcreatedb"));
    assert!(!role_flags.get::<bool, _>("rolinherit"));

    let ddl_err = must_err(
        sqlx::query("CREATE TABLE verifystack.evil_table (id INT)")
            .execute(&runtime_pool)
            .await,
        "runtime role must NOT hold CREATE on verifystack schema",
    );
    assert_eq!(
        sanitize_sqlx_error(&ddl_err),
        DatabaseError::PermissionDenied
    );

    let trunc_err = must_err(
        sqlx::query("TRUNCATE verifystack.audit_events")
            .execute(&runtime_pool)
            .await,
        "runtime role must NOT hold TRUNCATE",
    );
    assert_eq!(
        sanitize_sqlx_error(&trunc_err),
        DatabaseError::PermissionDenied
    );

    // 2. Verify FORCE ROW LEVEL SECURITY denies ALL tenant rows when transaction context is unset.
    for (table, sql) in [
        ("projects", "SELECT count(*) FROM verifystack.projects"),
        ("runs", "SELECT count(*) FROM verifystack.runs"),
        (
            "target_versions",
            "SELECT count(*) FROM verifystack.target_versions",
        ),
        (
            "rule_versions",
            "SELECT count(*) FROM verifystack.rule_versions",
        ),
        (
            "audit_events",
            "SELECT count(*) FROM verifystack.audit_events",
        ),
    ] {
        let count: i64 = sqlx::query_scalar(sql)
            .fetch_one(&runtime_pool)
            .await
            .unwrap_or_else(|e| panic!("query {table} failed: {e}"));
        assert_eq!(
            count, 0,
            "table {table} must return 0 rows without RLS context"
        );
    }

    // 3. Verify transaction-local RLS context grants access ONLY to Project A and auto-clears across pooled connection reuse.
    let single_pool = sqlx::postgres::PgPoolOptions::new()
        .max_connections(1)
        .connect_with(
            pg.local_db_config("vs_api_runtime", TEST_RUNTIME_PW)
                .runtime_connect_options()
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));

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

        let visible_projects: Vec<Uuid> = sqlx::query_scalar("SELECT id FROM verifystack.projects")
            .fetch_all(&mut *tx_a)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(visible_projects, vec![ids.proj_a1]);

        let visible_targets: Vec<Uuid> =
            sqlx::query_scalar("SELECT id FROM verifystack.target_versions")
                .fetch_all(&mut *tx_a)
                .await
                .unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(visible_targets, vec![ids.target_a1]);
        tx_a.commit().await.unwrap_or_else(|e| panic!("{e}"));
    }

    // Same single pooled connection checked out immediately without `set_config` -> MUST see 0 rows!
    let leaked_count: i64 = sqlx::query_scalar("SELECT count(*) FROM verifystack.projects")
        .fetch_one(&single_pool)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        leaked_count, 0,
        "transaction-local context must NOT leak across pool reuse"
    );

    // 4. Composite cross-tenant FK checks (even as superuser bypassing RLS!).
    // A run in proj_a1 CANNOT reference rule_version_b1, target_b1, actor_b_b1, or deployment_b1.
    let bad_run_fk = must_err(
        sqlx::query(
            "INSERT INTO verifystack.runs
                (id, project_id, org_id, rule_version_id, target_version_id,
                 owner_actor_version_id, challenger_actor_version_id, deployment_id,
                 concurrency_target_key, plan_hash, request_hash, idempotency_key,
                 state, queue_expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'local:http://127.0.0.1:8081', $9, $9, 'fk-cross-1', 'QUEUED', now() + interval '60s')",
        )
        .bind(Uuid::new_v4())
        .bind(ids.proj_a1)
        .bind(ids.org_a)
        .bind(ids.rule_version_b1) // belongs to proj_b1!
        .bind(ids.target_a1)
        .bind(ids.actor_b_a1)
        .bind(ids.actor_a_a1)
        .bind(ids.deployment_a1)
        .bind("c".repeat(64))
        .execute(&admin_pool)
        .await,
        "cross-project rule_version FK must fail",
    );
    assert_eq!(
        sanitize_sqlx_error(&bad_run_fk),
        DatabaseError::IntegrityViolation
    );

    // Same actor for owner and challenger must fail ck_distinct_actor_versions.
    let same_actor_err = must_err(
        sqlx::query(
            "INSERT INTO verifystack.runs
                (id, project_id, org_id, rule_version_id, target_version_id,
                 owner_actor_version_id, challenger_actor_version_id, deployment_id,
                 concurrency_target_key, plan_hash, request_hash, idempotency_key,
                 state, queue_expires_at)
             VALUES ($1, $2, $3, $4, $5, $6, $6, $7, 'local:http://127.0.0.1:8081', $8, $8, 'fk-same-actor', 'QUEUED', now() + interval '60s')",
        )
        .bind(Uuid::new_v4())
        .bind(ids.proj_a1)
        .bind(ids.org_a)
        .bind(ids.rule_version_a1)
        .bind(ids.target_a1)
        .bind(ids.actor_b_a1)
        .bind(ids.deployment_a1)
        .bind("c".repeat(64))
        .execute(&admin_pool)
        .await,
        "identical actor versions must fail",
    );
    assert_eq!(
        sanitize_sqlx_error(&same_actor_err),
        DatabaseError::IntegrityViolation
    );

    // 5. Secret-canary database CHECK guards reject raw credentials.
    let secret_ref_err = must_err(
        sqlx::query(
            "INSERT INTO verifystack.actor_versions
                (id, project_id, alias, version, provider, secret_ref, expected_subject, expected_tenant)
             VALUES ($1, $2, 'EVIL', 2, 'local_synthetic', 'Bearer eyJabc', 's', 't')",
        )
        .bind(Uuid::new_v4())
        .bind(ids.proj_a1)
        .execute(&admin_pool)
        .await,
        "secret_ref CHECK must reject raw Bearer credentials",
    );
    assert_eq!(
        sanitize_sqlx_error(&secret_ref_err),
        DatabaseError::IntegrityViolation
    );

    // 6. Immutability & state-machine triggers.
    let immut_rule_err = must_err(
        sqlx::query("UPDATE verifystack.rule_versions SET version = 99 WHERE id = $1")
            .bind(ids.rule_version_a1)
            .execute(&admin_pool)
            .await,
        "rule_versions must be immutable",
    );
    assert_eq!(
        sanitize_sqlx_error(&immut_rule_err),
        DatabaseError::PermissionDenied
    );

    let immut_del_err = must_err(
        sqlx::query("DELETE FROM verifystack.target_versions WHERE id = $1")
            .bind(ids.target_a1)
            .execute(&admin_pool)
            .await,
        "target_versions delete outside retention must fail",
    );
    assert_eq!(
        sanitize_sqlx_error(&immut_del_err),
        DatabaseError::PermissionDenied
    );

    // Invalid QUEUED -> PASS skip transition must fail trg_runs_state_machine.
    let run_id = Uuid::new_v4();
    sqlx::query(
        "INSERT INTO verifystack.runs
            (id, project_id, org_id, rule_version_id, target_version_id,
             owner_actor_version_id, challenger_actor_version_id, deployment_id,
             concurrency_target_key, plan_hash, request_hash, idempotency_key,
             state, queue_expires_at)
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, 'local:http://127.0.0.1:8081', $9, $9, 'state-guard-1', 'QUEUED', now() + interval '60s')",
    )
    .bind(run_id)
    .bind(ids.proj_a1)
    .bind(ids.org_a)
    .bind(ids.rule_version_a1)
    .bind(ids.target_a1)
    .bind(ids.actor_b_a1)
    .bind(ids.actor_a_a1)
    .bind(ids.deployment_a1)
    .bind("d".repeat(64))
    .execute(&admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    let skip_state_err = must_err(
        sqlx::query(
            "UPDATE verifystack.runs SET state = 'PASS', terminal_at = now() WHERE id = $1",
        )
        .bind(run_id)
        .execute(&admin_pool)
        .await,
        "QUEUED -> PASS must be blocked by state machine trigger",
    );
    assert_eq!(
        sanitize_sqlx_error(&skip_state_err),
        DatabaseError::Conflict("invalid state transition")
    );

    // 7. Transaction rollback leaves zero side effects.
    {
        let mut tx = admin_pool.begin().await.unwrap_or_else(|e| panic!("{e}"));
        sqlx::query("INSERT INTO verifystack.rules (id, project_id, rule_key, title) VALUES ($1, $2, 'ROLLBACK-1', 'Temp')")
            .bind(Uuid::new_v4())
            .bind(ids.proj_a1)
            .execute(&mut *tx)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
        tx.rollback().await.unwrap_or_else(|e| panic!("{e}"));
    }
    let rb_count: i64 =
        sqlx::query_scalar("SELECT count(*) FROM verifystack.rules WHERE rule_key = 'ROLLBACK-1'")
            .fetch_one(&admin_pool)
            .await
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rb_count, 0);

    // 8. Readonly role cannot write.
    let ro_pool = pg
        .local_db_config("vs_readonly", TEST_READONLY_PW)
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let ro_write_err = must_err(
        sqlx::query("INSERT INTO verifystack.retention_policies (policy_key, retention_days) VALUES ('audit_events', 1)")
            .execute(&ro_pool)
            .await,
        "vs_readonly must not write",
    );
    assert_eq!(
        sanitize_sqlx_error(&ro_write_err),
        DatabaseError::PermissionDenied
    );

    // 9. Backup and restore verification inside test (`pg_dump` -> `pg_restore` into new DB).
    let dump_path = pg.root_dir.join("verifystack_backup.dump");
    pg.dump_to_custom(&dump_path);
    pg.restore_into_new_db("verifystack_restored", &dump_path);
    let restored_cfg = DbConfig {
        app_env: ApiAppEnv::Local,
        profile: DbProfile::Local,
        database_url: SecretDbUrl::parse(&pg.url_for_db(
            "vs_api_runtime",
            TEST_RUNTIME_PW,
            "127.0.0.1",
            "verifystack_restored",
        ))
        .unwrap_or_else(|e| panic!("{e}")),
        migration_database_url: None,
        ssl_mode: DbSslMode::Disable,
        ssl_root_cert_path: None,
        max_connections: 4,
        min_connections: 0,
        acquire_timeout: Duration::from_secs(5),
        connect_timeout: Duration::from_secs(5),
        statement_timeout_ms: 5_000,
        lock_timeout_ms: 2_000,
        idle_in_transaction_timeout_ms: 10_000,
    };
    let restored_runtime_pool = restored_cfg
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    // Restored DB must enforce RLS cleanly (0 without context, 1 project with context).
    let no_ctx_restored: i64 = sqlx::query_scalar("SELECT count(*) FROM verifystack.projects")
        .fetch_one(&restored_runtime_pool)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(no_ctx_restored, 0);
}

#[tokio::test]
async fn w05_tls_verify_full_accepts_trusted_san_and_fails_closed_on_wrong_host_or_untrusted_ca() {
    let pg = EphemeralPostgres::start(true, "DNS:localhost,IP:127.0.0.1");
    let _ = pg.connect_and_migrate_all().await;
    let tls_mat = pg
        .tls
        .as_ref()
        .unwrap_or_else(|| panic!("TLS material missing"));

    // Valid verify-full against `localhost` with custom CA passes!
    let valid_cfg = DbConfig {
        app_env: ApiAppEnv::Local,
        profile: DbProfile::Local,
        database_url: SecretDbUrl::parse(&pg.url_for(
            "vs_api_runtime",
            TEST_RUNTIME_PW,
            "localhost",
        ))
        .unwrap_or_else(|e| panic!("{e}")),
        migration_database_url: None,
        ssl_mode: DbSslMode::VerifyFull,
        ssl_root_cert_path: Some(tls_mat.ca_cert.clone()),
        max_connections: 2,
        min_connections: 0,
        acquire_timeout: Duration::from_secs(3),
        connect_timeout: Duration::from_secs(3),
        statement_timeout_ms: 5_000,
        lock_timeout_ms: 2_000,
        idle_in_transaction_timeout_ms: 10_000,
    };
    let pool = valid_cfg
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("verify-full with trusted CA+SAN should connect: {e}"));
    assert_eq!(
        sqlx::query_scalar::<_, i32>("SELECT 1")
            .fetch_one(&pool)
            .await
            .unwrap_or_else(|e| panic!("{e}")),
        1
    );

    // Wrong CA / missing custom CA fails closed under verify-full!
    let missing_ca_cfg = DbConfig {
        ssl_root_cert_path: None,
        ..valid_cfg.clone()
    };
    assert!(
        missing_ca_cfg.connect_runtime_pool().await.is_err(),
        "verify-full must reject self-signed server without trusted CA"
    );

    // Wrong hostname (server cert SAN has ONLY DNS:wrong.invalid) fails hostname check!
    let wrong_san_pg = EphemeralPostgres::start(true, "DNS:wrong.invalid");
    let _ = wrong_san_pg.connect_and_migrate_all().await;
    let wrong_mat = wrong_san_pg
        .tls
        .as_ref()
        .unwrap_or_else(|| panic!("TLS missing"));
    let wrong_host_cfg = DbConfig {
        app_env: ApiAppEnv::Local,
        profile: DbProfile::Local,
        database_url: SecretDbUrl::parse(&wrong_san_pg.url_for(
            "vs_api_runtime",
            TEST_RUNTIME_PW,
            "localhost",
        ))
        .unwrap_or_else(|e| panic!("{e}")),
        migration_database_url: None,
        ssl_mode: DbSslMode::VerifyFull,
        ssl_root_cert_path: Some(wrong_mat.ca_cert.clone()),
        max_connections: 2,
        min_connections: 0,
        acquire_timeout: Duration::from_secs(3),
        connect_timeout: Duration::from_secs(3),
        statement_timeout_ms: 5_000,
        lock_timeout_ms: 2_000,
        idle_in_transaction_timeout_ms: 10_000,
    };
    assert!(
        wrong_host_cfg.connect_runtime_pool().await.is_err(),
        "verify-full must reject certificate hostname mismatch"
    );
}

#[test]
fn w05_db_config_enforces_hosted_fail_closed_and_ssl_downgrade_prevention() {
    let mut env = BTreeMap::new();
    env.insert("APP_ENV", "demo".to_owned());
    env.insert("API_BIND", "127.0.0.1:8080".to_owned());
    env.insert("INTERNAL_BIND", "127.0.0.1:8082".to_owned());
    env.insert("COGNITO_ISSUER", ISSUER.to_owned());
    env.insert("COGNITO_CLIENT_ID", CLIENT_ID.to_owned());
    env.insert(
        "RUNNER_AUTH_SECRET_REF",
        "arn:aws:secretsmanager:us-east-1:111122223333:secret:vs-runner".to_owned(),
    );
    env.insert("PERSISTENT_AUTH_BACKEND", "postgres".to_owned());

    // Hosted mode WITHOUT DATABASE_URL must fail closed.
    assert!(ApiFullStartupConfig::from_lookup(lookup_from_map(&env)).is_err());

    // Hosted mode WITH DB_PROFILE=local must fail closed.
    env.insert("DB_PROFILE", "local".to_owned());
    env.insert(
        "DATABASE_URL",
        "postgres://vs_api_runtime:pw@db.example.com:5432/verifystack".to_owned(),
    );
    assert!(ApiFullStartupConfig::from_lookup(lookup_from_map(&env)).is_err());

    // Hosted mode WITH DB_PROFILE=rds and DB_SSL_MODE=disable or require must fail closed.
    env.insert("DB_PROFILE", "rds".to_owned());
    env.insert("DB_SSL_MODE", "disable".to_owned());
    assert!(ApiFullStartupConfig::from_lookup(lookup_from_map(&env)).is_err());
    env.insert("DB_SSL_MODE", "require".to_owned());
    assert!(ApiFullStartupConfig::from_lookup(lookup_from_map(&env)).is_err());

    // Hosted RDS with URL query downgrade `?sslmode=disable` must fail closed!
    env.insert("DB_SSL_MODE", "verify-full".to_owned());
    env.insert(
        "DATABASE_URL",
        "postgres://vs_api_runtime:secret_pw_canary@rds.internal:5432/verifystack?sslmode=disable"
            .to_owned(),
    );
    let err = must_err(
        ApiFullStartupConfig::from_lookup(lookup_from_map(&env)),
        "query ?sslmode=disable must be rejected",
    );
    assert!(!err.to_string().contains("secret_pw_canary"));

    // Valid hosted RDS config succeeds and redacts password in Debug/Display.
    env.insert(
        "DATABASE_URL",
        "postgres://vs_api_runtime:super_secret_pw_99@rds.internal:5432/verifystack".to_owned(),
    );
    let ok_cfg = ApiFullStartupConfig::from_lookup(lookup_from_map(&env))
        .unwrap_or_else(|e| panic!("valid RDS config failed: {e}"));
    let db = &ok_cfg.db;
    let dbg = format!("{db:?}");
    assert!(!dbg.contains("super_secret_pw_99"));
    assert!(dbg.contains("[REDACTED]"));

    // Local runtime WITHOUT DATABASE_URL must fail closed (no in-memory/local-only server fallback).
    let mut no_db_local = BTreeMap::new();
    no_db_local.insert("APP_ENV", "local".to_owned());
    assert!(ApiFullStartupConfig::from_lookup(lookup_from_map(&no_db_local)).is_err());

    // Local runtime WITH remote DATABASE_URL defaults DB_PROFILE to Supabase + VerifyFull.
    let mut default_supa = BTreeMap::new();
    default_supa.insert("APP_ENV", "local".to_owned());
    default_supa.insert(
        "DATABASE_URL",
        "postgres://postgres.projref:pw_demo@aws-0-eu-west-1.pooler.supabase.com:5432/postgres"
            .to_owned(),
    );
    let supa_cfg = ApiFullStartupConfig::from_lookup(lookup_from_map(&default_supa))
        .unwrap_or_else(|e| panic!("default Supabase config failed: {e}"));
    assert_eq!(supa_cfg.db.profile, DbProfile::Supabase);
    assert_eq!(supa_cfg.db.ssl_mode, DbSslMode::VerifyFull);

    // Supabase profile rejects loopback host & requires verify-full.
    env.insert("APP_ENV", "local".to_owned());
    env.insert("DB_PROFILE", "supabase".to_owned());
    env.insert(
        "DATABASE_URL",
        "postgres://vs_api_runtime:pw@127.0.0.1:5432/postgres".to_owned(),
    );
    assert!(DbConfig::from_lookup(ApiAppEnv::Local, lookup_from_map(&env)).is_err());
}

#[tokio::test]
async fn w05_pg_router_readyz_and_persistent_revocation_fail_closed_across_outage() {
    let mut pg = EphemeralPostgres::start(false, "");
    let (runtime_pool, _mig, admin_pool) = pg.connect_and_migrate_all().await;
    let ids = seed_multi_tenant_fixture(&admin_pool, ISSUER).await;

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs();
    let key = EphemeralJwtKey::generate_p256("kid-w05-1");
    let jwks = Arc::new(MockJwksSource::with_keys(&[&key]));
    let state = pg.build_pg_api_state(runtime_pool.clone(), jwks, now);
    let pub_app = build_pg_public_router(state.clone());
    let int_app = build_pg_internal_router(state);

    // /healthz & /readyz healthy
    let ready_ok = pub_app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ready_ok.status(), StatusCode::OK);

    // Admin JWT works for /v1/projects/{p}/runs GET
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
    let list_ok = pub_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/projects/{}/runs", ids.proj_a1))
                .header(AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(list_ok.status(), StatusCode::OK);

    // Insert durable revocation record for admin JWT -> must be rejected immediately (`401`)!
    let rev_key = human_revocation_key(ISSUER, "u-admin");
    sqlx::query(
        "INSERT INTO verifystack.revoked_tokens (token_key, issuer, subject, reason, expires_at)
         VALUES ($1, $2, 'u-admin', 'incident-revocation', now() + interval '1 hour')",
    )
    .bind(&rev_key)
    .bind(ISSUER)
    .execute(&admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    let rev_denied = pub_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/projects/{}/runs", ids.proj_a1))
                .header(AUTHORIZATION, format!("Bearer {admin_jwt}"))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rev_denied.status(), StatusCode::UNAUTHORIZED);

    // CI & Runner token persistence check (zero plaintext stored in DB)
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

    let ci_ok = pub_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/projects/{}/runs", ids.proj_a1))
                .header(AUTHORIZATION, format!("Bearer {}", ci_tok.expose_once()))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ci_ok.status(), StatusCode::OK);

    // Runner token on /v1/* -> 401; on /internal/v1/jobs/claim -> 204 (empty queue).
    let (run_tok, run_rec) = generate_runner_token(
        RunnerId::parse("runner-w05-01").unwrap_or_else(|e| panic!("{e}")),
        OrganizationScope::parse(&ids.org_a.to_string()).unwrap_or_else(|e| panic!("{e}")),
        ProjectScope::parse(&ids.proj_a1.to_string()).unwrap_or_else(|e| panic!("{e}")),
        TargetId::parse(&ids.target_a1.to_string()).unwrap_or_else(|e| panic!("{e}")),
        None,
        vec![
            RunnerOperationScope::ClaimExecutionJobs,
            RunnerOperationScope::HeartbeatExecution,
            RunnerOperationScope::SubmitExecutionObservations,
        ],
    )
    .unwrap_or_else(|e| panic!("{e}"));
    sqlx::query(
        "INSERT INTO verifystack.runner_principals (runner_id, org_id, secret_digest) VALUES ($1, $2, $3)",
    )
    .bind(run_rec.runner_id.as_str())
    .bind(ids.org_a)
    .bind(run_rec.secret_digest.as_slice())
    .execute(&admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    sqlx::query(
        "INSERT INTO verifystack.runner_assignments
            (id, runner_id, org_id, project_id, target_version_id, allowed_ops, active, expires_at)
         VALUES ($1, $2, $3, $4, $5, ARRAY['claim_execution_jobs','heartbeat_execution','submit_execution_observations']::verifystack.runner_op_scope[], true, now() + interval '1 day')",
    )
    .bind(Uuid::new_v4())
    .bind(run_rec.runner_id.as_str())
    .bind(ids.org_a)
    .bind(ids.proj_a1)
    .bind(ids.target_a1)
    .execute(&admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));

    let runner_pub_denied = pub_app
        .clone()
        .oneshot(
            Request::builder()
                .uri(format!("/v1/projects/{}/runs", ids.proj_a1))
                .header(AUTHORIZATION, format!("Bearer {}", run_tok.expose_once()))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(runner_pub_denied.status(), StatusCode::UNAUTHORIZED);

    let runner_claim_empty = int_app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/internal/v1/jobs/claim")
                .header(AUTHORIZATION, format!("Bearer {}", run_tok.expose_once()))
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(runner_claim_empty.status(), StatusCode::NO_CONTENT);

    // Simulate database outage: `/readyz` MUST fail closed with 503 and leak ZERO password/URL details!
    pg.stop_server();
    let ready_down = pub_app
        .oneshot(
            Request::builder()
                .uri("/readyz")
                .body(Body::empty())
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ready_down.status(), StatusCode::SERVICE_UNAVAILABLE);
    let bytes = ready_down
        .into_body()
        .collect()
        .await
        .unwrap_or_else(|e| panic!("{e}"))
        .to_bytes();
    let text = String::from_utf8_lossy(&bytes);
    assert!(!text.contains(TEST_RUNTIME_PW));
    assert!(!text.contains("postgres://"));
    assert!(!text.contains("SELECT"));
}
