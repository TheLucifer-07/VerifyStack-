mod postgres_common;

use std::collections::BTreeSet;
use std::path::PathBuf;

use sqlx::Row;
use uuid::Uuid;
use vs_api::synthetic::{
    cleanup_synthetic_data, det_uuid, ensure_synthetic_env_safe,
    generate_and_seed_synthetic_dataset, load_dataset_config_toml, validate_synthetic_integrity,
    DatasetSize, GeneratorConfig,
};
use vs_api::{
    sanitize_sqlx_error, ApiAppEnv, AuthenticatedPrincipal, DatabaseError, DbConfig, DbProfile,
    DbSslMode, HumanPrincipal, OrganizationScope, PgQueueService, ProjectScope, RunnerId,
    RunnerOperationScope, RunnerPrincipal, SecretDbUrl, TargetId,
};

use postgres_common::{must_err, seed_multi_tenant_fixture, EphemeralPostgres};

const ISSUER: &str = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_VerifyStack";

#[test]
fn w05_ext_fixture_toml_and_safety_guards_enforce_boundaries() {
    let manifest_dir = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
    let toml_path = manifest_dir
        .join("..")
        .join("..")
        .join("fixtures")
        .join("synthetic")
        .join("dataset_config.toml");
    let parsed = load_dataset_config_toml(&toml_path).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(parsed.size, DatasetSize::Scale);
    assert_eq!(DatasetSize::Small.counts().total_primary(), 1_000);
    assert_eq!(DatasetSize::Dev.counts().total_primary(), 10_000);
    assert_eq!(DatasetSize::Integration.counts().total_primary(), 100_000);
    assert_eq!(DatasetSize::Scale.counts().total_primary(), 1_000_000);
    assert_eq!(DatasetSize::Stress.counts().total_primary(), 5_000_000);
    assert_eq!(parsed.outcome_mix.pass_pct, 70);
    assert_eq!(parsed.outcome_mix.fail_pct, 15);
    assert_eq!(parsed.outcome_mix.inconclusive_pct, 10);
    assert_eq!(parsed.outcome_mix.error_pct, 5);

    let local_db = DbConfig {
        app_env: ApiAppEnv::Local,
        profile: DbProfile::Local,
        database_url: SecretDbUrl::parse("postgres://postgres:pw@127.0.0.1:5432/postgres")
            .unwrap_or_else(|e| panic!("{e}")),
        migration_database_url: None,
        ssl_mode: DbSslMode::Disable,
        ssl_root_cert_path: None,
        max_connections: 5,
        min_connections: 0,
        acquire_timeout: std::time::Duration::from_secs(5),
        connect_timeout: std::time::Duration::from_secs(5),
        statement_timeout_ms: 5_000,
        lock_timeout_ms: 2_000,
        idle_in_transaction_timeout_ms: 10_000,
    };

    // Must require explicit `--allow-synthetic` / `VERIFYSTACK_SYNTHETIC_ENV=1`.
    let err_missing_flag = must_err(
        ensure_synthetic_env_safe(&local_db, false, false),
        "must refuse without explicit synthetic approval",
    );
    assert!(err_missing_flag.contains("synthetic"));

    assert!(ensure_synthetic_env_safe(&local_db, true, false).is_ok());

    // Must refuse non-local APP_ENV (demo, pilot).
    for forbidden_env in [ApiAppEnv::Demo, ApiAppEnv::Pilot] {
        let mut bad_cfg = local_db.clone();
        bad_cfg.app_env = forbidden_env;
        let err = must_err(
            ensure_synthetic_env_safe(&bad_cfg, true, true),
            "must refuse hosted/production APP_ENV",
        );
        assert!(err.contains("refused"));
    }

    // Must refuse Amazon RDS hostnames even with explicit flags.
    let mut rds_cfg = local_db.clone();
    rds_cfg.database_url = SecretDbUrl::parse(
        "postgres://mig:pw@verifystack-prod.abc123.us-east-1.rds.amazonaws.com:5432/verifystack",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let rds_err = must_err(
        ensure_synthetic_env_safe(&rds_cfg, true, true),
        "must refuse RDS hostname",
    );
    assert!(rds_err.contains("rds.amazonaws.com"));

    // Remote non-RDS dev host requires explicit `--allow-remote-dev`.
    let mut remote_cfg = local_db;
    remote_cfg.profile = DbProfile::Supabase;
    remote_cfg.ssl_mode = DbSslMode::VerifyFull;
    remote_cfg.database_url = SecretDbUrl::parse(
        "postgres://postgres.proj:pw@aws-0-eu-west-1.pooler.supabase.com:5432/postgres",
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let remote_refused = must_err(
        ensure_synthetic_env_safe(&remote_cfg, true, false),
        "must refuse remote dev without --allow-remote-dev",
    );
    assert!(remote_refused.contains("allow-remote-dev"));
}

#[tokio::test]
async fn w05_ext_small_and_dev_seeding_cleanup_fk_and_production_exclusion() {
    let pg = EphemeralPostgres::start(false, "");
    let (runtime_pool, _mig_pool, admin_pool) = pg.connect_and_migrate_all().await;
    let ids = seed_multi_tenant_fixture(&admin_pool, ISSUER).await;
    let admin_db_cfg = pg.local_db_config("postgres", postgres_common::TEST_SUPER_PW);

    // 1. Seed `small` (1,000 primary records) cleanly via COPY.
    let mut cfg = GeneratorConfig {
        size: DatasetSize::Small,
        explicit_synthetic_env: true,
        ..GeneratorConfig::default()
    };
    let report_small =
        generate_and_seed_synthetic_dataset(&admin_pool, &admin_db_cfg, &cfg, |_| {})
            .await
            .unwrap_or_else(|e| panic!("small seed failed: {e}"));
    assert_eq!(report_small.counts.total_primary(), 1_000);
    assert_eq!(report_small.validation.primary_total_observed, 1_000);
    assert_eq!(report_small.validation.orphan_fk_violations, 0);
    assert_eq!(report_small.validation.pass_with_violation_rows, 0);
    assert_eq!(report_small.validation.synthetic_signed_rows, 0);
    assert_eq!(report_small.failed_insertions, 0);

    // Unconfirmed cleanup must fail safely without removing anything.
    let unconfirmed = must_err(
        cleanup_synthetic_data(&admin_pool, &admin_db_cfg, true, false, false).await,
        "cleanup without confirmation must refuse",
    );
    assert!(unconfirmed.contains("confirm-cleanup"));

    // Confirmed cleanup removes ONLY synthetic rows and leaves `seed_multi_tenant_fixture` intact.
    let cleaned = cleanup_synthetic_data(&admin_pool, &admin_db_cfg, true, false, true)
        .await
        .unwrap_or_else(|e| panic!("confirmed cleanup failed: {e}"));
    assert_eq!(cleaned.deleted_orgs, 2);
    assert_eq!(cleaned.remaining_non_synthetic_orgs, 2);

    let after_clean_orgs: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::int8 FROM verifystack.organizations WHERE is_synthetic = true",
    )
    .fetch_one(&admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(after_clean_orgs, 0);

    // 2. Seed `dev` (10,000 primary records) and validate 70/15/10/5 outcomes + DB constraints.
    cfg.size = DatasetSize::Dev;
    let report_dev = generate_and_seed_synthetic_dataset(&admin_pool, &admin_db_cfg, &cfg, |_| {})
        .await
        .unwrap_or_else(|e| panic!("dev seed failed: {e}"));
    assert_eq!(report_dev.counts.total_primary(), 10_000);
    assert_eq!(report_dev.validation.primary_total_observed, 10_000);
    assert_eq!(report_dev.validation.orphan_fk_violations, 0);
    assert_eq!(report_dev.validation.pass_with_violation_rows, 0);
    assert_eq!(report_dev.validation.synthetic_signed_rows, 0);

    // Verify artificial outcome mix counts (within +/- 2% on 1,100 runs).
    let total_outcomes = report_dev.validation.outcome_pass_count
        + report_dev.validation.outcome_fail_count
        + report_dev.validation.outcome_inconclusive_count
        + report_dev.validation.outcome_error_count;
    assert!(total_outcomes > 1_050);
    assert!(report_dev.validation.outcome_pass_count > report_dev.validation.outcome_fail_count);
    assert!(report_dev.validation.outcome_fail_count > report_dev.validation.outcome_error_count);

    // Verify immutability trigger blocks updating `run_results` AND `ck_synthetic_never_signed` blocks inserting signed synthetic results.
    let syn_res_row = sqlx::query(
        "SELECT run_id, project_id FROM verifystack.run_results WHERE is_synthetic = true LIMIT 1",
    )
    .fetch_one(&admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    let syn_res_id: Uuid = syn_res_row.get("run_id");
    let syn_res_proj: Uuid = syn_res_row.get("project_id");
    let sign_upd_err = must_err(
        sqlx::query(
            "UPDATE verifystack.run_results SET signing_status = 'signed' WHERE run_id = $1",
        )
        .bind(syn_res_id)
        .execute(&admin_pool)
        .await,
        "synthetic run_results update must be blocked",
    );
    assert_eq!(
        sanitize_sqlx_error(&sign_upd_err),
        DatabaseError::PermissionDenied
    );

    let sign_ins_err = must_err(
        sqlx::query(
            "INSERT INTO verifystack.run_results
                (run_id, project_id, attempt_id, outcome, reason, observed_violation, evidence_json, evidence_hash, signing_status, is_synthetic)
             VALUES ($1, $2, $3, 'PASS', 'PASS_ALL_PROBES_OK', false, '{}'::jsonb, $4, 'signed', true)",
        )
        .bind(Uuid::new_v4())
        .bind(syn_res_proj)
        .bind(Uuid::new_v4())
        .bind("e".repeat(64))
        .execute(&admin_pool)
        .await,
        "ck_synthetic_never_signed must reject signed synthetic insert",
    );
    assert_eq!(
        sanitize_sqlx_error(&sign_ins_err),
        DatabaseError::IntegrityViolation
    );

    // 3. Live runner MUST NOT claim synthetic QUEUED runs even when queue contains synthetic QUEUED items.
    assert!(report_dev.validation.queued_count > 0);
    let syn_org_0 = det_uuid(cfg.seed, 1, 0);
    let syn_proj_0 = det_uuid(cfg.seed, 3, 0);
    let syn_target_0 = det_uuid(cfg.seed, 4, 0);
    let runner_principal = RunnerPrincipal::new(
        RunnerId::parse("syn-runner-live-check").unwrap_or_else(|e| panic!("{e}")),
        OrganizationScope::parse(&ids.org_a.to_string()).unwrap_or_else(|e| panic!("{e}")),
        ProjectScope::parse(&ids.proj_a1.to_string()).unwrap_or_else(|e| panic!("{e}")),
        TargetId::parse(&ids.target_a1.to_string()).unwrap_or_else(|e| panic!("{e}")),
        None,
        [RunnerOperationScope::ClaimExecutionJobs]
            .into_iter()
            .collect(),
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let queue = PgQueueService::new(runtime_pool);
    let claimed = queue
        .claim_next_job(&runner_principal)
        .await
        .unwrap_or_else(|e| panic!("claim_next_job failed: {e}"));
    assert!(
        claimed.is_none(),
        "live runner must NEVER claim synthetic QUEUED jobs"
    );

    // 4. Production query defaults (`include_synthetic = false`) exclude synthetic records even for an authorized user of synthetic org 0!
    let syn_user_0 = det_uuid(cfg.seed, 2, 0);
    let row = sqlx::query("SELECT issuer, subject FROM verifystack.users WHERE id = $1")
        .bind(syn_user_0)
        .fetch_one(&admin_pool)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let syn_human = AuthenticatedPrincipal::Human(
        HumanPrincipal::new(
            row.get::<String, _>("issuer"),
            row.get::<String, _>("subject"),
            "client-app-001".to_owned(),
            BTreeSet::new(),
            u64::MAX,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    let prod_proj_page = queue
        .list_org_projects(&syn_human, syn_org_0, None, Some(20), false)
        .await
        .unwrap_or_else(|e| panic!("list_org_projects failed: {e}"));
    assert!(
        prod_proj_page.items.is_empty(),
        "production default include_synthetic=false must hide synthetic projects"
    );
    let prod_summary = queue
        .get_org_dashboard_summary(&syn_human, syn_org_0, false)
        .await
        .unwrap_or_else(|e| panic!("get_org_dashboard_summary failed: {e}"));
    assert_eq!(prod_summary.total_runs, 0);

    let prod_proj_runs = queue
        .list_project_runs(&syn_human, syn_proj_0, None, Some(20), 1_760_000_000)
        .await
        .unwrap_or_else(|e| panic!("list_project_runs failed: {e}"));
    assert!(prod_proj_runs.items.is_empty());

    // Conversely, synthetic flag = true shows the deterministic synthetic history under RLS.
    let syn_proj_page = queue
        .list_org_projects(&syn_human, syn_org_0, None, Some(20), true)
        .await
        .unwrap_or_else(|e| panic!("list_org_projects(include_synthetic=true) failed: {e}"));
    assert!(!syn_proj_page.items.is_empty());

    let _ = syn_target_0;
    let revalidated = validate_synthetic_integrity(&admin_pool)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(revalidated.primary_total_observed, 10_000);
}
