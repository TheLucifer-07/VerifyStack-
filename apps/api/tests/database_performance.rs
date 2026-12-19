mod postgres_common;

use std::collections::BTreeSet;
use std::sync::Arc;
use std::time::Instant;

use sqlx::Row;
use vs_api::synthetic::{
    det_uuid, generate_and_seed_synthetic_dataset, validate_synthetic_integrity, DatasetSize,
    GeneratorConfig,
};
use vs_api::{
    sweep_expired_runs, AuthenticatedPrincipal, HumanPrincipal, OrganizationScope, PgQueueService,
    ProjectScope, RunnerId, RunnerOperationScope, RunnerPrincipal, TargetId,
};

use postgres_common::{seed_multi_tenant_fixture, EphemeralPostgres, TEST_RUNTIME_PW};

const ISSUER: &str = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_VerifyStack";

#[tokio::test]
async fn w05_ext_concurrent_rls_queries_backup_restore_and_stale_lease_recovery() {
    let mut pg = EphemeralPostgres::start(false, "");
    let (_runtime_pool, _mig_pool, admin_pool) = pg.connect_and_migrate_all().await;
    let ids = seed_multi_tenant_fixture(&admin_pool, ISSUER).await;
    let admin_db_cfg = pg.local_db_config("postgres", postgres_common::TEST_SUPER_PW);

    // Seed 10,000 synthetic records (`dev` scale).
    let cfg = GeneratorConfig {
        size: DatasetSize::Dev,
        explicit_synthetic_env: true,
        ..GeneratorConfig::default()
    };
    let report = generate_and_seed_synthetic_dataset(&admin_pool, &admin_db_cfg, &cfg, |_| {})
        .await
        .unwrap_or_else(|e| panic!("dev seed failed: {e}"));
    assert_eq!(report.validation.primary_total_observed, 10_000);

    // Build human principal for synthetic org 0 & run 10 concurrent RLS queries under restricted `vs_api_runtime`.
    let syn_org_0 = det_uuid(cfg.seed, 1, 0);
    let syn_proj_0 = det_uuid(cfg.seed, 3, 0);
    let syn_run_0 = det_uuid(cfg.seed, 9, 0);
    let syn_user_0 = det_uuid(cfg.seed, 2, 0);

    let user_row = sqlx::query("SELECT issuer, subject FROM verifystack.users WHERE id = $1")
        .bind(syn_user_0)
        .fetch_one(&admin_pool)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let principal = AuthenticatedPrincipal::Human(
        HumanPrincipal::new(
            user_row.get::<String, _>("issuer"),
            user_row.get::<String, _>("subject"),
            "client-app-001".to_owned(),
            BTreeSet::new(),
            u64::MAX,
        )
        .unwrap_or_else(|e| panic!("{e}")),
    );
    let runner = RunnerPrincipal::new(
        RunnerId::parse("perf-runner-01").unwrap_or_else(|e| panic!("{e}")),
        OrganizationScope::parse(&ids.org_a.to_string()).unwrap_or_else(|e| panic!("{e}")),
        ProjectScope::parse(&ids.proj_a1.to_string()).unwrap_or_else(|e| panic!("{e}")),
        TargetId::parse(&ids.target_a1.to_string()).unwrap_or_else(|e| panic!("{e}")),
        None,
        [RunnerOperationScope::ClaimExecutionJobs]
            .into_iter()
            .collect(),
    )
    .unwrap_or_else(|e| panic!("{e}"));

    let runtime_pool = pg
        .local_db_config("vs_api_runtime", TEST_RUNTIME_PW)
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let queue = Arc::new(PgQueueService::new(runtime_pool));

    let t0 = Instant::now();
    let mut handles = Vec::new();
    for _ in 0..10 {
        let q = queue.clone();
        let p = principal.clone();
        let r = runner.clone();
        handles.push(tokio::spawn(async move {
            let _ = q
                .list_org_projects(&p, syn_org_0, None, Some(20), true)
                .await
                .map_err(|e| e.to_string())?;
            let _ = q
                .list_project_runs_filtered(
                    &p,
                    syn_proj_0,
                    Some("PASS"),
                    None,
                    Some(20),
                    true,
                    1_760_000_000,
                )
                .await
                .map_err(|e| e.to_string())?;
            let _ = q
                .get_run_detail(&p, syn_run_0, 1_760_000_000)
                .await
                .map_err(|e| e.to_string())?;
            let _ = q
                .get_run_evidence(&p, syn_run_0, true, 1_760_000_000)
                .await
                .map_err(|e| e.to_string())?;
            let _ = q
                .get_org_dashboard_summary(&p, syn_org_0, true)
                .await
                .map_err(|e| e.to_string())?;
            let claimed = q.claim_next_job(&r).await.map_err(|e| e.to_string())?;
            if claimed.is_some() {
                return Err("synthetic job claimed unexpectedly".to_owned());
            }
            Ok::<(), String>(())
        }));
    }
    for h in handles {
        h.await
            .unwrap_or_else(|e| panic!("join failed: {e}"))
            .unwrap_or_else(|e| panic!("concurrent RLS task failed: {e}"));
    }
    let elapsed_ms = t0.elapsed().as_secs_f64() * 1000.0;
    assert!(
        elapsed_ms < 5_000.0,
        "dev concurrent queries took {elapsed_ms}ms"
    );

    // Verify stale-lease / queued-expiry sweeper transitions interrupted synthetic runs safely (NEVER PASS).
    let scheduler_pool = pg
        .local_db_config("vs_scheduler", postgres_common::TEST_SCHEDULER_PW)
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let _swept = sweep_expired_runs(&scheduler_pool, 200)
        .await
        .unwrap_or_else(|e| panic!("sweep_expired_runs failed: {e}"));
    let bad_pass: i64 = sqlx::query_scalar(
        "SELECT COUNT(*)::int8 FROM verifystack.runs WHERE state = 'PASS' AND terminal_at IS NULL",
    )
    .fetch_one(&admin_pool)
    .await
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(bad_pass, 0);

    // Backup (`pg_dump`) before server restart & verify full persistence + restore integrity.
    let dump_path = pg.root_dir.join("w05_ext_backup.dump");
    pg.dump_to_custom(&dump_path);

    drop(queue);
    drop(scheduler_pool);
    drop(admin_pool);

    // Simulate PostgreSQL stop & restart (persistent data dir).
    pg.stop_server();
    pg.start_server();

    let reopened_admin = admin_db_cfg
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("reconnect after restart failed: {e}"));
    let post_restart = validate_synthetic_integrity(&reopened_admin)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(post_restart.primary_total_observed, 10_000);
    assert_eq!(post_restart.orphan_fk_violations, 0);

    // Restore backup into a brand-new database and validate FK + synthetic + RLS integrity.
    let restored_db = "verifystack_restored";
    pg.restore_into_new_db(restored_db, &dump_path);
    let mut restored_admin_cfg = admin_db_cfg;
    restored_admin_cfg.database_url = vs_api::SecretDbUrl::parse(&pg.url_for_db(
        "postgres",
        postgres_common::TEST_SUPER_PW,
        "127.0.0.1",
        restored_db,
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let restored_admin_pool = restored_admin_cfg
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("connect restored admin failed: {e}"));
    sqlx::query("ANALYZE;")
        .execute(&restored_admin_pool)
        .await
        .unwrap_or_else(|e| panic!("ANALYZE restored DB failed: {e}"));
    let post_restore = validate_synthetic_integrity(&restored_admin_pool)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(post_restore.primary_total_observed, 10_000);
    assert_eq!(post_restore.orphan_fk_violations, 0);

    // Verify restored DB runtime role still enforces RLS (`0` rows without context).
    let mut restored_rt_cfg = pg.local_db_config("vs_api_runtime", TEST_RUNTIME_PW);
    restored_rt_cfg.database_url = vs_api::SecretDbUrl::parse(&pg.url_for_db(
        "vs_api_runtime",
        TEST_RUNTIME_PW,
        "127.0.0.1",
        restored_db,
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let restored_rt_pool = restored_rt_cfg
        .connect_runtime_pool()
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let rls_zero: i64 = sqlx::query_scalar("SELECT COUNT(*)::int8 FROM verifystack.runs")
        .fetch_one(&restored_rt_pool)
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(rls_zero, 0, "restored DB must enforce RLS cleanly");
}
