//! Multi-client PostgreSQL benchmark & EXPLAIN (ANALYZE, BUFFERS) suite under RLS (`W05.EXT`).
//! Connects strictly via the restricted application runtime credential (`DATABASE_URL` / `vs_api_runtime`).

use std::collections::BTreeSet;
use std::process::ExitCode;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use clap::Parser;
use serde::Serialize;
use sqlx::{PgPool, Row};
use tokio::sync::Mutex;
use uuid::Uuid;

use vs_api::synthetic::{det_uuid, ensure_synthetic_env_safe, measure_storage_sizes, DEFAULT_SEED};
use vs_api::{
    ApiAppEnv, AuthenticatedPrincipal, DbConfig, HumanPrincipal, OrganizationScope, PgQueueService,
    PgTxContext, PgTxScope, ProjectScope, RunnerId, RunnerOperationScope, RunnerPrincipal,
    TargetId,
};

#[derive(Debug, Parser)]
#[command(
    name = "benchmark_database",
    about = "Run concurrent RLS-enforced database benchmarks and EXPLAIN (ANALYZE, BUFFERS)"
)]
struct Args {
    /// Deterministic PRNG seed matching the seeded synthetic dataset
    #[arg(long, default_value_t = DEFAULT_SEED)]
    seed: u64,

    /// Concurrency levels to benchmark (comma-separated, e.g. 10,50,100)
    #[arg(long, default_value = "10,50,100")]
    concurrency: String,

    /// Iterations per concurrent client for each query scenario
    #[arg(long, default_value_t = 10)]
    iterations: usize,

    /// Number of seeded synthetic projects (default 1000 at 1M scale)
    #[arg(long, default_value_t = 1000)]
    projects: usize,

    /// Number of seeded synthetic orgs (default 100 at 1M scale)
    #[arg(long, default_value_t = 100)]
    orgs: usize,

    /// Number of seeded synthetic runs (default 120000 at 1M scale)
    #[arg(long, default_value_t = 120_000)]
    runs: usize,

    /// Require explicit synthetic environment approval
    #[arg(long)]
    allow_synthetic: bool,

    /// Permit non-production remote dev DB host
    #[arg(long)]
    allow_remote_dev: bool,

    /// Print EXPLAIN (ANALYZE, BUFFERS) plans for representative queries
    #[arg(long)]
    explain: bool,
}

#[derive(Debug, Serialize)]
struct LatencyStats {
    scenario: String,
    concurrency: usize,
    total_ops: usize,
    failures: u64,
    duration_ms: f64,
    qps: f64,
    p50_ms: f64,
    p95_ms: f64,
    p99_ms: f64,
    max_ms: f64,
}

#[derive(Debug, Serialize)]
struct ExplainResult {
    name: String,
    plan_lines: Vec<String>,
}

#[derive(Debug, Serialize)]
struct BenchmarkOutput {
    db_size_bytes: i64,
    table_size_bytes: i64,
    index_size_bytes: i64,
    pool_max_connections: u32,
    scenarios: Vec<LatencyStats>,
    explains: Vec<ExplainResult>,
}

#[tokio::main]
async fn main() -> ExitCode {
    match run().await {
        Ok(()) => ExitCode::SUCCESS,
        Err(err) => {
            eprintln!("benchmark_database error: {err}");
            ExitCode::from(1)
        }
    }
}

async fn run() -> Result<(), String> {
    let args = Args::parse();
    let env_syn = std::env::var("VERIFYSTACK_SYNTHETIC_ENV")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));
    let allow_synthetic = args.allow_synthetic || env_syn;

    let raw_app_env = std::env::var("APP_ENV").unwrap_or_else(|_| "local".to_owned());
    let app_env = ApiAppEnv::parse(&raw_app_env).map_err(|e| e.to_string())?;
    let mut db_cfg =
        DbConfig::from_lookup(app_env, |k| std::env::var(k)).map_err(|e| e.to_string())?;
    ensure_synthetic_env_safe(&db_cfg, allow_synthetic, args.allow_remote_dev)?;
    // Allow sufficient pool capacity to evaluate high client concurrency cleanly.
    db_cfg.max_connections = db_cfg.max_connections.max(64);

    let pool = db_cfg
        .connect_runtime_pool()
        .await
        .map_err(|e| format!("runtime pool connect failed: {e}"))?;

    let levels: Vec<usize> = args
        .concurrency
        .split(',')
        .map(|s| s.trim().parse::<usize>())
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| format!("invalid --concurrency: {e}"))?;

    // Resolve an active synthetic admin user/org/project tuple from seeded DB via RLS auth_lookup or seed index 0
    // (User 0, Org 0, Project 0 are guaranteed active in generator!).
    let seed = args.seed;
    let org_0 = det_uuid(seed, 1, 0);
    let user_0 = det_uuid(seed, 2, 0);
    let proj_0 = det_uuid(seed, 3, 0);
    let run_0 = det_uuid(seed, 9, 0);

    let issuer = "https://cognito-idp.us-east-1.amazonaws.com/us-east-1_SynStub";
    let mut scopes = BTreeSet::new();
    scopes.insert("verifystack:read".to_owned());
    let principal = AuthenticatedPrincipal::Human(
        HumanPrincipal::new(
            issuer.to_owned(),
            "syn-user-000000".to_owned(),
            "syn-client-01".to_owned(),
            scopes,
            9_999_999_999,
        )
        .map_err(|e| format!("human principal build failed: {e}"))?,
    );
    let mut runner_ops = BTreeSet::new();
    runner_ops.insert(RunnerOperationScope::ClaimExecutionJobs);
    let tgt_0 = det_uuid(seed, 4, 0);
    let runner_principal = RunnerPrincipal::new(
        RunnerId::parse("syn-runner-disabled-01").map_err(|e| e.to_string())?,
        OrganizationScope::parse(&org_0.to_string()).map_err(|e| e.to_string())?,
        ProjectScope::parse(&proj_0.to_string()).map_err(|e| e.to_string())?,
        TargetId::parse(&tgt_0.to_string()).map_err(|e| e.to_string())?,
        None,
        runner_ops,
    )
    .map_err(|e| format!("runner principal build failed: {e}"))?;
    let queue = Arc::new(PgQueueService::new(pool.clone()));

    let mut scenarios = Vec::new();
    for &conc in &levels {
        scenarios.push({
            let q = queue.clone();
            let p = principal.clone();
            run_scenario(
                "project_retrieval_org_read",
                conc,
                args.iterations,
                move || {
                    let q = q.clone();
                    let p = p.clone();
                    async move {
                        q.list_org_projects(&p, org_0, None, Some(20), true)
                            .await
                            .map(|_| ())
                            .map_err(|e| e.to_string())
                    }
                },
            )
            .await
        });

        scenarios.push({
            let q = queue.clone();
            let p = principal.clone();
            run_scenario(
                "paginated_run_history_state_filter",
                conc,
                args.iterations,
                move || {
                    let q = q.clone();
                    let p = p.clone();
                    async move {
                        q.list_project_runs_filtered(
                            &p,
                            proj_0,
                            Some("PASS"),
                            None,
                            Some(25),
                            true,
                            1_760_000_000,
                        )
                        .await
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                    }
                },
            )
            .await
        });

        scenarios.push({
            let q = queue.clone();
            let p = principal.clone();
            run_scenario("individual_run_detail", conc, args.iterations, move || {
                let q = q.clone();
                let p = p.clone();
                async move {
                    q.get_run_detail(&p, run_0, 1_760_000_000)
                        .await
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                }
            })
            .await
        });

        scenarios.push({
            let q = queue.clone();
            let p = principal.clone();
            run_scenario("evidence_retrieval", conc, args.iterations, move || {
                let q = q.clone();
                let p = p.clone();
                async move {
                    q.get_run_evidence(&p, run_0, true, 1_760_000_000)
                        .await
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                }
            })
            .await
        });

        scenarios.push({
            let q = queue.clone();
            let p = principal.clone();
            run_scenario("dashboard_summary_org", conc, args.iterations, move || {
                let q = q.clone();
                let p = p.clone();
                async move {
                    q.get_org_dashboard_summary(&p, org_0, true)
                        .await
                        .map(|_| ())
                        .map_err(|e| e.to_string())
                }
            })
            .await
        });

        // Concurrent DB queue claim under real production `claim_next_job` (`WorkerClaim` + `SKIP LOCKED`).
        scenarios.push({
            let q = queue.clone();
            let r = runner_principal.clone();
            run_scenario("queue_claim_select_rls", conc, args.iterations, move || {
                let q = q.clone();
                let r = r.clone();
                async move {
                    let claimed = q.claim_next_job(&r).await.map_err(|e| e.to_string())?;
                    if claimed.is_some() {
                        return Err("synthetic run must never be claimed by live runner".to_owned());
                    }
                    Ok(())
                }
            })
            .await
        });

        // Mixed simultaneous read + write simulation (project history read + non-mutating queued/audit tx)
        scenarios.push({
            let q = queue.clone();
            let p = principal.clone();
            let pool_c = pool.clone();
            run_scenario(
                "mixed_read_write_org_concurrent",
                conc,
                args.iterations,
                move || {
                    let q = q.clone();
                    let p = p.clone();
                    let pool_c = pool_c.clone();
                    async move {
                        q.list_project_audit_events(&p, proj_0, None, Some(20), true, 1_760_000_000)
                            .await
                            .map_err(|e| e.to_string())?;
                        let mut tx = PgTxContext::begin(
                            &pool_c,
                            PgTxScope::TenantOp {
                                principal: &p,
                                org_id: org_0,
                                project_id: proj_0,
                                user_id: Some(user_0),
                            },
                        )
                        .await
                        .map_err(|e| e.to_string())?;
                        let _c: i64 = sqlx::query_scalar(
                            "SELECT COUNT(*)::int8 FROM verifystack.runs WHERE project_id = $1 AND state = 'FAIL'",
                        )
                        .bind(proj_0)
                        .fetch_one(&mut *tx)
                        .await
                        .map_err(|e| e.to_string())?;
                        let _ = tx.commit().await;
                        Ok(())
                    }
                },
            )
            .await
        });
    }

    let mut explains = Vec::new();
    if args.explain {
        explains = collect_explains(&pool, org_0, proj_0, user_0, run_0, &principal).await?;
    }

    let (db_size, table_size, index_size) = measure_storage_sizes(&pool).await?;
    let out = BenchmarkOutput {
        db_size_bytes: db_size,
        table_size_bytes: table_size,
        index_size_bytes: index_size,
        pool_max_connections: db_cfg.max_connections,
        scenarios,
        explains,
    };

    let _ = (args.projects, args.orgs, args.runs);
    println!(
        "{}",
        serde_json::to_string_pretty(&out).map_err(|e| e.to_string())?
    );
    Ok(())
}

async fn run_scenario<F, Fut>(
    name: &str,
    concurrency: usize,
    iterations: usize,
    op_factory: F,
) -> LatencyStats
where
    F: Fn() -> Fut + Send + Sync + 'static,
    Fut: std::future::Future<Output = Result<(), String>> + Send,
{
    let factory = Arc::new(op_factory);
    let latencies = Arc::new(Mutex::new(Vec::with_capacity(concurrency * iterations)));
    let failures = Arc::new(AtomicU64::new(0));
    let wall_start = Instant::now();

    let mut handles = Vec::with_capacity(concurrency);
    for _ in 0..concurrency {
        let f = factory.clone();
        let lats = latencies.clone();
        let fails = failures.clone();
        handles.push(tokio::spawn(async move {
            let mut local = Vec::with_capacity(iterations);
            for _ in 0..iterations {
                let t0 = Instant::now();
                let res = f().await;
                let dt = t0.elapsed();
                if res.is_err() {
                    fails.fetch_add(1, Ordering::Relaxed);
                }
                local.push(dt.as_secs_f64() * 1000.0);
            }
            let mut guard = lats.lock().await;
            guard.extend_from_slice(&local);
        }));
    }
    for h in handles {
        let _ = h.await;
    }

    let wall_secs = wall_start.elapsed().as_secs_f64().max(0.0001);
    let mut all = latencies.lock().await;
    all.sort_by(|a, b| a.partial_cmp(b).unwrap_or(std::cmp::Ordering::Equal));
    let total_ops = all.len();
    let fail_cnt = failures.load(Ordering::Relaxed);

    LatencyStats {
        scenario: name.to_owned(),
        concurrency,
        total_ops,
        failures: fail_cnt,
        duration_ms: wall_secs * 1000.0,
        qps: (total_ops as f64) / wall_secs,
        p50_ms: percentile(&all, 0.50),
        p95_ms: percentile(&all, 0.95),
        p99_ms: percentile(&all, 0.99),
        max_ms: all.last().copied().unwrap_or(0.0),
    }
}

fn percentile(sorted: &[f64], q: f64) -> f64 {
    if sorted.is_empty() {
        return 0.0;
    }
    let idx = ((sorted.len() as f64 - 1.0) * q).round() as usize;
    sorted[idx.min(sorted.len() - 1)]
}

async fn collect_explains(
    pool: &PgPool,
    org_0: Uuid,
    proj_0: Uuid,
    user_0: Uuid,
    run_0: Uuid,
    principal: &AuthenticatedPrincipal,
) -> Result<Vec<ExplainResult>, String> {
    let mut results = Vec::new();
    let queries: Vec<(&str, &str)> = vec![
        (
            "project_run_history_state_pass",
            "EXPLAIN (ANALYZE, BUFFERS) SELECT id, state::text, created_at FROM verifystack.runs WHERE project_id = $1 AND state = 'PASS' ORDER BY created_at DESC, id DESC LIMIT 25",
        ),
        (
            "org_dashboard_summary",
            "EXPLAIN (ANALYZE, BUFFERS) SELECT COUNT(*), COUNT(*) FILTER (WHERE state = 'PASS') FROM verifystack.runs WHERE org_id = $2 AND is_synthetic = true",
        ),
        (
            "run_result_outcome_lookup",
            "EXPLAIN (ANALYZE, BUFFERS) SELECT run_id, outcome::text, created_at FROM verifystack.run_results WHERE project_id = $1 AND outcome = 'FAIL' ORDER BY created_at DESC, run_id DESC LIMIT 25",
        ),
        (
            "probe_observations_detail",
            "EXPLAIN (ANALYZE, BUFFERS) SELECT ordinal, sanitized_json FROM verifystack.probe_observations WHERE run_id = $3 AND project_id = $1 ORDER BY ordinal ASC",
        ),
        (
            "audit_events_project_pagination",
            "EXPLAIN (ANALYZE, BUFFERS) SELECT id, action, created_at FROM verifystack.audit_events WHERE project_id = $1 ORDER BY created_at DESC, id DESC LIMIT 25",
        ),
    ];

    for (name, sql) in queries {
        let mut tx = PgTxContext::begin(
            pool,
            PgTxScope::TenantOp {
                principal,
                org_id: org_0,
                project_id: proj_0,
                user_id: Some(user_0),
            },
        )
        .await
        .map_err(|e| e.to_string())?;
        let rows = sqlx::query(sql)
            .bind(proj_0)
            .bind(org_0)
            .bind(run_0)
            .fetch_all(&mut *tx)
            .await
            .map_err(|e| format!("EXPLAIN {name} failed: {e}"))?;
        let lines: Vec<String> = rows
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>(0).ok())
            .collect();
        let _ = tx.rollback().await;
        results.push(ExplainResult {
            name: name.to_owned(),
            plan_lines: lines,
        });
    }

    // Also inspect Sweeper & Live Queue EXPLAIN under Sweeper/WorkerClaim scope
    let mut sweeper_tx = PgTxContext::begin(pool, PgTxScope::Sweeper)
        .await
        .map_err(|e| e.to_string())?;
    let s_rows = sqlx::query(
        "EXPLAIN (ANALYZE, BUFFERS) SELECT id FROM verifystack.runs WHERE state = 'RUNNING' AND (lease_expires_at <= pg_catalog.now() OR deadline_at <= pg_catalog.now()) ORDER BY claimed_at ASC, id ASC LIMIT 50",
    )
    .fetch_all(&mut *sweeper_tx)
    .await
    .map_err(|e| format!("EXPLAIN sweeper failed: {e}"))?;
    results.push(ExplainResult {
        name: "sweeper_lease_recovery".to_owned(),
        plan_lines: s_rows
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>(0).ok())
            .collect(),
    });
    let _ = sweeper_tx.rollback().await;

    let mut claim_tx = PgTxContext::begin(
        pool,
        PgTxScope::WorkerClaim {
            runner_id: "syn-runner-disabled-01",
            org_id: None,
            project_id: None,
        },
    )
    .await
    .map_err(|e| e.to_string())?;
    let c_rows = sqlx::query(
        "EXPLAIN (ANALYZE, BUFFERS) SELECT r.id FROM verifystack.runs r JOIN verifystack.runner_assignments ra ON ra.runner_id = 'syn-runner-disabled-01' AND ra.org_id = r.org_id AND ra.project_id = r.project_id AND ra.target_version_id = r.target_version_id WHERE r.state = 'QUEUED' AND r.is_synthetic = false AND r.queue_expires_at > pg_catalog.now() ORDER BY r.created_at ASC, r.id ASC LIMIT 1",
    )
    .fetch_all(&mut *claim_tx)
    .await
    .map_err(|e| format!("EXPLAIN claim failed: {e}"))?;
    results.push(ExplainResult {
        name: "live_queue_claim_runner".to_owned(),
        plan_lines: c_rows
            .into_iter()
            .filter_map(|r| r.try_get::<String, _>(0).ok())
            .collect(),
    });
    let _ = claim_tx.rollback().await;

    Ok(results)
}
