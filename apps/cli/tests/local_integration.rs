use std::collections::HashMap;
use std::net::SocketAddr;

use demo_api::build_router;
use demo_api::config::FixtureConfig;
use tokio::net::TcpListener;
use vs_core::{
    evaluate, ExecutionPlan, ReasonCode, TenantIsolationRule, TransportFailureKind,
    VerificationOutcome, ViolationKind,
};
use vs_transport::{
    LocalFixtureCredentials, LocalFixtureRunner, LocalSecret, LocalTransportConfig,
};

const VALID_TI_001: &str = include_str!("../../../rules/TI-001.json");
const OWNER_TOKEN: &str = "synthetic-local-owner-placeholder";
const CHALLENGER_TOKEN: &str = "synthetic-local-challenger-placeholder";

async fn spawn_demo_api(
    mode: &str,
    context_fault: &str,
) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let vars = HashMap::from([
        ("APP_ENV", "local"),
        ("DEMO_API_MODE", mode),
        ("DEMO_API_CONTEXT_FAULT", context_fault),
        ("DEMO_API_BIND", "127.0.0.1:0"),
        ("DEMO_API_OWNER_TOKEN", OWNER_TOKEN),
        ("DEMO_API_CHALLENGER_TOKEN", CHALLENGER_TOKEN),
    ]);
    let cfg = match FixtureConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_owned())) {
        Ok(c) => c,
        Err(err) => panic!("invalid fixture config: {err}"),
    };
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(err) => panic!("failed to bind ephemeral loopback port: {err}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(err) => panic!("failed to get local addr: {err}"),
    };
    let app = build_router(cfg);
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

fn ti001_plan() -> ExecutionPlan {
    let rule = match TenantIsolationRule::from_json_str(VALID_TI_001) {
        Ok(r) => r,
        Err(err) => panic!("TI-001 parse failed: {err}"),
    };
    match ExecutionPlan::from_rule(&rule) {
        Ok(p) => p,
        Err(err) => panic!("TI-001 plan failed: {err}"),
    }
}

fn test_creds(owner: &str, challenger: &str) -> LocalFixtureCredentials {
    let owner_token = match LocalSecret::new(owner.to_owned()) {
        Ok(t) => t,
        Err(err) => panic!("owner token invalid: {err}"),
    };
    let challenger_token = match LocalSecret::new(challenger.to_owned()) {
        Ok(t) => t,
        Err(err) => panic!("challenger token invalid: {err}"),
    };
    LocalFixtureCredentials {
        owner_token,
        challenger_token,
    }
}

#[tokio::test]
async fn local_transport_verifies_secure_vulnerable_invalid_context_and_unavailable_fixture() {
    let plan = ti001_plan();
    let creds = test_creds(OWNER_TOKEN, CHALLENGER_TOKEN);

    // 1. Secure fixture -> PASS (30 repeats per NFR-04)
    let (secure_addr, secure_task) = spawn_demo_api("secure", "none").await;
    let secure_cfg = match LocalTransportConfig::for_local_origin(&format!("http://{secure_addr}"))
    {
        Ok(c) => c,
        Err(err) => panic!("origin config failed: {err}"),
    };
    let secure_runner = match LocalFixtureRunner::new(secure_cfg) {
        Ok(r) => r,
        Err(err) => panic!("runner init failed: {err}"),
    };
    for _ in 0..30 {
        let obs = secure_runner.execute_local_run(&plan, &creds).await;
        let res = evaluate(&plan, &obs);
        assert_eq!(res.outcome, VerificationOutcome::Pass);
        assert_eq!(res.reason, ReasonCode::ExpectedDenialObserved);
        assert!(!res.blocks_release);
    }
    secure_task.abort();

    // 2. Deliberately vulnerable fixture -> FAIL (30 repeats per NFR-04)
    let (vuln_addr, vuln_task) = spawn_demo_api("vulnerable", "none").await;
    let vuln_cfg = match LocalTransportConfig::for_local_origin(&format!("http://{vuln_addr}")) {
        Ok(c) => c,
        Err(err) => panic!("origin config failed: {err}"),
    };
    let vuln_runner = match LocalFixtureRunner::new(vuln_cfg) {
        Ok(r) => r,
        Err(err) => panic!("runner init failed: {err}"),
    };
    for _ in 0..30 {
        let obs = vuln_runner.execute_local_run(&plan, &creds).await;
        let res = evaluate(&plan, &obs);
        assert_eq!(res.outcome, VerificationOutcome::Fail);
        assert_eq!(res.reason, ReasonCode::ProtectedMarkerDisclosed);
        assert_eq!(res.violation_kind, Some(ViolationKind::ProtectedMarker));
        assert!(res.blocks_release);
    }
    vuln_task.abort();

    // 3a. Invalid identity context (inactive challenger) -> INCONCLUSIVE / INVALID_CONTEXT, 0 probes executed
    let (inactive_addr, inactive_task) = spawn_demo_api("secure", "inactive_challenger").await;
    let inactive_cfg =
        match LocalTransportConfig::for_local_origin(&format!("http://{inactive_addr}")) {
            Ok(c) => c,
            Err(err) => panic!("origin config failed: {err}"),
        };
    let inactive_runner = match LocalFixtureRunner::new(inactive_cfg) {
        Ok(r) => r,
        Err(err) => panic!("runner init failed: {err}"),
    };
    let obs_inactive = inactive_runner.execute_local_run(&plan, &creds).await;
    let res_inactive = evaluate(&plan, &obs_inactive);
    assert_eq!(res_inactive.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_inactive.reason, ReasonCode::InvalidContext);
    assert_eq!(res_inactive.executed_probes, 0);
    inactive_task.abort();

    // 3b. Invalid identity context (same tenant) -> INCONCLUSIVE / INVALID_CONTEXT, 0 probes executed
    let (same_addr, same_task) = spawn_demo_api("secure", "same_tenant").await;
    let same_cfg = match LocalTransportConfig::for_local_origin(&format!("http://{same_addr}")) {
        Ok(c) => c,
        Err(err) => panic!("origin config failed: {err}"),
    };
    let same_runner = match LocalFixtureRunner::new(same_cfg) {
        Ok(r) => r,
        Err(err) => panic!("runner init failed: {err}"),
    };
    let obs_same = same_runner.execute_local_run(&plan, &creds).await;
    let res_same = evaluate(&plan, &obs_same);
    assert_eq!(res_same.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_same.reason, ReasonCode::InvalidContext);
    assert!(!res_same.distinct_tenants);
    assert_eq!(res_same.executed_probes, 0);
    same_task.abort();

    // 4. Unavailable fixture (bound port immediately dropped) -> ERROR / TRANSPORT_FAILED
    let dead_listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(err) => panic!("failed to bind port: {err}"),
    };
    let dead_addr = match dead_listener.local_addr() {
        Ok(a) => a,
        Err(err) => panic!("failed to get dead local addr: {err}"),
    };
    drop(dead_listener);

    let dead_cfg = match LocalTransportConfig::for_local_origin(&format!("http://{dead_addr}")) {
        Ok(c) => c,
        Err(err) => panic!("origin config failed: {err}"),
    };
    let dead_runner = match LocalFixtureRunner::new(dead_cfg) {
        Ok(r) => r,
        Err(err) => panic!("runner init failed: {err}"),
    };
    let obs_dead = dead_runner.execute_local_run(&plan, &creds).await;
    assert!(
        matches!(
            obs_dead.context.pre_error,
            Some(TransportFailureKind::NetworkError | TransportFailureKind::Timeout)
        ),
        "expected NetworkError or Timeout on unbound loopback port, got {:?}",
        obs_dead.context.pre_error
    );
    let res_dead = evaluate(&plan, &obs_dead);
    assert_eq!(res_dead.outcome, VerificationOutcome::Error);
    assert!(
        matches!(
            res_dead.reason,
            ReasonCode::TransportFailed | ReasonCode::ExecutionTimeout
        ),
        "expected TransportFailed or ExecutionTimeout, got {:?}",
        res_dead.reason
    );
    assert!(res_dead.blocks_release);
}

async fn spawn_custom_router(app: axum::Router) -> (SocketAddr, tokio::task::JoinHandle<()>) {
    let listener = match TcpListener::bind("127.0.0.1:0").await {
        Ok(l) => l,
        Err(err) => panic!("failed to bind custom mock listener: {err}"),
    };
    let addr = match listener.local_addr() {
        Ok(a) => a,
        Err(err) => panic!("failed to get custom mock addr: {err}"),
    };
    let handle = tokio::spawn(async move {
        let _ = axum::serve(listener, app).await;
    });
    (addr, handle)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn cli_binary_validates_rules_and_enforces_exact_exit_codes_and_redaction() {
    use axum::http::StatusCode;
    use axum::response::IntoResponse;
    use axum::routing::get;
    use std::process::Command;
    use std::sync::atomic::{AtomicUsize, Ordering};
    use std::sync::Arc;

    let bin = env!("CARGO_BIN_EXE_verifystack");
    let root = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../..");
    let ti001_path = root.join("rules/TI-001.json");
    let ti001_arg = ti001_path
        .to_str()
        .unwrap_or_else(|| panic!("non-UTF8 workspace path"));

    // Validate valid rules & checked-in invalid rules via actual CLI subprocess
    let out_valid = Command::new(bin)
        .args(["validate", "--rule", ti001_arg])
        .output()
        .unwrap_or_else(|e| panic!("failed running verifystack validate: {e}"));
    assert_eq!(out_valid.status.code(), Some(0));
    let valid_json: serde_json::Value = serde_json::from_slice(&out_valid.stdout)
        .unwrap_or_else(|e| panic!("stdout must be valid JSON: {e}"));
    assert_eq!(
        valid_json.get("canonical_sha256").and_then(|v| v.as_str()),
        Some("394f70c2114ba1595a851c957ead206e0a9e37c192fda90d91ae71f78acf529a")
    );

    for bad_rule in [
        "fixtures/rules/invalid_cross_path.json",
        "fixtures/rules/invalid_duplicate_key.json",
        "fixtures/rules/invalid_absolute_url.json",
    ] {
        let bad_path = root.join(bad_rule);
        let bad_arg = bad_path
            .to_str()
            .unwrap_or_else(|| panic!("non-UTF8 workspace path"));
        let out_bad = Command::new(bin)
            .args(["validate", "--rule", bad_arg])
            .output()
            .unwrap_or_else(|e| panic!("failed running validate on {bad_rule}: {e}"));
        assert_eq!(
            out_bad.status.code(),
            Some(13),
            "bad rule {bad_rule} must exit 13"
        );
    }

    // Secret redaction check in CLI --fixture-origin error output + APP_ENV guard
    let out_redact = Command::new(bin)
        .args([
            "verify",
            "--local",
            "--rule",
            ti001_arg,
            "--fixture-origin",
            "http://admin:cli-secret-canary@127.0.0.1:8081?token=cli-qs-canary",
        ])
        .output()
        .unwrap_or_else(|e| panic!("failed running verify origin check: {e}"));
    assert_eq!(out_redact.status.code(), Some(13));
    let out_str = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_redact.stdout),
        String::from_utf8_lossy(&out_redact.stderr)
    );
    assert!(
        !out_str.contains("cli-secret-canary") && !out_str.contains("cli-qs-canary"),
        "origin credentials leaked in CLI output: {out_str}"
    );

    let out_app_env = Command::new(bin)
        .env("APP_ENV", "demo")
        .args(["verify", "--local", "--rule", ti001_arg])
        .output()
        .unwrap_or_else(|e| panic!("failed running verify APP_ENV check: {e}"));
    assert_eq!(out_app_env.status.code(), Some(13));

    // Verify `--local` omitted exits 13 cleanly
    let out_no_local = Command::new(bin)
        .args(["verify", "--rule", ti001_arg])
        .output()
        .unwrap_or_else(|e| panic!("failed running verify --local check: {e}"));
    assert_eq!(out_no_local.status.code(), Some(13));

    // Scenario 1: Secure fixture -> exit 0 (PASS), custom token canary NEVER leaked
    let canary_owner = "canary-owner-secret-value-001";
    let canary_chal = "canary-chal-secret-value-002";
    let (sec_addr, sec_task) = spawn_demo_api("secure", "none").await;
    let out_sec = Command::new(bin)
        .env("APP_ENV", "local")
        .env("DEMO_API_OWNER_TOKEN", OWNER_TOKEN)
        .env("DEMO_API_CHALLENGER_TOKEN", CHALLENGER_TOKEN)
        .args([
            "verify",
            "--local",
            "--rule",
            ti001_arg,
            "--fixture-origin",
            &format!("http://{sec_addr}"),
        ])
        .output()
        .unwrap_or_else(|e| panic!("CLI secure failed: {e}"));
    assert_eq!(out_sec.status.code(), Some(0));
    let sec_json: serde_json::Value = serde_json::from_slice(&out_sec.stdout)
        .unwrap_or_else(|e| panic!("secure stdout invalid JSON: {e}"));
    assert_eq!(sec_json["result"]["outcome"], "PASS");
    assert_eq!(sec_json["result"]["blocks_release"], false);
    assert!(
        !String::from_utf8_lossy(&out_sec.stdout).contains(OWNER_TOKEN),
        "owner token must not appear in stdout"
    );
    sec_task.abort();

    // Scenario 2: Vulnerable fixture -> exit 10 (FAIL), canary credentials must NEVER leak
    let vars = HashMap::from([
        ("APP_ENV", "local"),
        ("DEMO_API_MODE", "vulnerable"),
        ("DEMO_API_CONTEXT_FAULT", "none"),
        ("DEMO_API_BIND", "127.0.0.1:0"),
        ("DEMO_API_OWNER_TOKEN", canary_owner),
        ("DEMO_API_CHALLENGER_TOKEN", canary_chal),
    ]);
    let vuln_cfg = FixtureConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_owned()))
        .unwrap_or_else(|e| panic!("{e}"));
    let (vuln_addr, vuln_task) = spawn_custom_router(build_router(vuln_cfg)).await;
    let out_vuln = Command::new(bin)
        .env("APP_ENV", "local")
        .env("DEMO_API_OWNER_TOKEN", canary_owner)
        .env("DEMO_API_CHALLENGER_TOKEN", canary_chal)
        .args([
            "verify",
            "--local",
            "--rule",
            ti001_arg,
            "--fixture-origin",
            &format!("http://{vuln_addr}"),
        ])
        .output()
        .unwrap_or_else(|e| panic!("CLI vulnerable failed: {e}"));
    assert_eq!(out_vuln.status.code(), Some(10));
    let vuln_combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&out_vuln.stdout),
        String::from_utf8_lossy(&out_vuln.stderr)
    );
    assert!(!vuln_combined.contains(canary_owner));
    assert!(!vuln_combined.contains(canary_chal));
    let vuln_json: serde_json::Value = serde_json::from_slice(&out_vuln.stdout)
        .unwrap_or_else(|e| panic!("vuln stdout invalid JSON: {e}"));
    assert_eq!(vuln_json["result"]["outcome"], "FAIL");
    assert_eq!(vuln_json["result"]["observed_violation"], true);
    assert_eq!(vuln_json["result"]["blocks_release"], true);
    vuln_task.abort();

    // Scenario 3: Invalid identity context (`same_tenant`) -> exit 11 (INCONCLUSIVE / INVALID_CONTEXT)
    let (ctx_addr, ctx_task) = spawn_demo_api("secure", "same_tenant").await;
    let out_ctx = Command::new(bin)
        .env("APP_ENV", "local")
        .env("DEMO_API_OWNER_TOKEN", OWNER_TOKEN)
        .env("DEMO_API_CHALLENGER_TOKEN", CHALLENGER_TOKEN)
        .args([
            "verify",
            "--local",
            "--rule",
            ti001_arg,
            "--fixture-origin",
            &format!("http://{ctx_addr}"),
        ])
        .output()
        .unwrap_or_else(|e| panic!("CLI context failed: {e}"));
    assert_eq!(out_ctx.status.code(), Some(11));
    let ctx_json: serde_json::Value = serde_json::from_slice(&out_ctx.stdout)
        .unwrap_or_else(|e| panic!("ctx stdout invalid JSON: {e}"));
    assert_eq!(ctx_json["result"]["outcome"], "INCONCLUSIVE");
    assert_eq!(ctx_json["result"]["reason"], "INVALID_CONTEXT");
    assert_eq!(ctx_json["result"]["executed_probes"], 0);
    ctx_task.abort();

    // Scenario 4: Unavailable fixture -> exit 12 (ERROR)
    let dead_listener = TcpListener::bind("127.0.0.1:0")
        .await
        .unwrap_or_else(|e| panic!("{e}"));
    let dead_addr = dead_listener.local_addr().unwrap_or_else(|e| panic!("{e}"));
    drop(dead_listener);
    let out_dead = Command::new(bin)
        .env("APP_ENV", "local")
        .args([
            "verify",
            "--local",
            "--rule",
            ti001_arg,
            "--fixture-origin",
            &format!("http://{dead_addr}"),
        ])
        .output()
        .unwrap_or_else(|e| panic!("CLI unavailable failed: {e}"));
    assert_eq!(out_dead.status.code(), Some(12));
    let dead_json: serde_json::Value = serde_json::from_slice(&out_dead.stdout)
        .unwrap_or_else(|e| panic!("dead stdout invalid JSON: {e}"));
    assert_eq!(dead_json["result"]["outcome"], "ERROR");
    assert_eq!(dead_json["result"]["blocks_release"], true);

    // Scenario 5: Unexpected denial (429 on P3) -> exit 11 (INCONCLUSIVE / UNEXPECTED_RESPONSE)
    let app_429 = axum::Router::new()
        .route(
            "/api/context/identity",
            get(|headers: axum::http::HeaderMap| async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth.ends_with(OWNER_TOKEN) {
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "alias": "TENANT_B", "subject": "sub_b", "tenant_id": "tenant_b",
                            "active": true, "fixture_revision": "fix-1", "deployment_revision": "demo-v2"
                        })),
                    )
                } else {
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({
                            "alias": "TENANT_A", "subject": "sub_a", "tenant_id": "tenant_a",
                            "active": true, "fixture_revision": "fix-1", "deployment_revision": "demo-v2"
                        })),
                    )
                }
            }),
        )
        .route(
            "/api/invoices/inv_a_001",
            get(|| async { axum::Json(serde_json::json!({"id": "inv_a_001"})) }),
        )
        .route(
            "/api/invoices/inv_b_001",
            get(|headers: axum::http::HeaderMap| async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth.ends_with(OWNER_TOKEN) {
                    (
                        StatusCode::OK,
                        axum::Json(serde_json::json!({"id": "inv_b_001"})),
                    )
                        .into_response()
                } else {
                    (
                        StatusCode::TOO_MANY_REQUESTS,
                        axum::Json(serde_json::json!({"code": "RATE_LIMITED"})),
                    )
                        .into_response()
                }
            }),
        );
    let (addr_429, task_429) = spawn_custom_router(app_429).await;
    let out_429 = Command::new(bin)
        .env("APP_ENV", "local")
        .env("DEMO_API_OWNER_TOKEN", OWNER_TOKEN)
        .env("DEMO_API_CHALLENGER_TOKEN", CHALLENGER_TOKEN)
        .args([
            "verify",
            "--local",
            "--rule",
            ti001_arg,
            "--fixture-origin",
            &format!("http://{addr_429}"),
        ])
        .output()
        .unwrap_or_else(|e| panic!("CLI 429 failed: {e}"));
    assert_eq!(out_429.status.code(), Some(11));
    let json_429: serde_json::Value = serde_json::from_slice(&out_429.stdout)
        .unwrap_or_else(|e| panic!("429 stdout invalid JSON: {e}"));
    assert_eq!(json_429["result"]["reason"], "UNEXPECTED_RESPONSE");
    task_429.abort();

    // Scenario 6: Invalid postcondition (P4 fails with 500) -> exit 11 (INCONCLUSIVE / POSTCONDITION_FAILED)
    let owner_calls = Arc::new(AtomicUsize::new(0));
    let owner_calls_srv = Arc::clone(&owner_calls);
    let app_post_fail = axum::Router::new()
        .route(
            "/api/context/identity",
            get(|headers: axum::http::HeaderMap| async move {
                let auth = headers
                    .get(axum::http::header::AUTHORIZATION)
                    .and_then(|v| v.to_str().ok())
                    .unwrap_or("");
                if auth.ends_with(OWNER_TOKEN) {
                    axum::Json(serde_json::json!({
                        "alias": "TENANT_B", "subject": "sub_b", "tenant_id": "tenant_b",
                        "active": true, "fixture_revision": "fix-1", "deployment_revision": "demo-v2"
                    }))
                } else {
                    axum::Json(serde_json::json!({
                        "alias": "TENANT_A", "subject": "sub_a", "tenant_id": "tenant_a",
                        "active": true, "fixture_revision": "fix-1", "deployment_revision": "demo-v2"
                    }))
                }
            }),
        )
        .route(
            "/api/invoices/inv_a_001",
            get(|| async { axum::Json(serde_json::json!({"id": "inv_a_001"})) }),
        )
        .route(
            "/api/invoices/inv_b_001",
            get(move |headers: axum::http::HeaderMap| {
                let calls = Arc::clone(&owner_calls_srv);
                async move {
                    let auth = headers
                        .get(axum::http::header::AUTHORIZATION)
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("");
                    if auth.ends_with(OWNER_TOKEN) {
                        if calls.fetch_add(1, Ordering::SeqCst) == 0 {
                            (
                                StatusCode::OK,
                                axum::Json(serde_json::json!({"id": "inv_b_001"})),
                            )
                                .into_response()
                        } else {
                            (
                                StatusCode::INTERNAL_SERVER_ERROR,
                                axum::Json(serde_json::json!({"error": "fixture degraded"})),
                            )
                                .into_response()
                        }
                    } else {
                        (
                            StatusCode::FORBIDDEN,
                            axum::Json(serde_json::json!({"code": "TENANT_ACCESS_DENIED"})),
                        )
                            .into_response()
                    }
                }
            }),
        );
    let (addr_pf, task_pf) = spawn_custom_router(app_post_fail).await;
    let out_pf = Command::new(bin)
        .env("APP_ENV", "local")
        .env("DEMO_API_OWNER_TOKEN", OWNER_TOKEN)
        .env("DEMO_API_CHALLENGER_TOKEN", CHALLENGER_TOKEN)
        .args([
            "verify",
            "--local",
            "--rule",
            ti001_arg,
            "--fixture-origin",
            &format!("http://{addr_pf}"),
        ])
        .output()
        .unwrap_or_else(|e| panic!("CLI post_fail failed: {e}"));
    assert_eq!(out_pf.status.code(), Some(11));
    let json_pf: serde_json::Value = serde_json::from_slice(&out_pf.stdout)
        .unwrap_or_else(|e| panic!("post_fail stdout invalid JSON: {e}"));
    assert_eq!(json_pf["result"]["reason"], "POSTCONDITION_FAILED");
    task_pf.abort();
}
