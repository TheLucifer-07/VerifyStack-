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
    assert_eq!(
        obs_dead.context.pre_error,
        Some(TransportFailureKind::NetworkError)
    );
    let res_dead = evaluate(&plan, &obs_dead);
    assert_eq!(res_dead.outcome, VerificationOutcome::Error);
    assert_eq!(res_dead.reason, ReasonCode::TransportFailed);
    assert!(res_dead.blocks_release);
}
