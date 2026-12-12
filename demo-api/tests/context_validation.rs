use std::collections::HashMap;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use demo_api::build_router;
use demo_api::config::{ConfigError, FixtureConfig, FixtureMode};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

const OWNER_TOKEN: &str = "test-owner-token-b";
const CHALLENGER_TOKEN: &str = "test-challenger-token-a";

fn base_vars() -> HashMap<&'static str, &'static str> {
    HashMap::from([
        ("APP_ENV", "local"),
        ("DEMO_API_MODE", "secure"),
        ("DEMO_API_BIND", "127.0.0.1:8081"),
        ("DEMO_FIXTURE_REVISION", "fixture-v2"),
        ("DEMO_DEPLOYMENT_REVISION", "demo-v2"),
        ("DEMO_API_OWNER_TOKEN", OWNER_TOKEN),
        ("DEMO_API_CHALLENGER_TOKEN", CHALLENGER_TOKEN),
    ])
}

async fn get_json(config: FixtureConfig, uri: &str, token: Option<&str>) -> (StatusCode, Value) {
    let app = build_router(config);
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(secret) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {secret}"));
    }
    let request = match builder.body(Body::empty()) {
        Ok(req) => req,
        Err(err) => panic!("failed to build request: {err}"),
    };
    let response = match app.oneshot(request).await {
        Ok(resp) => resp,
        Err(err) => panic!("router invocation failed: {err}"),
    };
    let status = response.status();
    let bytes = match response.into_body().collect().await {
        Ok(collected) => collected.to_bytes(),
        Err(err) => panic!("failed to read response body: {err}"),
    };
    let json = match serde_json::from_slice(&bytes) {
        Ok(val) => val,
        Err(err) => panic!("response body was not valid JSON: {err}"),
    };
    (status, json)
}

#[tokio::test]
async fn identity_context_returns_distinct_active_tenants_and_revisions() {
    let config = match FixtureConfig::from_lookup(|k| base_vars().get(k).map(|v| (*v).to_owned())) {
        Ok(cfg) => cfg,
        Err(err) => panic!("valid config failed: {err}"),
    };

    let (status_b, body_b) =
        get_json(config.clone(), "/api/context/identity", Some(OWNER_TOKEN)).await;
    assert_eq!(status_b, StatusCode::OK);
    assert_eq!(body_b["alias"], "TENANT_B");
    assert_eq!(body_b["subject"], "sub_tenant_b_001");
    assert_eq!(body_b["tenant_id"], "tenant_b");
    assert_eq!(body_b["active"], true);
    assert_eq!(body_b["fixture_revision"], "fixture-v2");
    assert_eq!(body_b["deployment_revision"], "demo-v2");

    let (status_a, body_a) =
        get_json(config, "/api/context/identity", Some(CHALLENGER_TOKEN)).await;
    assert_eq!(status_a, StatusCode::OK);
    assert_eq!(body_a["alias"], "TENANT_A");
    assert_eq!(body_a["subject"], "sub_tenant_a_001");
    assert_eq!(body_a["tenant_id"], "tenant_a");
    assert_eq!(body_a["active"], true);
    assert_eq!(body_a["fixture_revision"], "fixture-v2");
    assert_eq!(body_a["deployment_revision"], "demo-v2");

    assert_ne!(body_a["subject"], body_b["subject"]);
    assert_ne!(body_a["tenant_id"], body_b["tenant_id"]);
}

#[tokio::test]
async fn environment_context_and_healthz_expose_deterministic_metadata() {
    let config = match FixtureConfig::from_lookup(|k| base_vars().get(k).map(|v| (*v).to_owned())) {
        Ok(cfg) => cfg,
        Err(err) => panic!("valid config failed: {err}"),
    };

    let (health_status, health_body) = get_json(config.clone(), "/healthz", None).await;
    assert_eq!(health_status, StatusCode::OK);
    assert_eq!(health_body["status"], "ok");
    assert_eq!(health_body["service"], "demo-api");

    let (env_status, env_body) =
        get_json(config, "/api/context/environment", Some(OWNER_TOKEN)).await;
    assert_eq!(env_status, StatusCode::OK);
    assert_eq!(env_body["service"], "demo-api");
    assert_eq!(env_body["app_env"], "local");
    assert_eq!(env_body["mode"], "secure");
    assert_eq!(env_body["synthetic_only"], true);
    assert_eq!(env_body["fixture_revision"], "fixture-v2");
    assert_eq!(env_body["deployment_revision"], "demo-v2");
    assert_eq!(
        env_body["seeded_tenants"],
        serde_json::json!(["tenant_a", "tenant_b"])
    );
    assert_eq!(
        env_body["seeded_invoice_ids"],
        serde_json::json!(["inv_a_001", "inv_b_001"])
    );
}

#[test]
fn startup_config_validation_enforces_safety_invariants() {
    let mut invalid_mode = base_vars();
    invalid_mode.insert("DEMO_API_MODE", "chaos");
    assert!(matches!(
        FixtureConfig::from_lookup(|k| invalid_mode.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::InvalidMode(_))
    ));

    let mut invalid_env = base_vars();
    invalid_env.insert("APP_ENV", "production");
    assert!(matches!(
        FixtureConfig::from_lookup(|k| invalid_env.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::InvalidAppEnv(_))
    ));

    let mut non_loopback = base_vars();
    non_loopback.insert("DEMO_API_BIND", "0.0.0.0:8081");
    assert!(matches!(
        FixtureConfig::from_lookup(|k| non_loopback.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::NonLoopbackDisallowed(_))
    ));

    let mut vulnerable_public = base_vars();
    vulnerable_public.insert("DEMO_API_MODE", "vulnerable");
    vulnerable_public.insert("DEMO_API_BIND", "0.0.0.0:8081");
    vulnerable_public.insert("DEMO_API_ALLOW_NON_LOOPBACK", "true");
    assert!(matches!(
        FixtureConfig::from_lookup(|k| vulnerable_public.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::VulnerableNonLoopbackUnsafe(_))
    ));

    let mut vulnerable_pilot = base_vars();
    vulnerable_pilot.insert("APP_ENV", "pilot");
    vulnerable_pilot.insert("DEMO_API_MODE", "vulnerable");
    assert!(matches!(
        FixtureConfig::from_lookup(|k| vulnerable_pilot.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::VulnerableInPilotProhibited)
    ));

    let mut hosted_default_tokens = HashMap::from([("APP_ENV", "demo")]);
    assert!(matches!(
        FixtureConfig::from_lookup(|k| hosted_default_tokens.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::LocalPlaceholderInHostedMode("demo"))
    ));
    hosted_default_tokens.insert("DEMO_API_OWNER_TOKEN", "explicit-demo-owner");
    hosted_default_tokens.insert("DEMO_API_CHALLENGER_TOKEN", "explicit-demo-owner");
    assert!(matches!(
        FixtureConfig::from_lookup(|k| hosted_default_tokens.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::DuplicateActorTokens)
    ));

    let mut empty_revision = base_vars();
    empty_revision.insert("DEMO_FIXTURE_REVISION", "   ");
    assert!(matches!(
        FixtureConfig::from_lookup(|k| empty_revision.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::EmptyRevision)
    ));

    let valid = match FixtureConfig::from_lookup(|k| base_vars().get(k).map(|v| (*v).to_owned())) {
        Ok(cfg) => cfg,
        Err(err) => panic!("valid config failed: {err}"),
    };
    assert_eq!(valid.mode, FixtureMode::Secure);
    let debug_str = format!("{valid:?}");
    assert!(!debug_str.contains(OWNER_TOKEN));
    assert!(!debug_str.contains(CHALLENGER_TOKEN));
    assert!(debug_str.contains("[REDACTED]"));

    let mut fault_in_demo = base_vars();
    fault_in_demo.insert("APP_ENV", "demo");
    fault_in_demo.insert("DEMO_API_CONTEXT_FAULT", "same_tenant");
    assert!(matches!(
        FixtureConfig::from_lookup(|k| fault_in_demo.get(k).map(|v| (*v).to_owned())),
        Err(ConfigError::ContextFaultOutsideLocal)
    ));
}

#[tokio::test]
async fn local_context_fault_modes_simulate_inactive_and_same_tenant() {
    let mut inactive_vars = base_vars();
    inactive_vars.insert("DEMO_API_CONTEXT_FAULT", "inactive_challenger");
    let inactive_cfg =
        match FixtureConfig::from_lookup(|k| inactive_vars.get(k).map(|v| (*v).to_owned())) {
            Ok(cfg) => cfg,
            Err(err) => panic!("inactive fault config failed: {err}"),
        };
    let (status, body) = get_json(
        inactive_cfg,
        "/api/context/identity",
        Some(CHALLENGER_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["active"], false);

    let mut same_tenant_vars = base_vars();
    same_tenant_vars.insert("DEMO_API_CONTEXT_FAULT", "same_tenant");
    let same_tenant_cfg =
        match FixtureConfig::from_lookup(|k| same_tenant_vars.get(k).map(|v| (*v).to_owned())) {
            Ok(cfg) => cfg,
            Err(err) => panic!("same_tenant fault config failed: {err}"),
        };
    let (status_same, body_same) = get_json(
        same_tenant_cfg,
        "/api/context/identity",
        Some(CHALLENGER_TOKEN),
    )
    .await;
    assert_eq!(status_same, StatusCode::OK);
    assert_eq!(body_same["tenant_id"], "tenant_b");
}
