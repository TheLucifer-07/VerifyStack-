use std::collections::HashMap;

use axum::body::Body;
use axum::http::{header, Method, Request, StatusCode};
use demo_api::build_router;
use demo_api::config::{FixtureConfig, FixtureMode};
use demo_api::fixtures::{CHALLENGER_PROTECTED_MARKER, OWNER_PROTECTED_MARKER};
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

const OWNER_TOKEN: &str = "test-owner-token-b";
const CHALLENGER_TOKEN: &str = "test-challenger-token-a";

fn config_for_mode(mode: FixtureMode) -> FixtureConfig {
    let mode_str = mode.as_str();
    let vars = HashMap::from([
        ("APP_ENV", "local"),
        ("DEMO_API_MODE", mode_str),
        ("DEMO_API_OWNER_TOKEN", OWNER_TOKEN),
        ("DEMO_API_CHALLENGER_TOKEN", CHALLENGER_TOKEN),
    ]);
    match FixtureConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_owned())) {
        Ok(cfg) => cfg,
        Err(err) => panic!("failed to build test config: {err}"),
    }
}

async fn request_json(
    mode: FixtureMode,
    method: Method,
    uri: &str,
    token: Option<&str>,
) -> (StatusCode, String, Value) {
    let app = build_router(config_for_mode(mode));
    let mut builder = Request::builder().method(method).uri(uri);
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
    let raw = match String::from_utf8(bytes.to_vec()) {
        Ok(text) => text,
        Err(err) => panic!("response body was not UTF-8: {err}"),
    };
    let json = if raw.is_empty() {
        Value::Null
    } else {
        match serde_json::from_str(&raw) {
            Ok(val) => val,
            Err(err) => panic!("response body was not valid JSON: {err}"),
        }
    };
    (status, raw, json)
}

#[tokio::test]
async fn owner_and_challenger_access_their_own_invoices() {
    for mode in [FixtureMode::Secure, FixtureMode::Vulnerable] {
        let (status_b, _, body_b) = request_json(
            mode,
            Method::GET,
            "/api/invoices/inv_b_001",
            Some(OWNER_TOKEN),
        )
        .await;
        assert_eq!(status_b, StatusCode::OK);
        assert_eq!(body_b["id"], "inv_b_001");
        assert_eq!(body_b["tenant_id"], "tenant_b");
        assert_eq!(body_b["protected_marker"], OWNER_PROTECTED_MARKER);

        let (status_a, _, body_a) = request_json(
            mode,
            Method::GET,
            "/api/invoices/inv_a_001",
            Some(CHALLENGER_TOKEN),
        )
        .await;
        assert_eq!(status_a, StatusCode::OK);
        assert_eq!(body_a["id"], "inv_a_001");
        assert_eq!(body_a["tenant_id"], "tenant_a");
        assert_eq!(body_a["protected_marker"], CHALLENGER_PROTECTED_MARKER);
    }
}

#[tokio::test]
async fn secure_mode_denies_cross_tenant_invoice_access_with_structured_code() {
    let (status_ab, raw_ab, body_ab) = request_json(
        FixtureMode::Secure,
        Method::GET,
        "/api/invoices/inv_b_001",
        Some(CHALLENGER_TOKEN),
    )
    .await;
    assert_eq!(status_ab, StatusCode::FORBIDDEN);
    assert_eq!(body_ab["code"], "TENANT_ACCESS_DENIED");
    assert!(!raw_ab.contains(OWNER_PROTECTED_MARKER));

    let (status_ba, raw_ba, body_ba) = request_json(
        FixtureMode::Secure,
        Method::GET,
        "/api/invoices/inv_a_001",
        Some(OWNER_TOKEN),
    )
    .await;
    assert_eq!(status_ba, StatusCode::FORBIDDEN);
    assert_eq!(body_ba["code"], "TENANT_ACCESS_DENIED");
    assert!(!raw_ba.contains(CHALLENGER_PROTECTED_MARKER));
}

#[tokio::test]
async fn vulnerable_mode_exposes_cross_tenant_invoice_for_isolated_bola_testing() {
    let (status, _, body) = request_json(
        FixtureMode::Vulnerable,
        Method::GET,
        "/api/invoices/inv_b_001",
        Some(CHALLENGER_TOKEN),
    )
    .await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(body["id"], "inv_b_001");
    assert_eq!(body["tenant_id"], "tenant_b");
    assert_eq!(body["protected_marker"], OWNER_PROTECTED_MARKER);
}

#[tokio::test]
async fn unknown_invoice_returns_404_and_no_mode_switch_route_exists() {
    let (status_missing, _, body_missing) = request_json(
        FixtureMode::Secure,
        Method::GET,
        "/api/invoices/inv_missing_999",
        Some(OWNER_TOKEN),
    )
    .await;
    assert_eq!(status_missing, StatusCode::NOT_FOUND);
    assert_eq!(body_missing["code"], "INVOICE_NOT_FOUND");

    let (status_mode, _, _) = request_json(
        FixtureMode::Secure,
        Method::POST,
        "/api/mode",
        Some(OWNER_TOKEN),
    )
    .await;
    assert_eq!(status_mode, StatusCode::NOT_FOUND);
}
