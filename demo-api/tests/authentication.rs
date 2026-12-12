use std::collections::HashMap;

use axum::body::Body;
use axum::http::{header, Request, StatusCode};
use demo_api::build_router;
use demo_api::config::FixtureConfig;
use http_body_util::BodyExt;
use serde_json::Value;
use tower::ServiceExt;

const OWNER_TOKEN: &str = "test-owner-token-b";
const CHALLENGER_TOKEN: &str = "test-challenger-token-a";

fn test_config() -> FixtureConfig {
    let vars = HashMap::from([
        ("APP_ENV", "local"),
        ("DEMO_API_MODE", "secure"),
        ("DEMO_API_OWNER_TOKEN", OWNER_TOKEN),
        ("DEMO_API_CHALLENGER_TOKEN", CHALLENGER_TOKEN),
    ]);
    match FixtureConfig::from_lookup(|k| vars.get(k).map(|v| (*v).to_owned())) {
        Ok(cfg) => cfg,
        Err(err) => panic!("failed to build test config: {err}"),
    }
}

async fn send_request(uri: &str, auth_header: Option<&str>) -> (StatusCode, String, Value) {
    let app = build_router(test_config());
    let mut builder = Request::builder().method("GET").uri(uri);
    if let Some(value) = auth_header {
        builder = builder.header(header::AUTHORIZATION, value);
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
    let json = match serde_json::from_str(&raw) {
        Ok(val) => val,
        Err(err) => panic!("response body was not valid JSON: {err}"),
    };
    (status, raw, json)
}

#[tokio::test]
async fn valid_owner_and_challenger_tokens_authenticate() {
    let (status_b, _, body_b) = send_request(
        "/api/context/identity",
        Some(&format!("Bearer {OWNER_TOKEN}")),
    )
    .await;
    assert_eq!(status_b, StatusCode::OK);
    assert_eq!(body_b["alias"], "TENANT_B");

    let (status_a, _, body_a) = send_request(
        "/api/context/identity",
        Some(&format!("Bearer {CHALLENGER_TOKEN}")),
    )
    .await;
    assert_eq!(status_a, StatusCode::OK);
    assert_eq!(body_a["alias"], "TENANT_A");
}

#[tokio::test]
async fn missing_or_malformed_authorization_returns_401() {
    for (uri, auth) in [
        ("/api/invoices/inv_b_001", None),
        ("/api/invoices/inv_b_001", Some("")),
        ("/api/invoices/inv_b_001", Some("Basic dXNlcjpwYXNz")),
        ("/api/invoices/inv_b_001", Some("Bearer ")),
        ("/api/context/identity", None),
        ("/api/context/environment", None),
    ] {
        let (status, _, body) = send_request(uri, auth).await;
        assert_eq!(status, StatusCode::UNAUTHORIZED, "uri={uri}");
        assert_eq!(body["code"], "UNAUTHORIZED");
    }
}

#[tokio::test]
async fn invalid_token_returns_401_without_echoing_secret() {
    let invalid_secret = "wrong-canary-token-999";
    let (status, raw, body) = send_request(
        "/api/invoices/inv_b_001",
        Some(&format!("Bearer {invalid_secret}")),
    )
    .await;
    assert_eq!(status, StatusCode::UNAUTHORIZED);
    assert_eq!(body["code"], "UNAUTHORIZED");
    assert!(!raw.contains(invalid_secret));
}
