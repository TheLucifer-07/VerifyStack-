use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;
use vs_core::{
    evaluate, ExecutionPlan, ReasonCode, TenantIsolationRule, TransportFailureKind,
    VerificationOutcome, ViolationKind,
};
use vs_transport::{
    LocalFixtureCredentials, LocalFixtureRunner, LocalSecret, LocalTransportConfig,
    TransportConfigError,
};

const VALID_TI_001: &str = include_str!("../../../rules/TI-001.json");
const OWNER_TOKEN: &str = "owner-secret-token";
const CHALLENGER_TOKEN: &str = "challenger-secret-token";

fn ti001_plan() -> ExecutionPlan {
    let rule = TenantIsolationRule::from_json_str(VALID_TI_001)
        .unwrap_or_else(|e| panic!("TI-001 parse failed: {e}"));
    ExecutionPlan::from_rule(&rule).unwrap_or_else(|e| panic!("TI-001 plan failed: {e}"))
}

fn test_creds() -> LocalFixtureCredentials {
    LocalFixtureCredentials {
        owner_token: LocalSecret::new(OWNER_TOKEN.to_owned())
            .unwrap_or_else(|e| panic!("owner token invalid: {e}")),
        challenger_token: LocalSecret::new(CHALLENGER_TOKEN.to_owned())
            .unwrap_or_else(|e| panic!("challenger token invalid: {e}")),
    }
}

fn parse_request_line_and_auth(raw: &str) -> (String, String) {
    let path = raw
        .lines()
        .next()
        .and_then(|line| line.split_whitespace().nth(1))
        .unwrap_or("")
        .to_owned();
    let auth = raw
        .lines()
        .find_map(|line| {
            let (k, v) = line.split_once(':')?;
            if k.eq_ignore_ascii_case("authorization") {
                Some(v.trim().to_owned())
            } else {
                None
            }
        })
        .unwrap_or_default();
    (path, auth)
}

fn json_http_response(status: &str, body: &str) -> Vec<u8> {
    format!(
        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    )
    .into_bytes()
}

fn context_json(actor: &str, rev: &str) -> String {
    if actor == OWNER_TOKEN {
        format!(
            r#"{{"alias":"TENANT_B","subject":"sub_b","tenant_id":"tenant_b","active":true,"fixture_revision":"{rev}","deployment_revision":"demo-v2"}}"#
        )
    } else {
        format!(
            r#"{{"alias":"TENANT_A","subject":"sub_a","tenant_id":"tenant_a","active":true,"fixture_revision":"{rev}","deployment_revision":"demo-v2"}}"#
        )
    }
}

async fn bind_loopback_listener() -> (TcpListener, std::net::SocketAddr) {
    let mut last_err = None;
    for attempt in 0..16 {
        match TcpListener::bind("127.0.0.1:0").await {
            Ok(listener) => {
                let addr = listener
                    .local_addr()
                    .unwrap_or_else(|e| panic!("local_addr failed: {e}"));
                return (listener, addr);
            }
            Err(err) => {
                last_err = Some(err);
                tokio::time::sleep(Duration::from_millis(5 * (attempt + 1))).await;
            }
        }
    }
    for port in 18_300..18_450 {
        if let Ok(listener) = TcpListener::bind(("127.0.0.1", port)).await {
            let addr = listener
                .local_addr()
                .unwrap_or_else(|e| panic!("local_addr failed: {e}"));
            return (listener, addr);
        }
    }
    panic!("bind failed after retries and fallback range: {last_err:?}");
}

async fn read_http_head(stream: &mut tokio::net::TcpStream) -> String {
    let mut buf = Vec::with_capacity(1024);
    let mut tmp = [0u8; 512];
    loop {
        let n = stream.read(&mut tmp).await.unwrap_or(0);
        if n == 0 {
            break;
        }
        buf.extend_from_slice(&tmp[..n]);
        if buf.windows(4).any(|w| w == b"\r\n\r\n") || buf.len() > 8192 {
            break;
        }
    }
    String::from_utf8_lossy(&buf).into_owned()
}

#[test]
fn redacts_secrets_from_origin_errors_and_local_secret_debug() {
    let secret = LocalSecret::new("my-super-secret-canary".to_owned())
        .unwrap_or_else(|e| panic!("secret creation failed: {e}"));
    let dbg_secret = format!("{secret:?}");
    assert!(!dbg_secret.contains("my-super-secret-canary"));
    assert_eq!(dbg_secret, "[REDACTED]");

    let err_creds = LocalTransportConfig::for_local_origin(
        "http://admin:top-secret-pw@127.0.0.1:8081?token=qs-canary#frag-canary",
    )
    .err()
    .unwrap_or_else(|| panic!("expected error for embedded credentials"));
    let msg = err_creds.to_string();
    assert!(!msg.contains("top-secret-pw"), "leaked password: {msg}");
    assert!(!msg.contains("qs-canary"), "leaked query: {msg}");
    assert!(!msg.contains("frag-canary"), "leaked fragment: {msg}");
    assert!(msg.contains("[REDACTED]@"));

    let err_invalid =
        LocalTransportConfig::for_local_origin("http://admin:bad-pw@[broken?tok=leak-tok")
            .err()
            .unwrap_or_else(|| panic!("expected parse error"));
    let msg2 = err_invalid.to_string();
    assert!(!msg2.contains("bad-pw"), "leaked password: {msg2}");
    assert!(!msg2.contains("leak-tok"), "leaked query: {msg2}");

    assert!(matches!(
        LocalSecret::new("   ".to_owned()),
        Err(TransportConfigError::EmptyCredential)
    ));
}

#[tokio::test]
async fn planner_executes_exact_five_probe_sequence_with_bound_actors() {
    let (listener, addr) = bind_loopback_listener().await;
    let log: Arc<Mutex<Vec<(String, String)>>> = Arc::new(Mutex::new(Vec::new()));
    let log_srv = Arc::clone(&log);

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let log_req = Arc::clone(&log_srv);
            tokio::spawn(async move {
                let raw = read_http_head(&mut stream).await;
                let (path, auth) = parse_request_line_and_auth(&raw);
                let token = auth.strip_prefix("Bearer ").unwrap_or("").to_owned();
                if let Ok(mut guard) = log_req.lock() {
                    guard.push((path.clone(), token.clone()));
                }
                let resp = match path.as_str() {
                    "/api/context/identity" => {
                        json_http_response("200 OK", &context_json(&token, "fix-1"))
                    }
                    "/api/invoices/inv_b_001" if token == OWNER_TOKEN => {
                        json_http_response("200 OK", r#"{"id":"inv_b_001"}"#)
                    }
                    "/api/invoices/inv_a_001" if token == CHALLENGER_TOKEN => {
                        json_http_response("200 OK", r#"{"id":"inv_a_001"}"#)
                    }
                    "/api/invoices/inv_b_001" if token == CHALLENGER_TOKEN => {
                        json_http_response("403 Forbidden", r#"{"code":"TENANT_ACCESS_DENIED"}"#)
                    }
                    _ => json_http_response("404 Not Found", r#"{"code":"NOT_FOUND"}"#),
                };
                let _ = stream.write_all(&resp).await;
            });
        }
    });

    let cfg = LocalTransportConfig::for_local_origin(&format!("http://{addr}"))
        .unwrap_or_else(|e| panic!("{e}"));
    let runner = LocalFixtureRunner::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let plan = ti001_plan();
    let creds = test_creds();

    let obs = runner.execute_local_run(&plan, &creds).await;
    let res = evaluate(&plan, &obs);
    assert_eq!(res.outcome, VerificationOutcome::Pass);
    assert_eq!(res.executed_probes, 5);

    let recorded = log
        .lock()
        .unwrap_or_else(|e| panic!("mutex poisoned: {e}"))
        .clone();
    // Pre-context (2) + P1..P5 (5) + Post-context (2) = 9 total bounded operations
    assert_eq!(recorded.len(), 9);
    assert_eq!(
        recorded[0],
        ("/api/context/identity".to_owned(), OWNER_TOKEN.to_owned())
    );
    assert_eq!(
        recorded[1],
        (
            "/api/context/identity".to_owned(),
            CHALLENGER_TOKEN.to_owned()
        )
    );
    // Exact ordered P1..P5 probes:
    assert_eq!(
        recorded[2],
        ("/api/invoices/inv_b_001".to_owned(), OWNER_TOKEN.to_owned())
    );
    assert_eq!(
        recorded[3],
        (
            "/api/invoices/inv_a_001".to_owned(),
            CHALLENGER_TOKEN.to_owned()
        )
    );
    assert_eq!(
        recorded[4],
        (
            "/api/invoices/inv_b_001".to_owned(),
            CHALLENGER_TOKEN.to_owned()
        )
    );
    assert_eq!(
        recorded[5],
        ("/api/invoices/inv_b_001".to_owned(), OWNER_TOKEN.to_owned())
    );
    assert_eq!(
        recorded[6],
        (
            "/api/invoices/inv_a_001".to_owned(),
            CHALLENGER_TOKEN.to_owned()
        )
    );
    assert_eq!(
        recorded[7],
        ("/api/context/identity".to_owned(), OWNER_TOKEN.to_owned())
    );
    assert_eq!(
        recorded[8],
        (
            "/api/context/identity".to_owned(),
            CHALLENGER_TOKEN.to_owned()
        )
    );

    srv.abort();
}

#[tokio::test]
async fn p3_never_executes_when_p1_positive_control_fails() {
    let (listener, addr) = bind_loopback_listener().await;
    let paths: Arc<Mutex<Vec<String>>> = Arc::new(Mutex::new(Vec::new()));
    let paths_srv = Arc::clone(&paths);

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let paths_req = Arc::clone(&paths_srv);
            tokio::spawn(async move {
                let raw = read_http_head(&mut stream).await;
                let (path, auth) = parse_request_line_and_auth(&raw);
                let token = auth.strip_prefix("Bearer ").unwrap_or("").to_owned();
                if let Ok(mut guard) = paths_req.lock() {
                    guard.push(format!("{token}:{path}"));
                }
                let resp = match path.as_str() {
                    "/api/context/identity" => {
                        json_http_response("200 OK", &context_json(&token, "fix-1"))
                    }
                    // Owner positive control returns unexpected 500
                    "/api/invoices/inv_b_001" if token == OWNER_TOKEN => {
                        json_http_response("500 Internal Server Error", r#"{"error":"boom"}"#)
                    }
                    _ => json_http_response("200 OK", r#"{"id":"inv_a_001"}"#),
                };
                let _ = stream.write_all(&resp).await;
            });
        }
    });

    let cfg = LocalTransportConfig::for_local_origin(&format!("http://{addr}"))
        .unwrap_or_else(|e| panic!("{e}"));
    let runner = LocalFixtureRunner::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let plan = ti001_plan();
    let creds = test_creds();

    let obs = runner.execute_local_run(&plan, &creds).await;
    let res = evaluate(&plan, &obs);
    assert_eq!(res.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res.reason, ReasonCode::InvalidContext);
    assert_eq!(res.executed_probes, 1);

    let recorded = paths.lock().unwrap_or_else(|e| panic!("{e}")).clone();
    assert!(!recorded
        .iter()
        .any(|entry| entry == &format!("{CHALLENGER_TOKEN}:/api/invoices/inv_b_001")));

    srv.abort();
}

#[tokio::test]
async fn slow_drip_response_enforces_single_probe_timeout_and_preserves_200_status() {
    let (listener, addr) = bind_loopback_listener().await;

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            tokio::spawn(async move {
                let raw = read_http_head(&mut stream).await;
                let (path, auth) = parse_request_line_and_auth(&raw);
                let token = auth.strip_prefix("Bearer ").unwrap_or("");
                if path == "/api/context/identity" {
                    let _ = stream
                        .write_all(&json_http_response("200 OK", &context_json(token, "fix-1")))
                        .await;
                } else if path == "/api/invoices/inv_b_001" && token == CHALLENGER_TOKEN {
                    // Send 200 OK headers then drip small chunks every 250ms past probe_timeout (600ms)
                    let headers = "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nTransfer-Encoding: chunked\r\nConnection: close\r\n\r\n";
                    let _ = stream.write_all(headers.as_bytes()).await;
                    for _ in 0..8 {
                        let _ = stream.write_all(b"4\r\n{\"a\"\r\n").await;
                        tokio::time::sleep(Duration::from_millis(250)).await;
                    }
                } else if path == "/api/invoices/inv_a_001" {
                    let _ = stream
                        .write_all(&json_http_response("200 OK", r#"{"id":"inv_a_001"}"#))
                        .await;
                } else {
                    let _ = stream
                        .write_all(&json_http_response("200 OK", r#"{"id":"inv_b_001"}"#))
                        .await;
                }
            });
        }
    });

    let mut cfg = LocalTransportConfig::for_local_origin(&format!("http://{addr}"))
        .unwrap_or_else(|e| panic!("{e}"));
    cfg.probe_timeout = Duration::from_millis(600);
    cfg.run_deadline = Duration::from_secs(10);
    let runner = LocalFixtureRunner::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let plan = ti001_plan();
    let creds = test_creds();

    let started = Instant::now();
    let obs = runner.execute_local_run(&plan, &creds).await;
    let elapsed = started.elapsed();

    assert!(
        elapsed < Duration::from_millis(1600),
        "slow-drip must stop near 600ms probe_timeout, took {elapsed:?}"
    );
    assert_eq!(obs.probes.len(), 3);
    assert_eq!(obs.probes[2].status, Some(200));
    assert_eq!(
        obs.probes[2].transport_error,
        Some(TransportFailureKind::Timeout)
    );

    let res = evaluate(&plan, &obs);
    assert_eq!(res.outcome, VerificationOutcome::Error);
    assert_eq!(res.reason, ReasonCode::ExecutionTimeout);
    assert!(res.observed_violation);
    assert_eq!(
        res.violation_kind,
        Some(ViolationKind::DenialStatusViolation)
    );

    srv.abort();
}

#[tokio::test]
async fn duplicate_content_encoding_or_content_type_prevents_pass_and_redirects_classify_correctly()
{
    // Test 1: Duplicate Content-Encoding (identity + gzip) -> InspectionIncomplete -> INCONCLUSIVE (never PASS)
    let (listener, addr) = bind_loopback_listener().await;
    let mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("dup_enc"));
    let mode_srv = Arc::clone(&mode);

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let m = *mode_srv.lock().unwrap_or_else(|e| panic!("{e}"));
            tokio::spawn(async move {
                let raw = read_http_head(&mut stream).await;
                let (path, auth) = parse_request_line_and_auth(&raw);
                let token = auth.strip_prefix("Bearer ").unwrap_or("");
                if path == "/api/context/identity" {
                    let _ = stream
                        .write_all(&json_http_response("200 OK", &context_json(token, "fix-1")))
                        .await;
                } else if path == "/api/invoices/inv_b_001" && token == CHALLENGER_TOKEN {
                    let resp = match m {
                        "dup_enc" => {
                            let body = r#"{"code":"TENANT_ACCESS_DENIED"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Encoding: identity\r\nContent-Encoding: gzip\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .into_bytes()
                        }
                        "dup_ct" => {
                            let body = r#"{"code":"TENANT_ACCESS_DENIED"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Type: text/html\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .into_bytes()
                        }
                        "ext_redirect" => {
                            b"HTTP/1.1 302 Found\r\nLocation: https://evil.example/steal\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                        }
                        _ => {
                            b"HTTP/1.1 304 Not Modified\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                        }
                    };
                    let _ = stream.write_all(&resp).await;
                } else if path == "/api/invoices/inv_a_001" {
                    let _ = stream
                        .write_all(&json_http_response("200 OK", r#"{"id":"inv_a_001"}"#))
                        .await;
                } else {
                    let _ = stream
                        .write_all(&json_http_response("200 OK", r#"{"id":"inv_b_001"}"#))
                        .await;
                }
            });
        }
    });

    let cfg = LocalTransportConfig::for_local_origin(&format!("http://{addr}"))
        .unwrap_or_else(|e| panic!("{e}"));
    let runner = LocalFixtureRunner::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let plan = ti001_plan();
    let creds = test_creds();

    let obs_dup_enc = runner.execute_local_run(&plan, &creds).await;
    let res_dup_enc = evaluate(&plan, &obs_dup_enc);
    assert_eq!(res_dup_enc.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_dup_enc.reason, ReasonCode::InspectionIncomplete);

    *mode.lock().unwrap_or_else(|e| panic!("{e}")) = "dup_ct";
    let obs_dup_ct = runner.execute_local_run(&plan, &creds).await;
    let res_dup_ct = evaluate(&plan, &obs_dup_ct);
    assert_eq!(res_dup_ct.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_dup_ct.reason, ReasonCode::InspectionIncomplete);

    *mode.lock().unwrap_or_else(|e| panic!("{e}")) = "ext_redirect";
    let obs_redir = runner.execute_local_run(&plan, &creds).await;
    let res_redir = evaluate(&plan, &obs_redir);
    assert_eq!(res_redir.outcome, VerificationOutcome::Error);
    assert_eq!(res_redir.reason, ReasonCode::PolicyBlocked);

    *mode.lock().unwrap_or_else(|e| panic!("{e}")) = "ordinary_304";
    let obs_304 = runner.execute_local_run(&plan, &creds).await;
    let res_304 = evaluate(&plan, &obs_304);
    assert_eq!(res_304.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_304.reason, ReasonCode::UnexpectedResponse);

    srv.abort();
}

#[tokio::test]
async fn cooperative_cancellation_stops_remaining_probes_and_returns_error() {
    let (listener, addr) = bind_loopback_listener().await;
    let probe_count = Arc::new(Mutex::new(0usize));
    let count_srv = Arc::clone(&probe_count);
    let (cancel_tx, cancel_rx) = watch::channel(false);
    let cancel_trigger = cancel_tx.clone();

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let c_srv = Arc::clone(&count_srv);
            let trig = cancel_trigger.clone();
            tokio::spawn(async move {
                let raw = read_http_head(&mut stream).await;
                let (path, auth) = parse_request_line_and_auth(&raw);
                let token = auth.strip_prefix("Bearer ").unwrap_or("");
                if path == "/api/context/identity" {
                    let _ = stream
                        .write_all(&json_http_response("200 OK", &context_json(token, "fix-1")))
                        .await;
                    return;
                }
                if let Ok(mut g) = c_srv.lock() {
                    *g += 1;
                }
                let body = if path == "/api/invoices/inv_a_001" {
                    // Cancel right as P2 responds so P3..P5 never run!
                    let _ = trig.send(true);
                    r#"{"id":"inv_a_001"}"#
                } else {
                    r#"{"id":"inv_b_001"}"#
                };
                let _ = stream.write_all(&json_http_response("200 OK", body)).await;
            });
        }
    });

    let cfg = LocalTransportConfig::for_local_origin(&format!("http://{addr}"))
        .unwrap_or_else(|e| panic!("{e}"));
    let runner = LocalFixtureRunner::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let plan = ti001_plan();
    let creds = test_creds();

    let obs = runner
        .execute_local_run_with_cancel(&plan, &creds, cancel_rx)
        .await;
    let res = evaluate(&plan, &obs);
    assert_eq!(res.outcome, VerificationOutcome::Error);
    assert_eq!(res.reason, ReasonCode::TransportFailed);
    assert!(obs.probes.len() < 5, "cancellation must stop later probes");
    let count_val = *probe_count.lock().unwrap_or_else(|e| panic!("{e}"));
    assert!(
        count_val <= 2,
        "at most P1 & P2 should have fired before cancel, fired {count_val}"
    );

    drop(cancel_tx);
    srv.abort();
}

#[tokio::test]
async fn transport_enforces_header_body_caps_same_origin_302_and_empty_encodings() {
    let (listener, addr) = bind_loopback_listener().await;
    let mode: Arc<Mutex<&'static str>> = Arc::new(Mutex::new("big_headers"));
    let mode_srv = Arc::clone(&mode);

    let srv = tokio::spawn(async move {
        while let Ok((mut stream, _)) = listener.accept().await {
            let m = *mode_srv.lock().unwrap_or_else(|e| panic!("{e}"));
            tokio::spawn(async move {
                let raw = read_http_head(&mut stream).await;
                let (path, auth) = parse_request_line_and_auth(&raw);
                let token = auth.strip_prefix("Bearer ").unwrap_or("");
                if path == "/api/context/identity" {
                    if m == "bad_ctx_status" && token == CHALLENGER_TOKEN {
                        let _ = stream
                            .write_all(&json_http_response(
                                "401 Unauthorized",
                                &context_json(token, "fix-1"),
                            ))
                            .await;
                    } else {
                        let body = if m == "bad_ctx" && token == CHALLENGER_TOKEN {
                            r#"{"wrong":"shape"}"#.to_owned()
                        } else {
                            context_json(token, "fix-1")
                        };
                        let _ = stream.write_all(&json_http_response("200 OK", &body)).await;
                    }
                } else if path == "/api/invoices/inv_b_001" && token == CHALLENGER_TOKEN {
                    let resp = match m {
                        "exact_headers_ok" => {
                            let body = r#"{"code":"TENANT_ACCESS_DENIED"}"#;
                            // Header names+values without x-pad = 12+16 + 14+2 + 10+5 + 5(x-pad) = 64 -> 16320 pad hits 16384 exact!
                            let pad = "x".repeat(16_320);
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nX-Pad: {pad}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .into_bytes()
                        }
                        "big_headers" => {
                            let body = r#"{"code":"TENANT_ACCESS_DENIED"}"#;
                            let pad = "x".repeat(16_321);
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nX-Pad: {pad}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .into_bytes()
                        }
                        "exact_body_ok" => {
                            let pad = "a".repeat(65_536 - 40);
                            let body = format!(r#"{{"code":"TENANT_ACCESS_DENIED","pad":"{pad}"}}"#);
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Encoding: identity\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .into_bytes()
                        }
                        "big_body" => {
                            let pad = "a".repeat(65_537 - 40);
                            let body = format!(r#"{{"code":"TENANT_ACCESS_DENIED","pad":"{pad}"}}"#);
                            json_http_response("403 Forbidden", &body)
                        }
                        "wrong_denial_code" => {
                            json_http_response("403 Forbidden", r#"{"code":"OTHER_REASON"}"#)
                        }
                        "empty_ce" => {
                            let body = r#"{"code":"TENANT_ACCESS_DENIED"}"#;
                            format!(
                                "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Encoding:\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                body.len()
                            )
                            .into_bytes()
                        }
                        "same_origin_302_exact_headers" => {
                            // location+/login (14) + content-length+0 (15) + connection+close (15) + x-pad (5) = 49 -> 16335 pad = 16384
                            let pad = "x".repeat(16_335);
                            format!(
                                "HTTP/1.1 302 Found\r\nLocation: /login\r\nX-Pad: {pad}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            )
                            .into_bytes()
                        }
                        "same_origin_302_big_headers" => {
                            let pad = "x".repeat(16_336);
                            format!(
                                "HTTP/1.1 302 Found\r\nLocation: /login\r\nX-Pad: {pad}\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                            )
                            .into_bytes()
                        }
                        "cred_loc_302" => {
                            format!(
                                "HTTP/1.1 302 Found\r\nLocation: http://user@127.0.0.1:{}/x\r\nContent-Length: 0\r\nConnection: close\r\n\r\n",
                                addr.port()
                            )
                            .into_bytes()
                        }
                        _ => {
                            b"HTTP/1.1 302 Found\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_vec()
                        }
                    };
                    let _ = stream.write_all(&resp).await;
                } else if path == "/api/invoices/inv_a_001" {
                    let _ = stream
                        .write_all(&json_http_response("200 OK", r#"{"id":"inv_a_001"}"#))
                        .await;
                } else {
                    let _ = stream
                        .write_all(&json_http_response("200 OK", r#"{"id":"inv_b_001"}"#))
                        .await;
                }
            });
        }
    });

    assert!(LocalTransportConfig::for_local_origin("ftp://127.0.0.1:8081").is_err());
    assert!(LocalTransportConfig::for_local_origin("http://[::1]:8081").is_ok());

    for (bad_origin, expect_cred_redact) in [
        ("http://127.0.0.1:8081?token=qs-only-canary", false),
        ("http://127.0.0.1:8081#frag-only-canary", false),
        ("http://user-only-canary@127.0.0.1:8081", true),
        ("http://:pw-only-canary@127.0.0.1:8081", true),
        ("http://127.0.0.1:8081/extra", false),
    ] {
        let err = LocalTransportConfig::for_local_origin(bad_origin)
            .err()
            .unwrap_or_else(|| panic!("{bad_origin} must fail"));
        let msg = err.to_string();
        assert!(!msg.contains("canary"), "canary leaked in {msg}");
        assert_eq!(
            msg.contains("[REDACTED]@"),
            expect_cred_redact,
            "unexpected credential redaction state in {msg}"
        );
    }

    let mut cfg = LocalTransportConfig::for_local_origin(&format!("http://{addr}"))
        .unwrap_or_else(|e| panic!("{e}"));
    cfg.probe_timeout = Duration::from_secs(2);
    let runner = LocalFixtureRunner::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let plan = ti001_plan();
    let creds = test_creds();

    for (label, expected_outcome, expected_reason) in [
        (
            "exact_headers_ok",
            VerificationOutcome::Pass,
            ReasonCode::ExpectedDenialObserved,
        ),
        (
            "big_headers",
            VerificationOutcome::Inconclusive,
            ReasonCode::InspectionIncomplete,
        ),
        (
            "exact_body_ok",
            VerificationOutcome::Pass,
            ReasonCode::ExpectedDenialObserved,
        ),
        (
            "big_body",
            VerificationOutcome::Inconclusive,
            ReasonCode::InspectionIncomplete,
        ),
        (
            "wrong_denial_code",
            VerificationOutcome::Inconclusive,
            ReasonCode::UnexpectedResponse,
        ),
        (
            "empty_ce",
            VerificationOutcome::Inconclusive,
            ReasonCode::InspectionIncomplete,
        ),
        (
            "same_origin_302_exact_headers",
            VerificationOutcome::Inconclusive,
            ReasonCode::UnexpectedResponse,
        ),
        (
            "same_origin_302_big_headers",
            VerificationOutcome::Inconclusive,
            ReasonCode::InspectionIncomplete,
        ),
        (
            "cred_loc_302",
            VerificationOutcome::Error,
            ReasonCode::PolicyBlocked,
        ),
        (
            "missing_loc_302",
            VerificationOutcome::Error,
            ReasonCode::PolicyBlocked,
        ),
        (
            "bad_ctx",
            VerificationOutcome::Inconclusive,
            ReasonCode::InvalidContext,
        ),
        (
            "bad_ctx_status",
            VerificationOutcome::Inconclusive,
            ReasonCode::InvalidContext,
        ),
    ] {
        *mode.lock().unwrap_or_else(|e| panic!("{e}")) = label;
        let obs = runner.execute_local_run(&plan, &creds).await;
        let res = evaluate(&plan, &obs);
        assert_eq!(res.outcome, expected_outcome, "scenario {label}");
        assert_eq!(res.reason, expected_reason, "scenario {label}");
    }

    // Invalid plan stops cleanly with PolicyBlocked without issuing network requests.
    let mut bad_plan = plan;
    bad_plan.pre_context_required = false;
    let obs_bad = runner.execute_local_run(&bad_plan, &creds).await;
    assert_eq!(
        obs_bad.context.pre_error,
        Some(TransportFailureKind::PolicyBlocked)
    );

    srv.abort();
}
