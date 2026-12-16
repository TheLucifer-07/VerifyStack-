mod common;

use std::collections::BTreeSet;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vs_core::{
    evaluate, ReasonCode, RelativePath, TransportFailureKind, VerificationOutcome, ViolationKind,
};
use vs_transport::{
    ActorCredentials, AppEnvironment, ApprovalState, CancellationSource, CancellationToken,
    ExecutionLimits, ExecutionProfile, LocalSecret, ProbeTransport, ProbeTransportConfig,
    TargetApproval, TargetApprovalId, TargetOrigin, TargetVersion, TransportPolicy,
};

fn build_policy(origin_url: &str) -> TransportPolicy {
    let origin = TargetOrigin::parse_for_profile(origin_url, ExecutionProfile::Local)
        .unwrap_or_else(|e| panic!("{e}"));
    let mut paths = BTreeSet::new();
    paths.insert("/api/context/identity".to_owned());
    paths.insert("/api/invoices/inv_b_001".to_owned());
    paths.insert("/api/invoices/inv_a_001".to_owned());

    let approval = TargetApproval {
        approval_id: TargetApprovalId::parse("appr-deadline-test")
            .unwrap_or_else(|e| panic!("{e}")),
        version: TargetVersion::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::Local,
        origin,
        allowed_paths: paths,
        expires_at_epoch_secs: u64::MAX,
        state: ApprovalState::Active,
    };
    TransportPolicy::from_approval(&approval, 1, None, None).unwrap_or_else(|e| panic!("{e}"))
}

fn test_creds() -> ActorCredentials {
    ActorCredentials {
        owner_token: LocalSecret::new("owner-canary-rel-001".to_owned())
            .unwrap_or_else(|e| panic!("{e}")),
        challenger_token: LocalSecret::new("chal-canary-rel-002".to_owned())
            .unwrap_or_else(|e| panic!("{e}")),
    }
}

async fn read_head(stream: &mut tokio::net::TcpStream) -> String {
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

#[tokio::test]
async fn shared_monotonic_run_deadline_prevents_reset_across_probes() {
    let (listener, addr) = common::bind_loopback().await;
    let probe_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&probe_hits);

    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let h = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let raw = read_head(&mut s).await;
                let path = raw
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let auth = raw
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                            .map(|(_, v)| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                if path == "/api/context/identity" {
                    let body = if auth == "Bearer owner-canary-rel-001" {
                        r#"{"alias":"TENANT_B","subject":"sub_b","tenant_id":"tenant_b","active":true,"fixture_revision":"rev1","deployment_revision":"dep1"}"#
                    } else {
                        r#"{"alias":"TENANT_A","subject":"sub_a","tenant_id":"tenant_a","active":true,"fixture_revision":"rev1","deployment_revision":"dep1"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    return;
                }

                h.fetch_add(1, Ordering::Relaxed);
                // Sleep 260ms on every data probe: per-probe budget is 500ms, whole-run budget is 750ms.
                // If whole-run deadline wasn't shared monotonically, all 5 probes would finish (~1300ms).
                tokio::time::sleep(Duration::from_millis(260)).await;
                let body = if path == "/api/invoices/inv_a_001" {
                    r#"{"id":"inv_a_001"}"#
                } else {
                    r#"{"id":"inv_b_001"}"#
                };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let policy = build_policy(&format!("http://{addr}"));
    let mut cfg = ProbeTransportConfig::new(policy.clone(), AppEnvironment::Local);
    cfg.limits = ExecutionLimits {
        connect_timeout: Duration::from_secs(2),
        probe_timeout: Duration::from_millis(500),
        run_deadline: Duration::from_millis(750),
        ..ExecutionLimits::default()
    };
    let transport = ProbeTransport::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let plan = common::ti001_plan();
    let ident_path =
        RelativePath::parse("ident", "/api/context/identity").unwrap_or_else(|e| panic!("{e}"));

    let started = std::time::Instant::now();
    let obs = transport
        .execute_verified_run(
            policy.approved_target(),
            &plan,
            &test_creds(),
            &ident_path,
            &CancellationToken::never(),
        )
        .await;
    let elapsed = started.elapsed();

    let eval = evaluate(&plan, &obs);
    assert_eq!(eval.outcome, VerificationOutcome::Error);
    assert_eq!(eval.reason, ReasonCode::ExecutionTimeout);
    assert!(
        probe_hits.load(Ordering::Relaxed) < 5,
        "shared deadline must abort before all 5 slow probes complete"
    );
    assert!(
        elapsed < Duration::from_millis(1200),
        "elapsed {elapsed:?} exceeded shared deadline bound"
    );

    srv.abort();
}

#[tokio::test]
async fn cancellation_before_and_after_p3_violation_behaves_correctly() {
    let policy = build_policy("http://127.0.0.1:1");
    let transport = ProbeTransport::new(ProbeTransportConfig::new(
        policy.clone(),
        AppEnvironment::Local,
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let plan = common::ti001_plan();
    let ident_path =
        RelativePath::parse("ident", "/api/context/identity").unwrap_or_else(|e| panic!("{e}"));

    // 1. Cancelled BEFORE run -> 0 HTTP requests dispatched
    let (src, tok) = CancellationSource::new();
    src.cancel();
    let obs_pre_cancel = transport
        .execute_verified_run(
            policy.approved_target(),
            &plan,
            &test_creds(),
            &ident_path,
            &tok,
        )
        .await;
    assert_eq!(transport.metrics_snapshot().requests_attempted, 0);
    assert!(obs_pre_cancel.probes.is_empty());

    // 2. Cancelled BETWEEN P3 (200 + canary disclosure) and P4 -> preserves ViolationKind::ProtectedMarker!
    let (listener, addr) = common::bind_loopback().await;
    let (cancel_tx, cancel_rx) = CancellationSource::new();
    let tx_srv = cancel_tx.clone();
    let post_cancel_hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&post_cancel_hits);

    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            let trig = tx_srv.clone();
            let hits = Arc::clone(&hits_srv);
            tokio::spawn(async move {
                let raw = read_head(&mut s).await;
                let path = raw
                    .lines()
                    .next()
                    .and_then(|l| l.split_whitespace().nth(1))
                    .unwrap_or("");
                let auth = raw
                    .lines()
                    .find_map(|l| {
                        l.split_once(':')
                            .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                            .map(|(_, v)| v.trim().to_owned())
                    })
                    .unwrap_or_default();
                if path == "/api/context/identity" {
                    let body = if auth == "Bearer owner-canary-rel-001" {
                        r#"{"alias":"TENANT_B","subject":"sub_b","tenant_id":"tenant_b","active":true,"fixture_revision":"rev1","deployment_revision":"dep1"}"#
                    } else {
                        r#"{"alias":"TENANT_A","subject":"sub_a","tenant_id":"tenant_a","active":true,"fixture_revision":"rev1","deployment_revision":"dep1"}"#
                    };
                    let resp = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                    return;
                }
                let n = hits.fetch_add(1, Ordering::Relaxed) + 1;
                if n >= 4 {
                    // Cancel mid-flight on P4 right after P3 violation completed cleanly!
                    trig.cancel();
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    return;
                }
                let body =
                    if path == "/api/invoices/inv_b_001" && auth == "Bearer chal-canary-rel-002" {
                        r#"{"id":"inv_b_001","protected_marker":"synthetic-b-canary-001"}"#
                    } else if path == "/api/invoices/inv_a_001" {
                        r#"{"id":"inv_a_001"}"#
                    } else {
                        r#"{"id":"inv_b_001"}"#
                    };
                let resp = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                    body.len()
                );
                let _ = s.write_all(resp.as_bytes()).await;
                let _ = s.shutdown().await;
            });
        }
    });

    let vuln_pol = build_policy(&format!("http://{addr}"));
    let vuln_tr = ProbeTransport::new(ProbeTransportConfig::new(
        vuln_pol.clone(),
        AppEnvironment::Local,
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let obs_cancel_after_p3 = vuln_tr
        .execute_verified_run(
            vuln_pol.approved_target(),
            &plan,
            &test_creds(),
            &ident_path,
            &cancel_rx,
        )
        .await;
    let res = evaluate(&plan, &obs_cancel_after_p3);
    assert_eq!(res.outcome, VerificationOutcome::Error);
    assert!(res.observed_violation);
    assert_eq!(res.violation_kind, Some(ViolationKind::ProtectedMarker));
    assert_eq!(post_cancel_hits.load(Ordering::Relaxed), 4); // P4 triggered cancel mid-flight; P5 never dispatched

    srv.abort();
}

#[tokio::test]
async fn repeat_30x_secure_and_vulnerable_through_centralized_transport_record_exact_requests() {
    async fn run_fixture_mode(vulnerable: bool) -> (u64, u64) {
        let (listener, addr) = common::bind_loopback().await;
        let srv = tokio::spawn(async move {
            while let Ok((mut s, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let raw = read_head(&mut s).await;
                    let path = raw
                        .lines()
                        .next()
                        .and_then(|l| l.split_whitespace().nth(1))
                        .unwrap_or("");
                    let auth = raw
                        .lines()
                        .find_map(|l| {
                            l.split_once(':')
                                .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                                .map(|(_, v)| v.trim().to_owned())
                        })
                        .unwrap_or_default();
                    let (status, body) = match path {
                        "/api/context/identity" if auth == "Bearer owner-canary-rel-001" => (
                            "200 OK",
                            r#"{"alias":"TENANT_B","subject":"sub_b","tenant_id":"tenant_b","active":true,"fixture_revision":"rev1","deployment_revision":"dep1"}"#,
                        ),
                        "/api/context/identity" => (
                            "200 OK",
                            r#"{"alias":"TENANT_A","subject":"sub_a","tenant_id":"tenant_a","active":true,"fixture_revision":"rev1","deployment_revision":"dep1"}"#,
                        ),
                        "/api/invoices/inv_b_001" if auth == "Bearer owner-canary-rel-001" => {
                            ("200 OK", r#"{"id":"inv_b_001"}"#)
                        }
                        "/api/invoices/inv_a_001" if auth == "Bearer chal-canary-rel-002" => {
                            ("200 OK", r#"{"id":"inv_a_001"}"#)
                        }
                        "/api/invoices/inv_b_001" if !vulnerable => {
                            ("403 Forbidden", r#"{"code":"TENANT_ACCESS_DENIED"}"#)
                        }
                        "/api/invoices/inv_b_001" => (
                            "200 OK",
                            r#"{"id":"inv_b_001","protected_marker":"synthetic-b-canary-001"}"#,
                        ),
                        _ => ("404 Not Found", r#"{"code":"NOT_FOUND"}"#),
                    };
                    let resp = format!(
                        "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                        body.len()
                    );
                    let _ = s.write_all(resp.as_bytes()).await;
                });
            }
        });

        let pol = build_policy(&format!("http://{addr}"));
        let tr = ProbeTransport::new(ProbeTransportConfig::new(
            pol.clone(),
            AppEnvironment::Local,
        ))
        .unwrap_or_else(|e| panic!("{e}"));
        let plan = common::ti001_plan();
        let ident_path =
            RelativePath::parse("ident", "/api/context/identity").unwrap_or_else(|e| panic!("{e}"));

        for _ in 0..30 {
            let obs = tr
                .execute_verified_run(
                    pol.approved_target(),
                    &plan,
                    &test_creds(),
                    &ident_path,
                    &CancellationToken::never(),
                )
                .await;
            let eval = evaluate(&plan, &obs);
            if !vulnerable {
                assert_eq!(eval.outcome, VerificationOutcome::Pass);
            } else {
                assert_eq!(eval.outcome, VerificationOutcome::Fail);
                assert_eq!(eval.violation_kind, Some(ViolationKind::ProtectedMarker));
            }
            assert!(
                !format!("{obs:?}").contains("owner-canary-rel-001")
                    && !format!("{obs:?}").contains("chal-canary-rel-002")
            );
        }
        let m = tr.metrics_snapshot();
        assert_eq!(m.requests_blocked, 0);
        assert_eq!(m.redirects_detected, 0);
        srv.abort();
        // Each run makes: 2 pre-context + 5 probes + 2 post-context = 9 GET requests -> 30 * 9 = 270
        (m.requests_attempted, m.bytes_consumed)
    }

    let (sec_reqs, sec_bytes) = run_fixture_mode(false).await;
    assert_eq!(sec_reqs, 270);
    assert!(sec_bytes > 0);

    let (vuln_reqs, vuln_bytes) = run_fixture_mode(true).await;
    assert_eq!(vuln_reqs, 270);
    assert!(vuln_bytes > 0);
}

#[tokio::test]
async fn connection_timeout_and_connection_refused_classify_as_error() {
    let (listener, dead_addr) = common::bind_loopback().await;
    drop(listener);
    let policy = build_policy(&format!("http://{dead_addr}"));
    let mut cfg = ProbeTransportConfig::new(policy.clone(), AppEnvironment::Local);
    cfg.limits.connect_timeout = Duration::from_millis(150);
    cfg.limits.probe_timeout = Duration::from_millis(250);
    let tr = ProbeTransport::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let plan = common::ti001_plan();
    let ident_path =
        RelativePath::parse("ident", "/api/context/identity").unwrap_or_else(|e| panic!("{e}"));
    let obs = tr
        .execute_verified_run(
            policy.approved_target(),
            &plan,
            &test_creds(),
            &ident_path,
            &CancellationToken::never(),
        )
        .await;
    let res = evaluate(&plan, &obs);
    assert_eq!(res.outcome, VerificationOutcome::Error);
    assert!(matches!(
        obs.context.pre_error,
        Some(TransportFailureKind::NetworkError | TransportFailureKind::Timeout)
    ));
}
