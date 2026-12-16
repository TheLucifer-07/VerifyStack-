mod common;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};
use vs_core::{evaluate, ReasonCode, RelativePath, VerificationOutcome};
use vs_transport::{
    AppEnvironment, ApprovalState, CancellationToken, ExecutionLimits, ExecutionProfile,
    LocalSecret, PolicyViolation, ProbeMethod, ProbeTransport, ProbeTransportConfig, RunDeadline,
    StaticDnsLookup, TargetApproval, TargetApprovalId, TargetOrigin, TargetVersion, TlsTrustConfig,
    TransportError, TransportPolicy,
};

fn build_local_policy(origin_url: &str) -> TransportPolicy {
    let origin = TargetOrigin::parse_for_profile(origin_url, ExecutionProfile::Local)
        .unwrap_or_else(|e| panic!("{e}"));
    let mut paths = BTreeSet::new();
    paths.insert("/api/context/identity".to_owned());
    paths.insert("/api/invoices/inv_b_001".to_owned());
    paths.insert("/api/invoices/inv_a_001".to_owned());

    let approval = TargetApproval {
        approval_id: TargetApprovalId::parse("appr-http-tls-test")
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

async fn read_head(stream: &mut (impl AsyncReadExt + Unpin)) -> String {
    let mut buf = Vec::with_capacity(2048);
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
fn non_get_methods_are_rejected_and_secrets_never_appear_in_errors() {
    for bad in [
        "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE", "CONNECT", "",
    ] {
        assert!(matches!(
            ProbeMethod::parse(bad),
            Err(TransportError::UnsupportedMethod)
        ));
    }
    assert_eq!(ProbeMethod::parse("GET").ok(), Some(ProbeMethod::Get));
    assert_eq!(ProbeMethod::parse("get").ok(), Some(ProbeMethod::Get));

    let secret = LocalSecret::new("CANARY-SECRET-DO-NOT-PRINT-999".to_owned())
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!format!("{secret:?}").contains("CANARY-SECRET"));
}

#[tokio::test]
async fn redirect_destination_and_rogue_proxy_receive_zero_requests_no_cookies_no_retries() {
    let (target_listener, target_addr) = common::bind_loopback().await;
    let (redir_listener, redir_addr) = common::bind_loopback().await;
    let (proxy_listener, proxy_addr) = common::bind_loopback().await;

    let redir_hits = Arc::new(AtomicUsize::new(0));
    let redir_hits_srv = Arc::clone(&redir_hits);
    let redir_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = redir_listener.accept().await {
            redir_hits_srv.fetch_add(1, Ordering::Relaxed);
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\n{}")
                .await;
        }
    });

    let proxy_hits = Arc::new(AtomicUsize::new(0));
    let proxy_hits_srv = Arc::clone(&proxy_hits);
    let proxy_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = proxy_listener.accept().await {
            proxy_hits_srv.fetch_add(1, Ordering::Relaxed);
            let _ = s
                .write_all(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
                .await;
        }
    });

    // Inject HTTP_PROXY + HTTPS_PROXY env vars to verify `.no_proxy()` ignores inherited system proxies.
    let prev_http_proxy = std::env::var_os("HTTP_PROXY");
    let prev_https_proxy = std::env::var_os("HTTPS_PROXY");
    std::env::set_var("HTTP_PROXY", format!("http://{proxy_addr}"));
    std::env::set_var("HTTPS_PROXY", format!("http://{proxy_addr}"));

    let captured_requests = Arc::new(Mutex::new(Vec::<String>::new()));
    let cap_srv = Arc::clone(&captured_requests);
    let redir_dest_url = format!("http://{redir_addr}/evil");
    let redir_mode = Arc::new(AtomicUsize::new(0));
    let rm_srv = Arc::clone(&redir_mode);

    let target_srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = target_listener.accept().await {
            let cap = Arc::clone(&cap_srv);
            let mode = rm_srv.load(Ordering::Relaxed);
            let loc = redir_dest_url.clone();
            tokio::spawn(async move {
                let raw = read_head(&mut s).await;
                if let Ok(mut g) = cap.lock() {
                    g.push(raw.clone());
                }
                let resp = match mode {
                    0 => format!(
                        "HTTP/1.1 302 Found\r\nLocation: {loc}\r\nSet-Cookie: session=canary-cookie-123\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
                    ),
                    1 => "HTTP/1.1 200 OK\r\nSet-Cookie: session=canary-cookie-123\r\nContent-Type: application/json\r\nContent-Length: 16\r\nConnection: close\r\n\r\n{\"id\":\"inv_b_1\"}".to_owned(),
                    _ => "HTTP/1.1 503 Service Unavailable\r\nContent-Type: application/json\r\nContent-Length: 2\r\nConnection: close\r\n\r\n{}".to_owned(),
                };
                let _ = s.write_all(resp.as_bytes()).await;
            });
        }
    });

    let policy = build_local_policy(&format!("http://{target_addr}"));
    let mut cfg = ProbeTransportConfig::new(policy.clone(), AppEnvironment::Local);
    cfg.limits = ExecutionLimits {
        connect_timeout: Duration::from_secs(2),
        probe_timeout: Duration::from_secs(2),
        run_deadline: Duration::from_secs(10),
        ..ExecutionLimits::default()
    };
    let transport = ProbeTransport::new(cfg).unwrap_or_else(|e| panic!("{e}"));

    // Restore proxy env immediately after building client
    match prev_http_proxy {
        Some(v) => std::env::set_var("HTTP_PROXY", v),
        None => std::env::remove_var("HTTP_PROXY"),
    }
    match prev_https_proxy {
        Some(v) => std::env::set_var("HTTPS_PROXY", v),
        None => std::env::remove_var("HTTPS_PROXY"),
    }

    let req_target = policy
        .approved_target()
        .authorize_request_target(
            &RelativePath::parse("path", "/api/invoices/inv_b_001")
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    let owner_canary =
        LocalSecret::new("CANARY-OWNER-HEADER-XYZ".to_owned()).unwrap_or_else(|e| panic!("{e}"));
    let deadline = RunDeadline::start(Duration::from_secs(10));
    let cancel = CancellationToken::never();

    // Mode 0: cross-origin redirect -> RedirectPolicyViolation AND 0 requests sent to redirect listener
    let r0 = transport
        .execute_approved_get(
            &req_target,
            ProbeMethod::Get,
            Some(&owner_canary),
            &deadline,
            &cancel,
        )
        .await;
    assert!(matches!(
        r0,
        Err((
            Some(302),
            TransportError::Policy(PolicyViolation::RedirectPolicyViolation)
        ))
    ));
    assert_eq!(redir_hits.load(Ordering::Relaxed), 0);
    assert_eq!(proxy_hits.load(Ordering::Relaxed), 0);

    // Mode 1: response sets cookie twice -> second request must NOT send Cookie header!
    redir_mode.store(1, Ordering::Relaxed);
    let _ = transport
        .execute_approved_get(
            &req_target,
            ProbeMethod::Get,
            Some(&owner_canary),
            &deadline,
            &cancel,
        )
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    let _ = transport
        .execute_approved_get(
            &req_target,
            ProbeMethod::Get,
            Some(&owner_canary),
            &deadline,
            &cancel,
        )
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));

    // Mode 2: 503 response must dispatch EXACTLY 1 HTTP request (zero retries!)
    redir_mode.store(2, Ordering::Relaxed);
    let before_503 = captured_requests
        .lock()
        .unwrap_or_else(|e| panic!("{e}"))
        .len();
    let _ = transport
        .execute_approved_get(&req_target, ProbeMethod::Get, None, &deadline, &cancel)
        .await
        .unwrap_or_else(|e| panic!("{e:?}"));
    {
        let captured = captured_requests.lock().unwrap_or_else(|e| panic!("{e}"));
        assert_eq!(captured.len() - before_503, 1, "503 must not trigger retry");
        for req in captured.iter() {
            assert!(req.starts_with("GET "), "non-GET method sent: {req}");
            assert!(
                !req.to_ascii_lowercase().contains("cookie:"),
                "cookie persisted across requests: {req}"
            );
            assert!(req
                .to_ascii_lowercase()
                .contains("accept-encoding: identity"));
        }
    }
    assert_eq!(proxy_hits.load(Ordering::Relaxed), 0);
    assert_eq!(redir_hits.load(Ordering::Relaxed), 0);

    // Credential isolation: origin mismatch rejects request before wire dispatch
    let other_origin = build_local_policy("http://127.0.0.1:9999");
    let foreign_target = other_origin
        .approved_target()
        .authorize_request_target(
            &RelativePath::parse("path", "/api/invoices/inv_b_001")
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    let blocked = transport
        .execute_approved_get(
            &foreign_target,
            ProbeMethod::Get,
            Some(&owner_canary),
            &deadline,
            &cancel,
        )
        .await;
    assert!(matches!(
        blocked,
        Err((
            None,
            TransportError::Policy(PolicyViolation::UnapprovedOrigin)
        ))
    ));

    target_srv.abort();
    redir_srv.abort();
    proxy_srv.abort();
}

#[tokio::test]
async fn tls_policy_accepts_valid_cert_and_rejects_wrong_host_untrusted_expired_and_corrupt() {
    let bundle = common::EphemeralTlsBundle::generate();
    let ca_root = bundle.ca_reqwest_cert.clone();

    async fn spawn_tls_server(
        acceptor: tokio_rustls::TlsAcceptor,
    ) -> (std::net::SocketAddr, tokio::task::JoinHandle<()>) {
        let (listener, addr) = common::bind_loopback().await;
        let handle = tokio::spawn(async move {
            while let Ok((stream, _)) = listener.accept().await {
                let acc = acceptor.clone();
                tokio::spawn(async move {
                    if let Ok(mut tls) = acc.accept(stream).await {
                        let req = read_head(&mut tls).await;
                        let first_line = req.lines().next().unwrap_or("");
                        let path = first_line.split_whitespace().nth(1).unwrap_or("");
                        let auth = req
                            .lines()
                            .find_map(|l| {
                                l.split_once(':')
                                    .filter(|(k, _)| k.eq_ignore_ascii_case("authorization"))
                                    .map(|(_, v)| v.trim().to_owned())
                            })
                            .unwrap_or_default();
                        let resp = match path {
                            "/api/context/identity" if auth == "Bearer owner-tls-canary" => {
                                r#"{"alias":"TENANT_B","subject":"sub_b","tenant_id":"tenant_b","active":true,"fixture_revision":"tls-1","deployment_revision":"tls-dep-1"}"#
                            }
                            "/api/context/identity" => {
                                r#"{"alias":"TENANT_A","subject":"sub_a","tenant_id":"tenant_a","active":true,"fixture_revision":"tls-1","deployment_revision":"tls-dep-1"}"#
                            }
                            "/api/invoices/inv_b_001" if auth == "Bearer owner-tls-canary" => {
                                r#"{"id":"inv_b_001"}"#
                            }
                            "/api/invoices/inv_a_001" if auth == "Bearer chal-tls-canary" => {
                                r#"{"id":"inv_a_001"}"#
                            }
                            "/api/invoices/inv_b_001" => {
                                let body = r#"{"code":"TENANT_ACCESS_DENIED"}"#;
                                let http = format!(
                                    "HTTP/1.1 403 Forbidden\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                                    body.len()
                                );
                                let _ = tls.write_all(http.as_bytes()).await;
                                return;
                            }
                            _ => r#"{"code":"NOT_FOUND"}"#,
                        };
                        let http = format!(
                            "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{resp}",
                            resp.len()
                        );
                        let _ = tls.write_all(http.as_bytes()).await;
                    }
                });
            }
        });
        (addr, handle)
    }

    // 1. Valid trusted TLS cert for `localhost` -> full 5-probe PASS!
    let valid_acceptor =
        common::build_tls_acceptor(bundle.localhost_cert_chain, bundle.localhost_key);
    let (valid_addr, valid_task) = spawn_tls_server(valid_acceptor).await;

    let valid_policy = build_local_policy(&format!("https://localhost:{}", valid_addr.port()));
    let mut valid_cfg = ProbeTransportConfig::new(valid_policy.clone(), AppEnvironment::Local);
    valid_cfg.tls_trust = TlsTrustConfig::CustomTestRoots(vec![ca_root.clone()]);
    valid_cfg.dns_lookup = Arc::new(StaticDnsLookup::fixed(vec![IpAddr::V4(
        Ipv4Addr::LOCALHOST,
    )]));
    let valid_transport = ProbeTransport::new(valid_cfg).unwrap_or_else(|e| panic!("{e}"));

    let plan = common::ti001_plan();
    let creds = vs_transport::ActorCredentials {
        owner_token: LocalSecret::new("owner-tls-canary".to_owned())
            .unwrap_or_else(|e| panic!("{e}")),
        challenger_token: LocalSecret::new("chal-tls-canary".to_owned())
            .unwrap_or_else(|e| panic!("{e}")),
    };
    let ident_path =
        RelativePath::parse("ident", "/api/context/identity").unwrap_or_else(|e| panic!("{e}"));
    let obs_valid = valid_transport
        .execute_verified_run(
            valid_policy.approved_target(),
            &plan,
            &creds,
            &ident_path,
            &CancellationToken::never(),
        )
        .await;
    let eval_valid = evaluate(&plan, &obs_valid);
    assert_eq!(eval_valid.outcome, VerificationOutcome::Pass);
    assert_eq!(eval_valid.reason, ReasonCode::ExpectedDenialObserved);
    valid_task.abort();

    // 2. Wrong hostname cert (SAN = wrong.example.test) -> TlsFailure!
    let wrong_acceptor =
        common::build_tls_acceptor(bundle.wrong_host_cert_chain, bundle.wrong_host_key);
    let (wrong_addr, wrong_task) = spawn_tls_server(wrong_acceptor).await;

    // 3. Untrusted self-signed cert -> TlsFailure!
    let untrusted_acceptor =
        common::build_tls_acceptor(bundle.untrusted_cert_chain, bundle.untrusted_key);
    let (untrusted_addr, untrusted_task) = spawn_tls_server(untrusted_acceptor).await;

    // 4. Expired cert -> TlsFailure!
    let expired_acceptor =
        common::build_tls_acceptor(bundle.expired_cert_chain, bundle.expired_key);
    let (expired_addr, expired_task) = spawn_tls_server(expired_acceptor).await;

    // 5. Plaintext garbage listener on https origin -> fails safely without PASS
    let (corrupt_listener, corrupt_addr) = common::bind_loopback().await;
    let corrupt_task = tokio::spawn(async move {
        while let Ok((mut s, _)) = corrupt_listener.accept().await {
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\nnot-tls").await;
        }
    });

    for (label, port) in [
        ("wrong_hostname", wrong_addr.port()),
        ("untrusted_ca", untrusted_addr.port()),
        ("expired_cert", expired_addr.port()),
        ("plaintext_or_corrupt", corrupt_addr.port()),
    ] {
        let pol = build_local_policy(&format!("https://localhost:{port}"));
        let mut cfg = ProbeTransportConfig::new(pol.clone(), AppEnvironment::Local);
        cfg.tls_trust = TlsTrustConfig::CustomTestRoots(vec![ca_root.clone()]);
        cfg.dns_lookup = Arc::new(StaticDnsLookup::fixed(vec![IpAddr::V4(
            Ipv4Addr::LOCALHOST,
        )]));
        let tr = ProbeTransport::new(cfg).unwrap_or_else(|e| panic!("{e}"));
        let req_target = pol
            .approved_target()
            .authorize_request_target(
                &RelativePath::parse("path", "/api/invoices/inv_b_001")
                    .unwrap_or_else(|e| panic!("{e}")),
            )
            .unwrap_or_else(|e| panic!("{e}"));
        let res = tr
            .execute_approved_get(
                &req_target,
                ProbeMethod::Get,
                Some(&creds.owner_token),
                &RunDeadline::start(Duration::from_secs(5)),
                &CancellationToken::never(),
            )
            .await;
        assert!(
            matches!(
                res,
                Err((
                    None,
                    TransportError::TlsFailure | TransportError::NetworkError
                ))
            ),
            "{label} must fail TLS handshake, got {res:?}"
        );
    }

    wrong_task.abort();
    untrusted_task.abort();
    expired_task.abort();
    corrupt_task.abort();
}
