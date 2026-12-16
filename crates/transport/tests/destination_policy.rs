mod common;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;

use vs_core::RelativePath;
use vs_transport::{
    classify_ip, AppEnvironment, ApprovalState, CancellationToken, DestinationPolicy,
    ExecutionProfile, IpClassification, PolicyValidatingResolver, PolicyViolation,
    PrivateFixtureCidr, ProbeMethod, ProbeTransport, ProbeTransportConfig, RunDeadline,
    StaticDnsLookup, TargetApproval, TargetApprovalId, TargetOrigin, TargetVersion, TransportError,
    TransportPolicy,
};

#[test]
fn special_use_and_private_ipv4_ipv6_addresses_are_classified_and_blocked() {
    let public_v4: IpAddr = "93.184.216.34".parse().unwrap_or_else(|e| panic!("{e}"));
    let public_v6: IpAddr = "2606:4700:4700::1111"
        .parse()
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(classify_ip(public_v4), IpClassification::GlobalUnicast);
    assert_eq!(classify_ip(public_v6), IpClassification::GlobalUnicast);

    let forbidden: &[&str] = &[
        "0.0.0.0",
        "10.0.0.1",
        "100.64.0.1",
        "127.0.0.1",
        "127.255.255.254",
        "169.254.169.254",
        "172.16.0.1",
        "172.31.255.254",
        "192.0.0.1",
        "192.0.2.1",
        "192.88.99.1",
        "192.168.1.1",
        "198.18.0.1",
        "198.51.100.1",
        "203.0.113.1",
        "224.0.0.1",
        "240.0.0.1",
        "255.255.255.255",
        "::",
        "::1",
        "::ffff:127.0.0.1",
        "::ffff:10.0.0.1",
        "::ffff:169.254.169.254",
        "::169.254.169.254",
        "64:ff9b::10.0.0.1",
        "100::1",
        "2001:db8::1",
        "2001:2::1",
        "2001::1",
        "2002::1",
        "fc00::1",
        "fd12:3456:789a::1",
        "fe80::1",
        "fec0::1",
        "ff02::1",
    ];

    let pilot_policy =
        DestinationPolicy::new(ExecutionProfile::ControlledPilot, "api.example.test", 443);
    for ip_str in forbidden {
        let ip: IpAddr = ip_str.parse().unwrap_or_else(|e| panic!("{e}"));
        assert!(
            !classify_ip(ip).is_globally_routable(),
            "{ip_str} must NOT classify as GlobalUnicast"
        );
        assert!(
            pilot_policy.validate_ip(ip).is_err(),
            "ControlledPilot must block {ip_str}"
        );
    }

    // Overbroad CIDR or IMDS/loopback CIDR exceptions are always rejected
    assert_eq!(
        PrivateFixtureCidr::new("10.0.0.0".parse().unwrap_or_else(|e| panic!("{e}")), 8).err(),
        Some(PolicyViolation::ForbiddenDestinationIp)
    );
    assert_eq!(
        PrivateFixtureCidr::new("169.254.0.0".parse().unwrap_or_else(|e| panic!("{e}")), 16).err(),
        Some(PolicyViolation::ForbiddenDestinationIp)
    );
    assert_eq!(
        PrivateFixtureCidr::new("127.0.0.0".parse().unwrap_or_else(|e| panic!("{e}")), 16).err(),
        Some(PolicyViolation::ForbiddenDestinationIp)
    );

    // Scoped AwsDemo private fixture CIDR works only inside its exact subnet, still blocks IMDS
    let scoped_cidr =
        PrivateFixtureCidr::new("10.240.12.0".parse().unwrap_or_else(|e| panic!("{e}")), 24)
            .unwrap_or_else(|e| panic!("{e}"));
    let demo_policy =
        DestinationPolicy::new(ExecutionProfile::AwsDemo, "fixture.internal.test", 443)
            .with_aws_demo_private_exception(scoped_cidr)
            .unwrap_or_else(|e| panic!("{e}"));
    assert!(demo_policy
        .validate_ip("10.240.12.42".parse().unwrap_or_else(|e| panic!("{e}")))
        .is_ok());
    assert_eq!(
        demo_policy.validate_ip("10.240.13.42".parse().unwrap_or_else(|e| panic!("{e}"))),
        Err(PolicyViolation::ForbiddenDestinationIp)
    );
    assert_eq!(
        demo_policy.validate_ip("169.254.169.254".parse().unwrap_or_else(|e| panic!("{e}"))),
        Err(PolicyViolation::ForbiddenDestinationIp)
    );
    assert_eq!(
        demo_policy.validate_ip("127.0.0.1".parse().unwrap_or_else(|e| panic!("{e}"))),
        Err(PolicyViolation::LocalExceptionInHostedProfile)
    );
}

#[tokio::test]
async fn dns_resolver_rejects_empty_mixed_and_rebinding_answers_without_touching_network() {
    let policy =
        DestinationPolicy::new(ExecutionProfile::ControlledPilot, "pilot.example.test", 443);

    // Mixed permitted + IMDS answer must fail closed as MixedDnsAnswers
    let mixed = PolicyValidatingResolver::new(
        policy.clone(),
        Arc::new(StaticDnsLookup::fixed(vec![
            IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)),
            IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254)),
        ])),
        true,
    );
    assert_eq!(
        mixed.resolve_and_validate("pilot.example.test").await.err(),
        Some(PolicyViolation::MixedDnsAnswers)
    );

    // Empty DNS result fails closed
    let empty = PolicyValidatingResolver::new(
        policy.clone(),
        Arc::new(StaticDnsLookup::fixed(vec![])),
        true,
    );
    assert_eq!(
        empty.resolve_and_validate("pilot.example.test").await.err(),
        Some(PolicyViolation::EmptyDnsResult)
    );

    // DNS rebinding across sequential lookups fails closed as InconsistentDnsAnswers
    let rebind = PolicyValidatingResolver::new(
        policy.clone(),
        Arc::new(StaticDnsLookup::scripted(vec![
            Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34))]),
            Ok(vec![IpAddr::V4(Ipv4Addr::new(93, 184, 216, 35))]),
        ])),
        true,
    );
    assert!(rebind
        .resolve_and_validate("pilot.example.test")
        .await
        .is_ok());
    assert_eq!(
        rebind
            .resolve_and_validate("pilot.example.test")
            .await
            .err(),
        Some(PolicyViolation::InconsistentDnsAnswers)
    );
    assert_eq!(rebind.audit_log().len(), 2);

    // Unapproved hostname fails closed even when IP is public
    assert_eq!(
        rebind.resolve_and_validate("evil.example.test").await.err(),
        Some(PolicyViolation::UnapprovedOrigin)
    );
}

#[tokio::test]
async fn live_transport_blocks_rebinding_before_second_connection_hits_listener() {
    let (listener, addr) = common::bind_loopback().await;
    let hits = Arc::new(AtomicUsize::new(0));
    let hits_srv = Arc::clone(&hits);
    let srv = tokio::spawn(async move {
        while let Ok((mut s, _)) = listener.accept().await {
            hits_srv.fetch_add(1, Ordering::Relaxed);
            use tokio::io::{AsyncReadExt, AsyncWriteExt};
            let mut req_buf = [0u8; 512];
            let _ = s.read(&mut req_buf).await;
            let _ = s
                .write_all(b"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 14\r\nConnection: close\r\n\r\n{\"id\":\"ok_01\"}")
                .await;
            let _ = s.shutdown().await;
        }
    });

    let origin = TargetOrigin::parse_for_profile(
        &format!("http://localhost:{}", addr.port()),
        ExecutionProfile::Local,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    let mut paths = BTreeSet::new();
    paths.insert("/api/invoices/inv_b_001".to_owned());
    let approval = TargetApproval {
        approval_id: TargetApprovalId::parse("appr-dns-rebind").unwrap_or_else(|e| panic!("{e}")),
        version: TargetVersion::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::Local,
        origin,
        allowed_paths: paths,
        expires_at_epoch_secs: u64::MAX,
        state: ApprovalState::Active,
    };
    let policy =
        TransportPolicy::from_approval(&approval, 1, None, None).unwrap_or_else(|e| panic!("{e}"));

    let mut cfg = ProbeTransportConfig::new(policy.clone(), AppEnvironment::Local);
    // First resolution allows 127.0.0.1; second rebinds to 169.254.169.254 (must block before connect!)
    cfg.dns_lookup = Arc::new(StaticDnsLookup::scripted(vec![
        Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)]),
        Ok(vec![IpAddr::V4(Ipv4Addr::new(169, 254, 169, 254))]),
    ]));
    cfg.pin_dns_across_run = true;

    let transport = ProbeTransport::new(cfg).unwrap_or_else(|e| panic!("{e}"));
    let req_target = policy
        .approved_target()
        .authorize_request_target(
            &RelativePath::parse("path", "/api/invoices/inv_b_001")
                .unwrap_or_else(|e| panic!("{e}")),
        )
        .unwrap_or_else(|e| panic!("{e}"));

    let deadline = RunDeadline::start(std::time::Duration::from_secs(5));
    let cancel = CancellationToken::never();

    // First request succeeds cleanly against loopback listener
    let first = transport
        .execute_approved_get(&req_target, ProbeMethod::Get, None, &deadline, &cancel)
        .await;
    assert!(first.is_ok(), "first request failed: {first:?}");
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    // Second request triggers rebind detection inside resolver BEFORE connecting
    let second = transport
        .execute_approved_get(&req_target, ProbeMethod::Get, None, &deadline, &cancel)
        .await;
    assert!(matches!(
        second,
        Err((
            None,
            TransportError::Policy(PolicyViolation::ForbiddenDestinationIp)
        ))
    ));
    // Listener still saw ONLY 1 request!
    assert_eq!(hits.load(Ordering::Relaxed), 1);

    // Local profile rejects IPv6 link-local as well
    let local_pol = DestinationPolicy::new(ExecutionProfile::Local, "127.0.0.1", addr.port());
    assert_eq!(
        local_pol.validate_socket_addr(SocketAddr::new(
            IpAddr::V6(Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1)),
            addr.port()
        )),
        Err(PolicyViolation::ForbiddenDestinationIp)
    );

    srv.abort();
}
