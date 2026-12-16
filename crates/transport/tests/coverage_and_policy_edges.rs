mod common;

use std::collections::{BTreeSet, HashMap};
use std::env::VarError;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use reqwest::header::{
    HeaderMap, HeaderName, HeaderValue, CONTENT_ENCODING, CONTENT_LENGTH, CONTENT_TYPE, LOCATION,
};
use vs_core::{
    ActorAlias, DenialContract, DenialStatus, JsonPointer, PositiveControl, ProbeKind,
    RelativePath, SyntheticMarker, TransportFailureKind,
};
use vs_transport::{
    build_inspected_probe_observation, classify_ip, inspect_bounded_probe_payload,
    is_disallowed_redirect, probe_step, ActorCredentials, AllowedPath, AppEnvironment,
    ApprovalState, BodyReadFailure, CancellationSource, CancellationToken, DestinationPolicy,
    DnsLookup, ExecutionLimits, ExecutionProfile, HeaderBudgetSupport, InMemoryApprovalRegistry,
    InspectedResponse, LocalSecret, PolicyViolation, PrivateFixtureCidr, ProbeMethod,
    ProbeTransport, ProbeTransportConfig, RevocationChecker, RunDeadline, StaticDnsLookup,
    SystemDnsLookup, TargetApproval, TargetApprovalId, TargetApprovalMode, TargetOrigin,
    TargetVersion, TlsTrustConfig, TransportError, TransportPolicy, MAX_RESPONSE_BODY_BYTES,
};

#[test]
fn target_policy_limits_deadline_and_error_edge_branches() {
    // TargetApprovalId & TargetVersion boundary checks
    assert!(TargetApprovalId::parse("").is_err());
    assert!(TargetApprovalId::parse(&"a".repeat(129)).is_err());
    assert!(TargetApprovalId::parse("bad/id").is_err());
    assert!(TargetVersion::parse("").is_err());
    assert!(TargetVersion::parse(&"1".repeat(129)).is_err());
    assert!(TargetVersion::parse("bad version").is_err());

    // TargetOrigin edge cases: matches_url_origin false cases
    let orig =
        TargetOrigin::parse_for_profile("https://example.test:8443", ExecutionProfile::AwsDemo)
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(orig.scheme(), "https");
    assert_eq!(orig.to_string(), "https://example.test:8443");
    let diff_scheme =
        reqwest::Url::parse("http://example.test:8443/").unwrap_or_else(|e| panic!("{e}"));
    let diff_host =
        reqwest::Url::parse("https://other.test:8443/").unwrap_or_else(|e| panic!("{e}"));
    let diff_port =
        reqwest::Url::parse("https://example.test:9443/").unwrap_or_else(|e| panic!("{e}"));
    assert!(!orig.matches_url_origin(&diff_scheme));
    assert!(!orig.matches_url_origin(&diff_host));
    assert!(!orig.matches_url_origin(&diff_port));

    // TargetApproval empty path allowlist & authorize_path
    let empty_approval = TargetApproval {
        approval_id: TargetApprovalId::parse("appr-1").unwrap_or_else(|e| panic!("{e}")),
        version: TargetVersion::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::AwsDemo,
        origin: orig.clone(),
        allowed_paths: BTreeSet::new(),
        expires_at_epoch_secs: 100,
        state: ApprovalState::Active,
    };
    assert_eq!(
        empty_approval.validate(10),
        Err(PolicyViolation::UnapprovedPath)
    );

    let mut set = BTreeSet::new();
    set.insert("/api/ok".to_owned());
    let mut approval = empty_approval;
    approval.allowed_paths = set;
    let p_ok = RelativePath::parse("p", "/api/ok").unwrap_or_else(|e| panic!("{e}"));
    let p_bad = RelativePath::parse("p", "/api/no").unwrap_or_else(|e| panic!("{e}"));
    assert!(approval.authorize_path(&p_ok).is_ok());
    assert_eq!(
        approval.authorize_path(&p_bad),
        Err(PolicyViolation::UnapprovedPath)
    );
    assert!(AllowedPath::parse("/api/ok").is_ok());

    // InMemoryApprovalRegistry full authorization, mismatch, unknown ID, and revocation
    let reg = InMemoryApprovalRegistry::new();
    assert!(reg.is_revoked(&approval.approval_id));
    assert_eq!(
        reg.revoke(&approval.approval_id),
        Err(PolicyViolation::UnapprovedOrigin)
    );
    reg.register(approval.clone())
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!reg.is_revoked(&approval.approval_id));
    assert_eq!(
        reg.authorize(&approval.approval_id, None, ExecutionProfile::Local, 10)
            .err(),
        Some(PolicyViolation::LocalExceptionInHostedProfile)
    );
    let authorized = reg
        .authorize(
            &approval.approval_id,
            Some(&approval.version),
            ExecutionProfile::AwsDemo,
            10,
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!authorized.allowed_paths().is_empty());

    // TransportPolicy getters & runtime gate matrix
    let tp =
        TransportPolicy::from_approval(&approval, 10, None, None).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(tp.check_origin(&orig), Ok(()));
    assert_eq!(
        tp.check_origin(
            &TargetOrigin::parse_for_profile("http://127.0.0.1:8081", ExecutionProfile::Local)
                .unwrap_or_else(|e| panic!("{e}"))
        ),
        Err(PolicyViolation::UnapprovedOrigin)
    );
    assert!(tp.validate_runtime_gate(AppEnvironment::Local).is_ok());
    assert!(tp.validate_runtime_gate(AppEnvironment::Demo).is_ok());
    assert_eq!(
        tp.validate_runtime_gate(AppEnvironment::Pilot),
        Err(PolicyViolation::HostedProfileDisabled)
    );

    // PrivateFixtureCidr IPv6 ULA & errors
    assert!(PrivateFixtureCidr::new(
        "fd00:1234:5678:1::"
            .parse()
            .unwrap_or_else(|e| panic!("{e}")),
        48
    )
    .is_err());
    let ula = PrivateFixtureCidr::new(
        "fd00:1234:5678:1::"
            .parse()
            .unwrap_or_else(|e| panic!("{e}")),
        64,
    )
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(ula.contains(
        "fd00:1234:5678:1::42"
            .parse()
            .unwrap_or_else(|e| panic!("{e}"))
    ));
    assert!(!ula.contains("10.0.0.1".parse().unwrap_or_else(|e| panic!("{e}"))));
    assert!(!ula.contains("169.254.169.254".parse().unwrap_or_else(|e| panic!("{e}"))));
    assert_eq!(
        DestinationPolicy::new(ExecutionProfile::Local, "127.0.0.1", 8081)
            .with_aws_demo_private_exception(ula)
            .err(),
        Some(PolicyViolation::ForbiddenDestinationIp)
    );

    // DestinationPolicy IPv6 NAT64 / literal IP mismatch / wrong port
    assert_eq!(
        classify_ip(
            "64:ff9b:1::10.0.0.1"
                .parse()
                .unwrap_or_else(|e| panic!("{e}"))
        ),
        vs_transport::IpClassification::Nat64V6
    );
    let local_pol = DestinationPolicy::new(ExecutionProfile::Local, "127.0.0.1", 8081);
    assert_eq!(
        local_pol.validate_socket_addr(SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 9999)),
        Err(PolicyViolation::UnapprovedPort)
    );
    assert_eq!(
        local_pol.validate_ip(IpAddr::V4(Ipv4Addr::new(127, 0, 0, 2))),
        Err(PolicyViolation::UnapprovedOrigin)
    );
    assert_eq!(
        local_pol.validate_ip(IpAddr::V6(Ipv6Addr::LOCALHOST)),
        Err(PolicyViolation::UnapprovedOrigin)
    );

    // ExecutionLimits & HeaderBudgetSupport & AppEnvironment defaults
    let mut invalid_limits = ExecutionLimits::default();
    assert!(invalid_limits.is_valid());
    assert_eq!(
        invalid_limits.header_budget_support(),
        HeaderBudgetSupport::Http2WireAndHttp1PostParse
    );
    invalid_limits.max_body_bytes = 0;
    assert!(!invalid_limits.is_valid());

    let bad_hb = ExecutionLimits {
        max_header_bytes: 0,
        ..ExecutionLimits::default()
    };
    assert!(!bad_hb.is_valid());
    let bad_hc = ExecutionLimits {
        max_header_count: 0,
        ..ExecutionLimits::default()
    };
    assert!(!bad_hc.is_valid());
    let bad_rt = ExecutionLimits {
        max_request_target_bytes: 0,
        ..ExecutionLimits::default()
    };
    assert!(!bad_rt.is_valid());

    assert_eq!(
        AppEnvironment::from_lookup(|_| Ok("local".to_owned()), None).ok(),
        Some(AppEnvironment::Local)
    );
    assert_eq!(
        AppEnvironment::from_lookup(|_| Ok("demo".to_owned()), None).ok(),
        Some(AppEnvironment::Demo)
    );
    assert_eq!(
        AppEnvironment::from_lookup(|_| Err(VarError::NotPresent), Some(AppEnvironment::Local))
            .ok(),
        Some(AppEnvironment::Local)
    );
    assert!(matches!(
        TargetApprovalMode::from_lookup(|_| Err(VarError::NotUnicode(Default::default())), None),
        Err(TransportError::InvalidEnvUnicode("TARGET_APPROVAL_MODE"))
    ));
    assert!(matches!(
        TargetApprovalMode::from_lookup(|_| Err(VarError::NotPresent), None),
        Err(TransportError::Policy(_))
    ));
    let _ = AppEnvironment::from_env(Some(AppEnvironment::Local));

    // Error conversions to TransportFailureKind & ProbeMethod::to_reqwest
    assert_eq!(
        TransportError::HeaderBudgetExceeded.to_transport_failure_kind(),
        TransportFailureKind::NetworkError
    );
    assert_eq!(
        TransportError::ClientBuild.to_transport_failure_kind(),
        TransportFailureKind::InternalError
    );
    assert_eq!(
        TransportError::TlsFailure.to_transport_failure_kind(),
        TransportFailureKind::TlsFailure
    );
    assert_eq!(ProbeMethod::Get.to_reqwest(), reqwest::Method::GET);

    // ActorCredentials mismatch
    let creds = ActorCredentials {
        owner_token: LocalSecret::new("tok-b".to_owned()).unwrap_or_else(|e| panic!("{e}")),
        challenger_token: LocalSecret::new("tok-a".to_owned()).unwrap_or_else(|e| panic!("{e}")),
    };
    let plan = common::ti001_plan();
    let unknown_actor = ActorAlias::parse("OTHER_ACTOR").unwrap_or_else(|e| panic!("{e}"));
    assert!(creds
        .credential_for(&unknown_actor, &plan.owner_actor, &plan.challenger_actor)
        .is_err());

    // observation::probe_step + Some(true) preservation on incomplete inspection
    let step_p1 = probe_step(
        1,
        ProbeKind::PositiveOwnerControl,
        plan.owner_actor.clone(),
        p_ok.clone(),
    );
    let step_p3 = probe_step(
        3,
        ProbeKind::NegativeCrossTenant,
        plan.challenger_actor.clone(),
        p_ok,
    );
    assert_eq!(step_p1.expected_status, 200);
    assert_eq!(step_p3.expected_status, 403);
    let partial_leak = InspectedResponse {
        control_ok: None,
        denial_match: Some(false),
        protected_marker_seen: Some(true),
        inspection_complete: false,
        unsupported_media_type: false,
        truncated_or_malformed: true,
    };
    let obs_leak =
        build_inspected_probe_observation(&step_p3, Some("att"), 200, partial_leak, 4, None);
    assert_eq!(obs_leak.protected_marker_seen, Some(true));
    assert_eq!(obs_leak.denial_match, None);
}

#[tokio::test]
async fn deadline_cancellation_resolver_and_inspector_additional_paths() {
    // Active + Expired RunDeadline behavior
    let active_dl = RunDeadline::start(Duration::from_secs(10));
    let active_op = active_dl
        .effective_op_budget(Duration::from_secs(2))
        .unwrap_or_else(|| panic!("active deadline must yield Some budget"));
    assert!(active_op <= Duration::from_secs(2) && !active_op.is_zero());

    let expired = RunDeadline::start(Duration::from_nanos(1));
    tokio::time::sleep(Duration::from_millis(12)).await;
    assert!(expired.is_expired());
    assert_eq!(expired.remaining_run_budget(), None);
    assert_eq!(expired.effective_op_budget(Duration::from_secs(1)), None);
    assert_eq!(expired.operation_deadline(Duration::from_secs(1)), None);
    assert!(expired.elapsed_ms() >= 5);

    // CancellationSource subscribe + dropped source + active completion
    let (src, tok) = CancellationSource::new();
    let tok2 = src.subscribe();
    let done = tok2.run_cancellable(async { 42u8 }).await;
    assert_eq!(done.ok(), Some(42));
    drop(src);
    let after_drop = tok.run_cancellable(async { 7u8 }).await;
    assert_eq!(after_drop.ok(), Some(7));

    // Scripted StaticDnsLookup exhaust & SystemDnsLookup localhost
    let scripted = StaticDnsLookup::scripted(vec![Ok(vec![IpAddr::V4(Ipv4Addr::LOCALHOST)])]);
    assert!(scripted.resolve_ips("localhost", 80).await.is_ok());
    assert!(scripted.resolve_ips("localhost", 80).await.is_err());

    let sys = SystemDnsLookup;
    assert!(sys.resolve_ips("localhost", 8081).await.is_ok());

    // Inspector edge cases: +json media type, HeaderBudgetExceeded count > 64, multi CL conflict,
    // positive control + fallback JSON mode
    let mut hdrs = HeaderMap::new();
    hdrs.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/problem+json; charset=utf-8"),
    );
    let pos = PositiveControl {
        status: 200,
        pointer: JsonPointer::parse("p", "/id").unwrap_or_else(|e| panic!("{e}")),
        value: "inv_b_001".to_owned(),
    };
    let pos_ok =
        inspect_bounded_probe_payload(&hdrs, Ok(br#"{"id":"inv_b_001"}"#), Some(&pos), None);
    assert!(pos_ok.inspection_complete);
    assert_eq!(pos_ok.control_ok, Some(true));

    // Fallback plain JSON valid + invalid
    let plain_ok = inspect_bounded_probe_payload(&hdrs, Ok(br#"{"ok":true}"#), None, None);
    assert!(plain_ok.inspection_complete);
    let plain_bad = inspect_bounded_probe_payload(&hdrs, Ok(br#"{bad"#), None, None);
    assert!(!plain_bad.inspection_complete);
    assert!(plain_bad.truncated_or_malformed);

    // Declared Content-Length > MAX_RESPONSE_BODY_BYTES triggers HeaderBudgetExceeded
    let mut big_cl = hdrs.clone();
    big_cl.insert(
        CONTENT_LENGTH,
        HeaderValue::from_str(&(MAX_RESPONSE_BODY_BYTES + 1).to_string())
            .unwrap_or_else(|e| panic!("{e}")),
    );
    let over_cl = inspect_bounded_probe_payload(&big_cl, Ok(b"{}"), None, None);
    assert!(!over_cl.inspection_complete);
    assert!(over_cl.truncated_or_malformed);

    // Conflicting Content-Length values ignored safely; > 64 headers fails budget
    let mut many_hdrs = hdrs.clone();
    for i in 0..70 {
        let name = HeaderName::from_bytes(format!("x-extra-{i}").as_bytes())
            .unwrap_or_else(|e| panic!("{e}"));
        many_hdrs.insert(name, HeaderValue::from_static("v"));
    }
    let count_over = inspect_bounded_probe_payload(&many_hdrs, Ok(b"{}"), None, None);
    assert!(count_over.truncated_or_malformed);

    let denial = DenialContract {
        status: DenialStatus::Forbidden403,
        code_pointer: JsonPointer::parse("p", "/code").unwrap_or_else(|e| panic!("{e}")),
        code_value: "DENIED".to_owned(),
    };
    let markers = vec![SyntheticMarker::parse("canary-x").unwrap_or_else(|e| panic!("{e}"))];
    let mut bad_ce = hdrs;
    bad_ce.append(CONTENT_ENCODING, HeaderValue::from_static("deflate"));
    let ce_out = inspect_bounded_probe_payload(
        &bad_ce,
        Err(BodyReadFailure::StreamInterrupted),
        None,
        Some((&denial, &markers, 403)),
    );
    assert!(ce_out.unsupported_media_type);

    // ProbeTransport config errors (invalid limits & empty CustomTestRoots) + getters + version mismatch
    let orig = TargetOrigin::parse_for_profile("http://127.0.0.1:8081", ExecutionProfile::Local)
        .unwrap_or_else(|e| panic!("{e}"));
    let mut paths = BTreeSet::new();
    paths.insert("/api/context/identity".to_owned());
    paths.insert("/api/invoices/inv_b_001".to_owned());
    paths.insert("/api/invoices/inv_a_001".to_owned());
    let approval = TargetApproval {
        approval_id: TargetApprovalId::parse("appr-cov").unwrap_or_else(|e| panic!("{e}")),
        version: TargetVersion::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::Local,
        origin: orig.clone(),
        allowed_paths: paths.clone(),
        expires_at_epoch_secs: u64::MAX,
        state: ApprovalState::Active,
    };
    let pol =
        TransportPolicy::from_approval(&approval, 1, None, None).unwrap_or_else(|e| panic!("{e}"));

    let mut bad_lim_cfg = ProbeTransportConfig::new(pol.clone(), AppEnvironment::Local);
    bad_lim_cfg.limits.probe_timeout = Duration::ZERO;
    assert!(matches!(
        ProbeTransport::new(bad_lim_cfg),
        Err(TransportError::InvalidLimits)
    ));

    let mut empty_roots_cfg = ProbeTransportConfig::new(pol.clone(), AppEnvironment::Local);
    empty_roots_cfg.tls_trust = TlsTrustConfig::CustomTestRoots(Vec::new());
    assert!(matches!(
        ProbeTransport::new(empty_roots_cfg),
        Err(TransportError::TlsConfiguration(_))
    ));

    let ok_tr = ProbeTransport::new(ProbeTransportConfig::new(
        pol.clone(),
        AppEnvironment::Local,
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ok_tr.policy().profile(), ExecutionProfile::Local);
    assert!(ok_tr.limits().is_valid());
    assert!(ok_tr.dns_audit_log().is_empty());

    // Tampered approval version passed to execute_verified_run -> fails closed with PolicyBlocked
    let other_approval = TargetApproval {
        version: TargetVersion::parse("v2").unwrap_or_else(|e| panic!("{e}")),
        origin: orig,
        allowed_paths: paths,
        ..approval
    };
    let other_pol = TransportPolicy::from_approval(&other_approval, 1, None, None)
        .unwrap_or_else(|e| panic!("{e}"));
    let plan = common::ti001_plan();
    let creds = ActorCredentials {
        owner_token: LocalSecret::new("b".to_owned()).unwrap_or_else(|e| panic!("{e}")),
        challenger_token: LocalSecret::new("a".to_owned()).unwrap_or_else(|e| panic!("{e}")),
    };
    let ident_path =
        RelativePath::parse("ident", "/api/context/identity").unwrap_or_else(|e| panic!("{e}"));
    let obs_mismatch = ok_tr
        .execute_verified_run(
            other_pol.approved_target(),
            &plan,
            &creds,
            &ident_path,
            &CancellationToken::never(),
        )
        .await;
    assert_eq!(
        obs_mismatch.execution_error,
        Some(TransportFailureKind::PolicyBlocked)
    );

    let _ = HashMap::<String, String>::new();
}

#[tokio::test]
async fn boost_policy_target_destination_inspector_and_cancel_edge_coverage() {
    use reqwest::header::HeaderValue;
    use vs_transport::{
        inspect_denial_and_markers_body, inspect_positive_control_body,
        is_supported_content_encoding, is_supported_json_content_type, parse_strict_content_length,
        BodyReadFailure,
    };

    // TargetOrigin IPv4 literal in ControlledPilot vs AwsDemo + IPv6 normalization + getters
    assert_eq!(
        TargetOrigin::parse_for_profile(
            "https://192.168.1.10:8443",
            ExecutionProfile::ControlledPilot
        )
        .err()
        .map(|e| matches!(
            e,
            TransportError::Policy(PolicyViolation::ForbiddenDestinationIp)
        )),
        Some(true)
    );
    let ip_v4_demo =
        TargetOrigin::parse_for_profile("https://10.20.30.40:8443", ExecutionProfile::AwsDemo)
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(ip_v4_demo.host(), "10.20.30.40");
    assert_eq!(ip_v4_demo.port(), 8443);

    let default_port_https =
        TargetOrigin::parse_for_profile("https://api.example.test", ExecutionProfile::AwsDemo)
            .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(default_port_https.port(), 443);
    assert!(TargetOrigin::parse_for_profile("https://:443", ExecutionProfile::AwsDemo).is_err());

    let mut allowed_paths = BTreeSet::new();
    allowed_paths.insert("/api/test".to_owned());
    let approval = TargetApproval {
        approval_id: TargetApprovalId::parse("appr-edge").unwrap_or_else(|e| panic!("{e}")),
        version: TargetVersion::parse("v1.2").unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::AwsDemo,
        origin: default_port_https.clone(),
        allowed_paths,
        expires_at_epoch_secs: 500,
        state: ApprovalState::Active,
    };
    let tp =
        TransportPolicy::from_approval(&approval, 10, None, None).unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(tp.approved_target().approval_id().as_str(), "appr-edge");
    assert_eq!(tp.approved_target().version().as_str(), "v1.2");
    let req_t = tp
        .approved_target()
        .authorize_request_target(
            &RelativePath::parse("p", "/api/test").unwrap_or_else(|e| panic!("{e}")),
        )
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(req_t.path().as_str(), "/api/test");

    // InMemoryApprovalRegistry revocation returns is_revoked == true + authorize fails
    let reg = InMemoryApprovalRegistry::new();
    reg.register(approval.clone())
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(!reg.is_revoked(&approval.approval_id));
    reg.revoke(&approval.approval_id)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(reg.is_revoked(&approval.approval_id));
    assert_eq!(
        reg.authorize(&approval.approval_id, None, ExecutionProfile::AwsDemo, 10)
            .err(),
        Some(PolicyViolation::ApprovalRevoked)
    );

    // Runtime gate Local + ControlledPilot + Demo + ControlledPilot
    let mut pilot_appr = approval;
    pilot_appr.profile = ExecutionProfile::ControlledPilot;
    let pilot_tp = TransportPolicy::from_approval(&pilot_appr, 10, None, None)
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(
        pilot_tp.validate_runtime_gate(AppEnvironment::Local),
        Err(PolicyViolation::HostedProfileDisabled)
    );
    assert_eq!(
        pilot_tp.validate_runtime_gate(AppEnvironment::Demo),
        Err(PolicyViolation::HostedProfileDisabled)
    );
    assert_eq!(
        AppEnvironment::from_lookup(|_| Ok("pilot".to_owned()), None).ok(),
        Some(AppEnvironment::Pilot)
    );
    assert_eq!(
        TargetApprovalMode::from_lookup(|_| Ok("operator_approved".to_owned()), None).ok(),
        Some(TargetApprovalMode::OperatorApproved)
    );

    // DestinationPolicy + ValidatedDestination getters + validate_resolved_addrs wrong port
    let demo_dest = DestinationPolicy::new(ExecutionProfile::AwsDemo, "api.example.test", 443);
    assert_eq!(demo_dest.profile(), ExecutionProfile::AwsDemo);
    let pub_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 443);
    let wrong_port_sa = SocketAddr::new(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)), 8443);
    let val_dest = demo_dest
        .validate_resolved_addrs(&[pub_sa])
        .unwrap_or_else(|e| panic!("{e}"));
    assert_eq!(val_dest.host(), "api.example.test");
    assert_eq!(val_dest.port(), 443);
    assert_eq!(
        demo_dest.validate_resolved_addrs(&[wrong_port_sa]).err(),
        Some(PolicyViolation::UnapprovedPort)
    );

    // Inspector strict non-UTF8/duplicate header and oversized direct body edges
    let mut non_utf8_enc = HeaderMap::new();
    non_utf8_enc.insert(
        CONTENT_ENCODING,
        HeaderValue::from_bytes(&[0xFF]).unwrap_or_else(|e| panic!("{e}")),
    );
    assert!(!is_supported_content_encoding(&non_utf8_enc));

    let mut non_utf8_ct = HeaderMap::new();
    non_utf8_ct.insert(
        CONTENT_TYPE,
        HeaderValue::from_bytes(&[0xFF]).unwrap_or_else(|e| panic!("{e}")),
    );
    assert!(!is_supported_json_content_type(&non_utf8_ct));

    let mut dup_ct = HeaderMap::new();
    dup_ct.append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    dup_ct.append(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    assert!(!is_supported_json_content_type(&dup_ct));

    // Reject non-JSON `application/*` AND `+json` under non-`application/` type
    let mut app_octet = HeaderMap::new();
    app_octet.insert(
        CONTENT_TYPE,
        HeaderValue::from_static("application/octet-stream"),
    );
    assert!(!is_supported_json_content_type(&app_octet));
    let mut text_plus_json = HeaderMap::new();
    text_plus_json.insert(CONTENT_TYPE, HeaderValue::from_static("text/foo+json"));
    assert!(!is_supported_json_content_type(&text_plus_json));

    // Header count boundary: 64 accepted, 65 rejected
    let mut exact_64 = HeaderMap::new();
    exact_64.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    for i in 0..63 {
        let name =
            HeaderName::from_bytes(format!("x-h-{i}").as_bytes()).unwrap_or_else(|e| panic!("{e}"));
        exact_64.insert(name, HeaderValue::from_static("1"));
    }
    assert_eq!(exact_64.len(), 64);
    assert!(inspect_bounded_probe_payload(&exact_64, Ok(b"{}"), None, None).inspection_complete);
    let mut over_65 = exact_64;
    over_65.insert(
        HeaderName::from_static("x-h-64"),
        HeaderValue::from_static("1"),
    );
    assert!(!inspect_bounded_probe_payload(&over_65, Ok(b"{}"), None, None).inspection_complete);

    let mut conflict_cl = HeaderMap::new();
    conflict_cl.append(CONTENT_LENGTH, HeaderValue::from_static("10"));
    conflict_cl.append(CONTENT_LENGTH, HeaderValue::from_static("20"));
    assert_eq!(parse_strict_content_length(&conflict_cl), None);

    let pos = PositiveControl {
        status: 200,
        pointer: JsonPointer::parse("p", "/id").unwrap_or_else(|e| panic!("{e}")),
        value: "id1".to_owned(),
    };
    let pos_pad = "x".repeat(MAX_RESPONSE_BODY_BYTES - 19);
    let exact_pos_body = format!(r#"{{"id":"id1","p":"{pos_pad}"}}"#);
    assert_eq!(exact_pos_body.len(), MAX_RESPONSE_BODY_BYTES);
    let ok_exact_pos = inspect_positive_control_body(200, exact_pos_body.as_bytes(), &pos);
    assert!(ok_exact_pos.inspection_complete);
    assert_eq!(ok_exact_pos.control_ok, Some(true));
    let big = vec![b'a'; MAX_RESPONSE_BODY_BYTES + 1];
    assert!(inspect_positive_control_body(200, &big, &pos).truncated_or_malformed);
    assert!(inspect_positive_control_body(200, b"{bad", &pos).truncated_or_malformed);

    let denial = DenialContract {
        status: DenialStatus::Forbidden403,
        code_pointer: JsonPointer::parse("p", "/code").unwrap_or_else(|e| panic!("{e}")),
        code_value: "DENIED".to_owned(),
    };
    let markers = vec![SyntheticMarker::parse("c1").unwrap_or_else(|e| panic!("{e}"))];
    assert!(inspect_denial_and_markers_body(403, &big, &denial, &markers).truncated_or_malformed);

    let mut ok_hdr = HeaderMap::new();
    ok_hdr.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
    let timed = inspect_bounded_probe_payload(&ok_hdr, Err(BodyReadFailure::TimedOut), None, None);
    assert!(timed.truncated_or_malformed);

    // Cancellation loop handling when watch channel sends non-cancelling false update mid-wait,
    // AND immediate fast-path when token is already cancelled before run_cancellable
    let (tx, rx) = tokio::sync::watch::channel(false);
    let tok = CancellationToken::new(rx);
    let tx_clone = tx.clone();
    let res = tok
        .run_cancellable(async move {
            let _ = tx_clone.send(false);
            tokio::time::sleep(Duration::from_millis(5)).await;
            99u8
        })
        .await;
    assert_eq!(res.ok(), Some(99));

    let _ = tx.send(true);
    assert!(matches!(
        tok.run_cancellable(async { 1u8 }).await,
        Err(TransportError::Cancelled)
    ));

    // TransportPolicy with scoped PrivateFixtureCidr & Pilot env gating AwsDemo fail-closed
    let mut demo_appr = pilot_appr.clone();
    demo_appr.profile = ExecutionProfile::AwsDemo;
    let cidr = PrivateFixtureCidr::new("10.220.0.0".parse().unwrap_or_else(|e| panic!("{e}")), 16)
        .unwrap_or_else(|e| panic!("{e}"));
    let demo_tp = TransportPolicy::from_approval(&demo_appr, 10, None, Some(cidr))
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(demo_tp
        .destination_policy()
        .validate_ip("10.220.5.5".parse().unwrap_or_else(|e| panic!("{e}")))
        .is_ok());
    assert_eq!(
        demo_tp.validate_runtime_gate(AppEnvironment::Pilot),
        Err(PolicyViolation::HostedProfileDisabled)
    );

    // is_disallowed_redirect unit boundary tests (empty-after-trim, control chars, embedded creds, same-origin)
    let local_orig =
        TargetOrigin::parse_for_profile("http://127.0.0.1:4101", ExecutionProfile::Local)
            .unwrap_or_else(|e| panic!("{e}"));
    let empty_hdrs = HeaderMap::new();
    assert!(is_disallowed_redirect(&empty_hdrs, &local_orig));

    let mut ws_hdrs = HeaderMap::new();
    ws_hdrs.insert(LOCATION, HeaderValue::from_static("   "));
    assert!(is_disallowed_redirect(&ws_hdrs, &local_orig));

    let mut ctrl_hdrs = HeaderMap::new();
    ctrl_hdrs.insert(LOCATION, HeaderValue::from_static("/ok\tbad"));
    assert!(is_disallowed_redirect(&ctrl_hdrs, &local_orig));

    let mut cred_hdrs = HeaderMap::new();
    cred_hdrs.insert(
        LOCATION,
        HeaderValue::from_static("http://user@127.0.0.1:4101/ok"),
    );
    assert!(is_disallowed_redirect(&cred_hdrs, &local_orig));

    let mut off_hdrs = HeaderMap::new();
    off_hdrs.insert(
        LOCATION,
        HeaderValue::from_static("http://127.0.0.1:9999/ok"),
    );
    assert!(is_disallowed_redirect(&off_hdrs, &local_orig));

    let mut same_hdrs = HeaderMap::new();
    same_hdrs.insert(LOCATION, HeaderValue::from_static("/tenants/a"));
    assert!(!is_disallowed_redirect(&same_hdrs, &local_orig));
}
