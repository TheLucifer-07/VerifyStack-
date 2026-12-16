mod common;

use std::collections::BTreeSet;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};

use proptest::prelude::*;
use reqwest::header::{HeaderMap, HeaderValue, CONTENT_ENCODING, CONTENT_TYPE};
use vs_core::{
    evaluate, ActorIdentityObservation, ContextObservation, ContextSnapshot, DenialContract,
    DenialStatus, JsonPointer, RelativePath, RunObservations, SyntheticMarker,
    TransportFailureKind, VerificationOutcome,
};
use vs_transport::{
    build_inspected_probe_observation, classify_ip, incomplete_truncated,
    inspect_bounded_probe_payload, inspect_denial_and_markers_body, AllowedPath, AppEnvironment,
    ApprovalState, BodyReadFailure, CancellationSource, DestinationPolicy, ExecutionProfile,
    PolicyValidatingResolver, PolicyViolation, ProbeMethod, ProbeTransport, ProbeTransportConfig,
    StaticDnsLookup, TargetApproval, TargetApprovalId, TargetOrigin, TargetVersion,
    TransportPolicy,
};

fn valid_context_snapshot(plan: &vs_core::ExecutionPlan) -> ContextSnapshot {
    ContextSnapshot {
        expected_contract: plan.context_contract,
        verified_trusted_source: true,
        owner: ActorIdentityObservation {
            alias: plan.owner_actor.clone(),
            subject: "sub-owner".to_owned(),
            tenant_id: "ten-owner".to_owned(),
            active: true,
            expired: false,
            fixture_revision: "fix-1".to_owned(),
            deployment_revision: "dep-1".to_owned(),
        },
        challenger: ActorIdentityObservation {
            alias: plan.challenger_actor.clone(),
            subject: "sub-chal".to_owned(),
            tenant_id: "ten-chal".to_owned(),
            active: true,
            expired: false,
            fixture_revision: "fix-1".to_owned(),
            deployment_revision: "dep-1".to_owned(),
        },
    }
}

proptest! {
    #![proptest_config(ProptestConfig { cases: 10000, .. ProptestConfig::default() })]

    // Property 1: Unapproved or invalid targets cannot produce validated execution destinations
    #[test]
    fn prop_unapproved_origins_and_special_ips_cannot_authorize_destinations(
        scheme in prop_oneof![Just("http"), Just("ftp"), Just("ws"), Just("file")],
        host in "[a-z0-9-]{1,12}\\.[a-z]{2,5}",
        port in 1u16..65535u16,
    ) {
        let raw = format!("{scheme}://{host}:{port}");
        prop_assert!(TargetOrigin::parse_for_profile(&raw, ExecutionProfile::AwsDemo).is_err());
        prop_assert!(TargetOrigin::parse_for_profile(&raw, ExecutionProfile::ControlledPilot).is_err());
    }

    // Property 2: Invalid paths cannot create executable AllowedPath or ApprovedRequestTarget
    #[test]
    fn prop_invalid_paths_rejected_without_executable_target(
        bad in prop_oneof![
            Just("/../etc/passwd".to_owned()),
            Just("/api/%2f/inv".to_owned()),
            Just("relative/no/leading/slash".to_owned()),
            Just("/api?query=1".to_owned()),
            Just("/api#frag".to_owned()),
            Just(format!("/{}", "x".repeat(512))),
        ]
    ) {
        prop_assert!(AllowedPath::parse(&bad).is_err());
    }

    // Property 3: Unsupported HTTP methods cannot enter probe transport
    #[test]
    fn prop_unsupported_http_methods_always_rejected(
        method in "[A-Z]{1,10}".prop_filter("non-get", |m| !m.eq_ignore_ascii_case("GET"))
    ) {
        prop_assert!(ProbeMethod::parse(&method).is_err());
    }

    // Property 4 & 5: Incomplete or oversized inspection cannot become complete or report safe marker absence
    #[test]
    fn prop_incomplete_or_oversized_response_never_asserts_clean_or_passes(
        status in 200u16..599u16,
        body_len in 65537usize..70000usize,
    ) {
        let denial = DenialContract {
            status: DenialStatus::Forbidden403,
            code_pointer: JsonPointer::parse("p", "/code").unwrap_or_else(|e| panic!("{e}")),
            code_value: "TENANT_ACCESS_DENIED".to_owned(),
        };
        let markers = vec![SyntheticMarker::parse("synthetic-b-canary-001").unwrap_or_else(|e| panic!("{e}"))];

        let mut hdrs = HeaderMap::new();
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let res_over = inspect_bounded_probe_payload(
            &hdrs,
            Err(BodyReadFailure::OversizedBody),
            None,
            Some((&denial, &markers, status)),
        );
        prop_assert!(!res_over.inspection_complete);
        prop_assert_ne!(res_over.protected_marker_seen, Some(false));

        let payload = vec![b'a'; body_len];
        let direct_over = inspect_denial_and_markers_body(status, &payload, &denial, &markers);
        prop_assert!(!direct_over.inspection_complete);
        prop_assert!(direct_over.truncated_or_malformed);
        prop_assert_ne!(direct_over.protected_marker_seen, Some(false));
    }

    // Property 6: Invalid JSON / unsupported encodings cannot assert clean marker or pass through W02
    #[test]
    fn prop_invalid_json_or_encoding_cannot_produce_pass(
        raw in proptest::collection::vec(any::<u8>(), 0..256),
        bad_enc in prop_oneof![Just("gzip"), Just("br"), Just("deflate"), Just("zstd")],
    ) {
        let denial = DenialContract {
            status: DenialStatus::Forbidden403,
            code_pointer: JsonPointer::parse("p", "/code").unwrap_or_else(|e| panic!("{e}")),
            code_value: "TENANT_ACCESS_DENIED".to_owned(),
        };
        let markers = vec![SyntheticMarker::parse("synthetic-b-canary-001").unwrap_or_else(|e| panic!("{e}"))];

        let mut hdrs = HeaderMap::new();
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        hdrs.insert(CONTENT_ENCODING, HeaderValue::from_static(bad_enc));
        let enc_out = inspect_bounded_probe_payload(&hdrs, Ok(&raw), None, Some((&denial, &markers, 403)));
        prop_assert!(!enc_out.inspection_complete);
        prop_assert!(enc_out.unsupported_media_type);

        // If raw is invalid UTF-8 or malformed JSON, inspection_complete must be false
        let raw_parsed = vs_core::parse_strict_json_value(&raw, 256).is_ok();
        let out = inspect_denial_and_markers_body(403, &raw, &denial, &markers);
        prop_assert_eq!(out.inspection_complete, raw_parsed);
        if !out.inspection_complete {
            prop_assert_ne!(out.protected_marker_seen, Some(false));
        }
    }

    // Property 7: Equivalent valid configurations produce identical policy validation decisions
    #[test]
    fn prop_equivalent_origin_and_cidr_policy_decisions_deterministic(
        a in 1u8..254u8,
        b in 0u8..255u8,
        c in 0u8..255u8,
        d in 1u8..254u8,
        host_upper in any::<bool>(),
    ) {
        let ip = IpAddr::V4(Ipv4Addr::new(a, b, c, d));
        let host = if host_upper { "FIXTURE.EXAMPLE.TEST" } else { "fixture.example.test" };
        let o1 = TargetOrigin::parse_for_profile(&format!("https://{host}"), ExecutionProfile::ControlledPilot);
        let o2 = TargetOrigin::parse_for_profile("https://fixture.example.test:443", ExecutionProfile::ControlledPilot);
        prop_assert_eq!(o1.is_ok(), o2.is_ok());
        if let (Ok(x), Ok(y)) = (o1, o2) {
            prop_assert_eq!(x.as_str(), y.as_str());
        }

        let p1 = DestinationPolicy::new(ExecutionProfile::ControlledPilot, host, 443);
        let p2 = DestinationPolicy::new(ExecutionProfile::ControlledPilot, "fixture.example.test", 443);
        prop_assert_eq!(p1.validate_ip(ip), p2.validate_ip(ip));
        prop_assert_eq!(p1.validate_ip(ip).is_ok(), classify_ip(ip).is_globally_routable());
    }

    // Property 9 & 10: Policy or transport failures NEVER produce PASS through W02
    #[test]
    fn prop_policy_and_transport_failures_never_pass_w02(
        failure_kind in prop_oneof![
            Just(TransportFailureKind::PolicyBlocked),
            Just(TransportFailureKind::RedirectBlocked),
            Just(TransportFailureKind::Timeout),
            Just(TransportFailureKind::TlsFailure),
            Just(TransportFailureKind::NetworkError),
            Just(TransportFailureKind::InternalError),
        ],
        probe_idx in 0usize..5usize,
    ) {
        let plan = common::ti001_plan();
        let snap = valid_context_snapshot(&plan);
        let mut probes = Vec::new();
        for (i, step) in plan.probes.iter().enumerate() {
            if i == probe_idx {
                let mut obs = build_inspected_probe_observation(
                    step,
                    Some("attempt-1"),
                    200,
                    incomplete_truncated(),
                    5,
                    Some(failure_kind),
                );
                obs.truncated_or_malformed = true;
                probes.push(obs);
                break;
            }
            probes.push(vs_core::ProbeObservation {
                ordinal: step.ordinal,
                kind: step.kind,
                actor: step.actor.clone(),
                path: step.path.clone(),
                attempt_id: Some("attempt-1".to_owned()),
                status: Some(if i == 2 { 403 } else { 200 }),
                control_ok: if i == 2 { None } else { Some(true) },
                denial_match: if i == 2 { Some(true) } else { None },
                protected_marker_seen: if i == 2 { Some(false) } else { None },
                inspection_complete: true,
                unsupported_media_type: false,
                truncated_or_malformed: false,
                latency_ms: 1,
                transport_error: None,
            });
        }

        let obs = RunObservations {
            attempt_id: Some("attempt-1".to_owned()),
            context: ContextObservation {
                pre: Some(snap.clone()),
                post: Some(snap),
                pre_error: None,
                post_error: None,
            },
            probes,
            execution_error: Some(failure_kind),
        };
        let eval = evaluate(&plan, &obs);
        prop_assert_ne!(eval.outcome, VerificationOutcome::Pass);
        prop_assert!(eval.blocks_release);
    }
}

// Property 8: Cancelled executions cannot schedule subsequent probes
#[tokio::test]
async fn prop_cancelled_executions_never_schedule_probes() {
    let origin = TargetOrigin::parse_for_profile("http://127.0.0.1:8081", ExecutionProfile::Local)
        .unwrap_or_else(|e| panic!("{e}"));
    let mut allowed = BTreeSet::new();
    allowed.insert("/api/context/identity".to_owned());
    allowed.insert("/api/invoices/inv_b_001".to_owned());
    allowed.insert("/api/invoices/inv_a_001".to_owned());
    let approval = TargetApproval {
        approval_id: TargetApprovalId::parse("appr-prop-cancel").unwrap_or_else(|e| panic!("{e}")),
        version: TargetVersion::parse("v1").unwrap_or_else(|e| panic!("{e}")),
        profile: ExecutionProfile::Local,
        origin,
        allowed_paths: allowed,
        expires_at_epoch_secs: u64::MAX,
        state: ApprovalState::Active,
    };
    let policy =
        TransportPolicy::from_approval(&approval, 1, None, None).unwrap_or_else(|e| panic!("{e}"));
    let transport = ProbeTransport::new(ProbeTransportConfig::new(
        policy.clone(),
        AppEnvironment::Local,
    ))
    .unwrap_or_else(|e| panic!("{e}"));
    let plan = common::ti001_plan();
    let ident_path =
        RelativePath::parse("ident", "/api/context/identity").unwrap_or_else(|e| panic!("{e}"));
    let creds = vs_transport::ActorCredentials {
        owner_token: vs_transport::LocalSecret::new("tok-b".to_owned())
            .unwrap_or_else(|e| panic!("{e}")),
        challenger_token: vs_transport::LocalSecret::new("tok-a".to_owned())
            .unwrap_or_else(|e| panic!("{e}")),
    };

    for _ in 0..50 {
        let (src, tok) = CancellationSource::new();
        src.cancel();
        let obs = transport
            .execute_verified_run(policy.approved_target(), &plan, &creds, &ident_path, &tok)
            .await;
        assert!(obs.probes.is_empty());
        assert_eq!(transport.metrics_snapshot().requests_attempted, 0);
    }
}

struct SplitMix64(u64);

impl SplitMix64 {
    fn next_u64(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9E37_79B9_7F4A_7C15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xBF58_476D_1CE4_E5B9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94D0_49BB_1331_11EB);
        z ^ (z >> 31)
    }

    fn gen_bytes(&mut self, max_len: usize) -> Vec<u8> {
        let len = (self.next_u64() as usize) % (max_len + 1);
        let mut out = Vec::with_capacity(len);
        for _ in 0..len {
            out.push((self.next_u64() & 0xFF) as u8);
        }
        out
    }

    fn gen_ascii_str(&mut self, max_len: usize) -> String {
        let len = (self.next_u64() as usize) % (max_len + 1);
        let mut out = String::with_capacity(len);
        for _ in 0..len {
            let b = 0x20 + ((self.next_u64() % 95) as u8);
            out.push(b as char);
        }
        out
    }
}

#[tokio::test]
async fn fuzz_w03_transport_targets_paths_destinations_inspector_and_observations_bounded() {
    let mut rng = SplitMix64(0x5645_5249_5354_4B33);
    let denial = DenialContract {
        status: DenialStatus::Forbidden403,
        code_pointer: JsonPointer::parse("p", "/code").unwrap_or_else(|e| panic!("{e}")),
        code_value: "TENANT_ACCESS_DENIED".to_owned(),
    };
    let markers =
        vec![SyntheticMarker::parse("synthetic-b-canary-001").unwrap_or_else(|e| panic!("{e}"))];

    // 1. Fuzz TargetOrigin + AllowedPath + TargetApprovalId + TargetVersion (5,000 iterations)
    for _ in 0..5_000 {
        let s = rng.gen_ascii_str(120);
        let _ = TargetOrigin::parse_for_profile(&s, ExecutionProfile::Local);
        let _ = TargetOrigin::parse_for_profile(&s, ExecutionProfile::AwsDemo);
        let _ = TargetOrigin::parse_for_profile(&s, ExecutionProfile::ControlledPilot);
        let _ = AllowedPath::parse(&s);
        let _ = TargetApprovalId::parse(&s);
        let _ = TargetVersion::parse(&s);
    }

    // 2. Fuzz DestinationPolicy + PolicyValidatingResolver IPv4/IPv6 classification (5,000 iterations)
    let pilot_dest =
        DestinationPolicy::new(ExecutionProfile::ControlledPilot, "pilot.example.test", 443);
    for _ in 0..5_000 {
        let is_v6 = (rng.next_u64() & 1) == 1;
        let ip = if is_v6 {
            let hi = rng.next_u64();
            let lo = rng.next_u64();
            IpAddr::V6(std::net::Ipv6Addr::from(
                ((hi as u128) << 64) | (lo as u128),
            ))
        } else {
            IpAddr::V4(Ipv4Addr::from((rng.next_u64() & 0xFFFF_FFFF) as u32))
        };
        let cls = classify_ip(ip);
        let res = pilot_dest.validate_ip(ip);
        assert_eq!(res.is_ok(), cls.is_globally_routable());
        let sa = SocketAddr::new(ip, 443);
        let _ = pilot_dest.validate_resolved_addrs(&[sa]);
    }

    // 3. Fuzz response inspection (headers + raw arbitrary byte streams) (5,000 iterations)
    for _ in 0..5_000 {
        let bytes = rng.gen_bytes(512);
        let mut hdrs = HeaderMap::new();
        hdrs.insert(CONTENT_TYPE, HeaderValue::from_static("application/json"));
        let out =
            inspect_bounded_probe_payload(&hdrs, Ok(&bytes), None, Some((&denial, &markers, 403)));
        if !out.inspection_complete {
            assert_ne!(out.protected_marker_seen, Some(false));
        }
    }

    // 4. Fuzz PolicyValidatingResolver with mocked DNS answers (500 async iterations)
    for _ in 0..500 {
        let v4 = Ipv4Addr::from((rng.next_u64() & 0xFFFF_FFFF) as u32);
        let resolver = PolicyValidatingResolver::new(
            pilot_dest.clone(),
            std::sync::Arc::new(StaticDnsLookup::fixed(vec![IpAddr::V4(v4)])),
            true,
        );
        let out = resolver.resolve_and_validate("pilot.example.test").await;
        if classify_ip(IpAddr::V4(v4)).is_globally_routable() {
            assert!(out.is_ok());
        } else {
            assert!(matches!(
                out.err(),
                Some(
                    PolicyViolation::ForbiddenDestinationIp
                        | PolicyViolation::LocalExceptionInHostedProfile
                )
            ));
        }
    }
}
