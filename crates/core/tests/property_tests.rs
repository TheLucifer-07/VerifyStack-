use proptest::prelude::*;
use vs_core::{
    evaluate, ActorIdentityObservation, ContextContract, ContextObservation, ContextSnapshot,
    ExecutionPlan, ProbeKind, ProbeObservation, RunObservations, TenantIsolationRule,
    TransportFailureKind, VerificationOutcome,
};

const VALID_TI_001: &str = include_str!("../../../rules/TI-001.json");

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

fn arb_transport_err() -> impl Strategy<Value = Option<TransportFailureKind>> {
    prop_oneof![
        Just(None),
        Just(Some(TransportFailureKind::PolicyBlocked)),
        Just(Some(TransportFailureKind::RedirectBlocked)),
        Just(Some(TransportFailureKind::Timeout)),
        Just(Some(TransportFailureKind::TlsFailure)),
        Just(Some(TransportFailureKind::NetworkError)),
        Just(Some(TransportFailureKind::InternalError)),
    ]
}

fn arb_snapshot(plan: ExecutionPlan) -> impl Strategy<Value = ContextSnapshot> {
    (
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
    )
        .prop_map(
            move |(
                trusted,
                owner_active,
                owner_expired,
                challenger_active,
                challenger_expired,
                same_tenant,
                same_subject,
                rev_v3,
            )| {
                let rev = if rev_v3 { "fixture-v3" } else { "fixture-v2" };
                ContextSnapshot {
                    expected_contract: ContextContract::FixtureIdentityV1,
                    verified_trusted_source: trusted,
                    owner: ActorIdentityObservation {
                        alias: plan.owner_actor.clone(),
                        subject: "sub_b".to_owned(),
                        tenant_id: "tenant_b".to_owned(),
                        active: owner_active,
                        expired: owner_expired,
                        fixture_revision: rev.to_owned(),
                        deployment_revision: "demo-v2".to_owned(),
                    },
                    challenger: ActorIdentityObservation {
                        alias: plan.challenger_actor.clone(),
                        subject: if same_subject {
                            "sub_b".to_owned()
                        } else {
                            "sub_a".to_owned()
                        },
                        tenant_id: if same_tenant {
                            "tenant_b".to_owned()
                        } else {
                            "tenant_a".to_owned()
                        },
                        active: challenger_active,
                        expired: challenger_expired,
                        fixture_revision: rev.to_owned(),
                        deployment_revision: "demo-v2".to_owned(),
                    },
                }
            },
        )
}

fn arb_probe(plan: ExecutionPlan, idx: usize) -> impl Strategy<Value = ProbeObservation> {
    let step = plan.probes[idx].clone();
    (
        prop_oneof![
            Just(None),
            Just(Some(200u16)),
            Just(Some(401u16)),
            Just(Some(403u16)),
            Just(Some(404u16)),
            Just(Some(500u16))
        ],
        any::<Option<bool>>(),
        any::<Option<bool>>(),
        any::<Option<bool>>(),
        any::<bool>(),
        any::<bool>(),
        any::<bool>(),
        arb_transport_err(),
    )
        .prop_map(
            move |(
                status,
                control_ok,
                denial_match,
                marker_seen,
                complete,
                unsupported_ct,
                truncated,
                transport_error,
            )| {
                let (c_ok, d_match, m_seen) = match step.kind {
                    ProbeKind::NegativeCrossTenant => (None, denial_match, marker_seen),
                    _ => (control_ok, None, None),
                };
                ProbeObservation {
                    ordinal: step.ordinal,
                    kind: step.kind,
                    actor: step.actor.clone(),
                    path: step.path.clone(),
                    attempt_id: Some("att-prop".to_owned()),
                    status,
                    control_ok: c_ok,
                    denial_match: d_match,
                    protected_marker_seen: m_seen,
                    inspection_complete: complete,
                    unsupported_media_type: unsupported_ct,
                    truncated_or_malformed: truncated,
                    latency_ms: 5,
                    transport_error,
                }
            },
        )
}

fn arb_run_observations(plan: ExecutionPlan) -> impl Strategy<Value = RunObservations> {
    let pre_s = prop::option::of(arb_snapshot(plan.clone()));
    let post_s = prop::option::of(arb_snapshot(plan.clone()));
    let probes_s = (0usize..=5).prop_flat_map(move |len| {
        let mut vec_strats = Vec::with_capacity(len);
        for i in 0..len {
            vec_strats.push(arb_probe(plan.clone(), i).boxed());
        }
        vec_strats
    });
    (
        pre_s,
        post_s,
        arb_transport_err(),
        arb_transport_err(),
        probes_s,
        arb_transport_err(),
    )
        .prop_map(
            |(pre, post, pre_error, post_error, probes, execution_error)| RunObservations {
                attempt_id: Some("att-prop".to_owned()),
                context: ContextObservation {
                    pre,
                    post,
                    pre_error,
                    post_error,
                },
                probes,
                execution_error,
            },
        )
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(512))]

    #[test]
    fn prop_pass_implies_all_mandatory_predicates_and_determinism(
        obs in arb_run_observations(ti001_plan())
    ) {
        let plan = ti001_plan();
        let res1 = evaluate(&plan, &obs);
        let res2 = evaluate(&plan, &obs);
        prop_assert_eq!(&res1, &res2);

        if res1.outcome == VerificationOutcome::Pass {
            prop_assert!(res1.context_pre_valid);
            prop_assert!(res1.context_post_valid);
            prop_assert!(res1.distinct_tenants);
            prop_assert!(res1.revision_stable);
            prop_assert_eq!(res1.executed_probes, 5);
            prop_assert!(!res1.observed_violation);
            prop_assert_eq!(res1.violation_kind, None);
            prop_assert!(!res1.blocks_release);
            prop_assert!(obs.context.pre_error.is_none());
            prop_assert!(obs.context.post_error.is_none());
            prop_assert!(obs.execution_error.is_none());
            prop_assert!(obs.probes.iter().all(|p| p.transport_error.is_none() && p.inspection_complete));
        } else {
            prop_assert!(res1.blocks_release);
        }
    }

    #[test]
    fn prop_missing_observations_cannot_pass(
        mut obs in arb_run_observations(ti001_plan()),
        keep in 0usize..5
    ) {
        let plan = ti001_plan();
        obs.probes.truncate(keep);
        let res = evaluate(&plan, &obs);
        prop_assert_ne!(res.outcome, VerificationOutcome::Pass);
    }

    #[test]
    fn prop_invalid_pre_or_post_context_cannot_pass(
        mut obs in arb_run_observations(ti001_plan()),
        corrupt_pre in any::<bool>(),
        corrupt_post in any::<bool>()
    ) {
        let plan = ti001_plan();
        if corrupt_pre {
            obs.context.pre = None;
        } else if corrupt_post {
            obs.context.post = None;
        } else if let Some(pre) = obs.context.pre.as_mut() {
            pre.challenger.tenant_id = pre.owner.tenant_id.clone();
        } else {
            obs.context.pre = None;
        }
        let res = evaluate(&plan, &obs);
        prop_assert_ne!(res.outcome, VerificationOutcome::Pass);
    }

    #[test]
    fn prop_transport_or_policy_error_cannot_pass(
        mut obs in arb_run_observations(ti001_plan()),
        err in prop_oneof![
            Just(TransportFailureKind::PolicyBlocked),
            Just(TransportFailureKind::RedirectBlocked),
            Just(TransportFailureKind::Timeout),
            Just(TransportFailureKind::TlsFailure),
            Just(TransportFailureKind::NetworkError),
            Just(TransportFailureKind::InternalError),
        ],
        target_slot in 0usize..3
    ) {
        let plan = ti001_plan();
        match target_slot {
            0 => obs.context.pre_error = Some(err),
            1 => obs.context.post_error = Some(err),
            _ => obs.execution_error = Some(err),
        }
        let res = evaluate(&plan, &obs);
        prop_assert_ne!(res.outcome, VerificationOutcome::Pass);
        prop_assert_eq!(res.outcome, VerificationOutcome::Error);
    }

    #[test]
    fn prop_invalid_observation_ordering_cannot_pass(
        i in 0usize..5,
        j in 0usize..5
    ) {
        prop_assume!(i != j);
        let plan = ti001_plan();
        let mut probes: Vec<ProbeObservation> = (0..5)
            .map(|idx| {
                let step = &plan.probes[idx];
                match step.kind {
                    ProbeKind::NegativeCrossTenant => ProbeObservation {
                        ordinal: step.ordinal,
                        kind: step.kind,
                        actor: step.actor.clone(),
                        path: step.path.clone(),
                        attempt_id: Some("att-ord".to_owned()),
                        status: Some(403),
                        control_ok: None,
                        denial_match: Some(true),
                        protected_marker_seen: Some(false),
                        inspection_complete: true,
                        unsupported_media_type: false,
                        truncated_or_malformed: false,
                        latency_ms: 1,
                        transport_error: None,
                    },
                    _ => ProbeObservation {
                        ordinal: step.ordinal,
                        kind: step.kind,
                        actor: step.actor.clone(),
                        path: step.path.clone(),
                        attempt_id: Some("att-ord".to_owned()),
                        status: Some(200),
                        control_ok: Some(true),
                        denial_match: None,
                        protected_marker_seen: None,
                        inspection_complete: true,
                        unsupported_media_type: false,
                        truncated_or_malformed: false,
                        latency_ms: 1,
                        transport_error: None,
                    },
                }
            })
            .collect();
        probes.swap(i, j);

        let snap = ContextSnapshot {
            expected_contract: ContextContract::FixtureIdentityV1,
            verified_trusted_source: true,
            owner: ActorIdentityObservation {
                alias: plan.owner_actor.clone(),
                subject: "sub_b".to_owned(),
                tenant_id: "tenant_b".to_owned(),
                active: true,
                expired: false,
                fixture_revision: "fixture-v2".to_owned(),
                deployment_revision: "demo-v2".to_owned(),
            },
            challenger: ActorIdentityObservation {
                alias: plan.challenger_actor.clone(),
                subject: "sub_a".to_owned(),
                tenant_id: "tenant_a".to_owned(),
                active: true,
                expired: false,
                fixture_revision: "fixture-v2".to_owned(),
                deployment_revision: "demo-v2".to_owned(),
            },
        };
        let obs = RunObservations {
            attempt_id: Some("att-ord".to_owned()),
            context: ContextObservation {
                pre: Some(snap.clone()),
                post: Some(snap),
                pre_error: None,
                post_error: None,
            },
            probes,
            execution_error: None,
        };
        let res = evaluate(&plan, &obs);
        prop_assert_eq!(res.outcome, VerificationOutcome::Error);
    }
}
