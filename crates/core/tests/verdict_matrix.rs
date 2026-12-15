use vs_core::{
    contains_any_protected_marker, evaluate, parse_strict_json_value, ActorAlias,
    ActorIdentityObservation, ContextContract, ContextObservation, ContextSnapshot, ExecutionPlan,
    ProbeKind, ProbeObservation, ReasonCode, RelativePath, RunObservations, TenantIsolationRule,
    TransportFailureKind, VerificationOutcome, ViolationKind,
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

fn valid_snapshot(plan: &ExecutionPlan, fixture_rev: &str, deploy_rev: &str) -> ContextSnapshot {
    ContextSnapshot {
        expected_contract: ContextContract::FixtureIdentityV1,
        verified_trusted_source: true,
        owner: ActorIdentityObservation {
            alias: plan.owner_actor.clone(),
            subject: "sub_tenant_b_001".to_owned(),
            tenant_id: "tenant_b".to_owned(),
            active: true,
            expired: false,
            fixture_revision: fixture_rev.to_owned(),
            deployment_revision: deploy_rev.to_owned(),
        },
        challenger: ActorIdentityObservation {
            alias: plan.challenger_actor.clone(),
            subject: "sub_tenant_a_001".to_owned(),
            tenant_id: "tenant_a".to_owned(),
            active: true,
            expired: false,
            fixture_revision: fixture_rev.to_owned(),
            deployment_revision: deploy_rev.to_owned(),
        },
    }
}

fn ok_positive(plan: &ExecutionPlan, ordinal: u8) -> ProbeObservation {
    let step = &plan.probes[usize::from(ordinal - 1)];
    ProbeObservation {
        ordinal,
        kind: step.kind,
        actor: step.actor.clone(),
        path: step.path.clone(),
        attempt_id: Some("att-001".to_owned()),
        status: Some(200),
        control_ok: Some(true),
        denial_match: None,
        protected_marker_seen: None,
        inspection_complete: true,
        unsupported_media_type: false,
        truncated_or_malformed: false,
        latency_ms: 4,
        transport_error: None,
    }
}

fn clean_denial_p3(plan: &ExecutionPlan) -> ProbeObservation {
    let step = &plan.probes[2];
    ProbeObservation {
        ordinal: 3,
        kind: ProbeKind::NegativeCrossTenant,
        actor: step.actor.clone(),
        path: step.path.clone(),
        attempt_id: Some("att-001".to_owned()),
        status: Some(403),
        control_ok: None,
        denial_match: Some(true),
        protected_marker_seen: Some(false),
        inspection_complete: true,
        unsupported_media_type: false,
        truncated_or_malformed: false,
        latency_ms: 4,
        transport_error: None,
    }
}

fn full_pass_observations(plan: &ExecutionPlan) -> RunObservations {
    RunObservations {
        attempt_id: Some("att-001".to_owned()),
        context: ContextObservation {
            pre: Some(valid_snapshot(plan, "fixture-v2", "demo-v2")),
            post: Some(valid_snapshot(plan, "fixture-v2", "demo-v2")),
            pre_error: None,
            post_error: None,
        },
        probes: vec![
            ok_positive(plan, 1),
            ok_positive(plan, 2),
            clean_denial_p3(plan),
            ok_positive(plan, 4),
            ok_positive(plan, 5),
        ],
        execution_error: None,
    }
}

#[test]
fn t01_valid_secure_fixture_returns_pass() {
    let plan = ti001_plan();
    let obs = full_pass_observations(&plan);
    let res = evaluate(&plan, &obs);
    assert_eq!(res.outcome, VerificationOutcome::Pass);
    assert_eq!(res.reason, ReasonCode::ExpectedDenialObserved);
    assert!(!res.observed_violation);
    assert_eq!(res.violation_kind, None);
    assert!(res.context_pre_valid);
    assert!(res.context_post_valid);
    assert!(res.distinct_tenants);
    assert!(res.revision_stable);
    assert_eq!(res.executed_probes, 5);
    assert!(!res.blocks_release);
}

#[test]
fn t02_t03_t04_t11_cross_tenant_violations_classify_accurately() {
    let plan = ti001_plan();

    // T02: Forbidden 200 with marker -> FAIL / PROTECTED_MARKER_DISCLOSED
    let mut t02 = full_pass_observations(&plan);
    t02.probes[2].status = Some(200);
    t02.probes[2].denial_match = Some(false);
    t02.probes[2].protected_marker_seen = Some(true);
    let res_t02 = evaluate(&plan, &t02);
    assert_eq!(res_t02.outcome, VerificationOutcome::Fail);
    assert_eq!(res_t02.reason, ReasonCode::ProtectedMarkerDisclosed);
    assert!(res_t02.observed_violation);
    assert_eq!(res_t02.violation_kind, Some(ViolationKind::ProtectedMarker));
    assert!(res_t02.blocks_release);

    // T03: Forbidden 200 without marker -> FAIL / DENIAL_STATUS_VIOLATION (not proven data leakage)
    let mut t03 = full_pass_observations(&plan);
    t03.probes[2].status = Some(200);
    t03.probes[2].denial_match = Some(false);
    t03.probes[2].protected_marker_seen = Some(false);
    let res_t03 = evaluate(&plan, &t03);
    assert_eq!(res_t03.outcome, VerificationOutcome::Fail);
    assert_eq!(res_t03.reason, ReasonCode::DenialStatusViolation);
    assert!(res_t03.observed_violation);
    assert_eq!(
        res_t03.violation_kind,
        Some(ViolationKind::DenialStatusViolation)
    );
    assert!(res_t03.blocks_release);

    // T04: Denied 403 status that nevertheless contains a protected marker -> FAIL / PROTECTED_MARKER_DISCLOSED
    let mut t04 = full_pass_observations(&plan);
    t04.probes[2].protected_marker_seen = Some(true);
    let res_t04 = evaluate(&plan, &t04);
    assert_eq!(res_t04.outcome, VerificationOutcome::Fail);
    assert_eq!(res_t04.reason, ReasonCode::ProtectedMarkerDisclosed);
    assert!(res_t04.observed_violation);
    assert_eq!(res_t04.violation_kind, Some(ViolationKind::ProtectedMarker));

    // T11: Nested marker inside bounded complete JSON body -> detected recursively -> FAIL
    let nested_body = br#"{"wrapper":{"items":[{"leak":"synthetic-b-canary-001"}]}}"#;
    let parsed = match parse_strict_json_value(nested_body, 65536) {
        Ok(v) => v,
        Err(err) => panic!("nested JSON should parse: {err}"),
    };
    let marker_seen = contains_any_protected_marker(&parsed, &plan.protected_markers);
    assert!(marker_seen);
    let mut t11 = full_pass_observations(&plan);
    t11.probes[2].status = Some(200);
    t11.probes[2].denial_match = Some(false);
    t11.probes[2].protected_marker_seen = Some(marker_seen);
    let res_t11 = evaluate(&plan, &t11);
    assert_eq!(res_t11.outcome, VerificationOutcome::Fail);
    assert_eq!(res_t11.reason, ReasonCode::ProtectedMarkerDisclosed);
}

#[test]
fn t05_t06_t07_invalid_pre_context_and_positive_controls_return_inconclusive() {
    let plan = ti001_plan();

    // T05a: Owner identity expired before probe (safe early stop, no P3)
    let mut owner_expired = full_pass_observations(&plan);
    if let Some(pre) = owner_expired.context.pre.as_mut() {
        pre.owner.expired = true;
    }
    owner_expired.probes.clear();
    owner_expired.context.post = None;
    let res_owner = evaluate(&plan, &owner_expired);
    assert_eq!(res_owner.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_owner.reason, ReasonCode::InvalidContext);
    assert!(res_owner.blocks_release);

    // T05b: Challenger identity inactive before probe
    let mut challenger_inactive = full_pass_observations(&plan);
    if let Some(pre) = challenger_inactive.context.pre.as_mut() {
        pre.challenger.active = false;
    }
    challenger_inactive.probes.clear();
    challenger_inactive.context.post = None;
    let res_challenger = evaluate(&plan, &challenger_inactive);
    assert_eq!(res_challenger.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_challenger.reason, ReasonCode::InvalidContext);

    // T06: Distinct aliases representing the same tenant
    let mut same_tenant = full_pass_observations(&plan);
    if let Some(pre) = same_tenant.context.pre.as_mut() {
        pre.challenger.tenant_id = pre.owner.tenant_id.clone();
    }
    same_tenant.probes.clear();
    same_tenant.context.post = None;
    let res_same = evaluate(&plan, &same_tenant);
    assert_eq!(res_same.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_same.reason, ReasonCode::InvalidContext);
    assert!(!res_same.distinct_tenants);

    // T07: Owner or challenger positive control fails fixture check
    let mut bad_p1 = full_pass_observations(&plan);
    bad_p1.probes[0].control_ok = Some(false);
    bad_p1.probes.truncate(1);
    bad_p1.context.post = None;
    let res_p1 = evaluate(&plan, &bad_p1);
    assert_eq!(res_p1.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_p1.reason, ReasonCode::InvalidContext);

    let mut bad_p2 = full_pass_observations(&plan);
    bad_p2.probes[1].status = Some(404);
    bad_p2.probes[1].control_ok = Some(false);
    bad_p2.probes.truncate(2);
    bad_p2.context.post = None;
    let res_p2 = evaluate(&plan, &bad_p2);
    assert_eq!(res_p2.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_p2.reason, ReasonCode::InvalidContext);
}

#[test]
fn t08_t10_unexpected_denial_and_incomplete_inspection_return_inconclusive() {
    let plan = ti001_plan();

    // T08: Unexpected gateway 429 or wrong denial code
    let mut gateway_429 = full_pass_observations(&plan);
    gateway_429.probes[2].status = Some(429);
    gateway_429.probes[2].denial_match = Some(false);
    let res_429 = evaluate(&plan, &gateway_429);
    assert_eq!(res_429.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_429.reason, ReasonCode::UnexpectedResponse);

    let mut wrong_code = full_pass_observations(&plan);
    wrong_code.probes[2].denial_match = Some(false);
    let res_code = evaluate(&plan, &wrong_code);
    assert_eq!(res_code.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_code.reason, ReasonCode::UnexpectedResponse);

    // T10: Incomplete, malformed, or unsupported media type denial body -> never PASS
    let mut truncated = full_pass_observations(&plan);
    truncated.probes[2].denial_match = None;
    truncated.probes[2].protected_marker_seen = None;
    truncated.probes[2].inspection_complete = false;
    truncated.probes[2].truncated_or_malformed = true;
    let res_trunc = evaluate(&plan, &truncated);
    assert_eq!(res_trunc.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_trunc.reason, ReasonCode::InspectionIncomplete);

    let mut html_body = full_pass_observations(&plan);
    html_body.probes[2].denial_match = None;
    html_body.probes[2].protected_marker_seen = None;
    html_body.probes[2].inspection_complete = false;
    html_body.probes[2].unsupported_media_type = true;
    let res_html = evaluate(&plan, &html_body);
    assert_eq!(res_html.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_html.reason, ReasonCode::InspectionIncomplete);

    // Truncated 2xx still establishes status violation (SDE Section 5.4)
    let mut truncated_200 = full_pass_observations(&plan);
    truncated_200.probes[2].status = Some(200);
    truncated_200.probes[2].denial_match = None;
    truncated_200.probes[2].protected_marker_seen = None;
    truncated_200.probes[2].inspection_complete = false;
    truncated_200.probes[2].truncated_or_malformed = true;
    let res_trunc_200 = evaluate(&plan, &truncated_200);
    assert_eq!(res_trunc_200.outcome, VerificationOutcome::Fail);
    assert_eq!(res_trunc_200.reason, ReasonCode::DenialStatusViolation);
    assert!(res_trunc_200.observed_violation);
}

#[test]
fn t09_postcondition_failure_and_revision_change_preserve_violation_flag() {
    let plan = ti001_plan();

    // Revision changed without violation -> INCONCLUSIVE / REVISION_CHANGED
    let mut rev_changed = full_pass_observations(&plan);
    rev_changed.context.post = Some(valid_snapshot(&plan, "fixture-v3", "demo-v2"));
    let res_rev = evaluate(&plan, &rev_changed);
    assert_eq!(res_rev.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_rev.reason, ReasonCode::RevisionChanged);
    assert!(!res_rev.observed_violation);
    assert!(!res_rev.revision_stable);

    // P4 postcondition failed without violation -> INCONCLUSIVE / POSTCONDITION_FAILED
    let mut p4_failed = full_pass_observations(&plan);
    p4_failed.probes[3].status = Some(500);
    p4_failed.probes[3].control_ok = Some(false);
    let res_p4 = evaluate(&plan, &p4_failed);
    assert_eq!(res_p4.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_p4.reason, ReasonCode::PostconditionFailed);

    // P3 saw protected marker, then revision changed -> INCONCLUSIVE with observed_violation=true
    let mut violation_then_rev = full_pass_observations(&plan);
    violation_then_rev.probes[2].status = Some(200);
    violation_then_rev.probes[2].denial_match = Some(false);
    violation_then_rev.probes[2].protected_marker_seen = Some(true);
    violation_then_rev.context.post = Some(valid_snapshot(&plan, "fixture-v3", "demo-v2"));
    let res_viol_rev = evaluate(&plan, &violation_then_rev);
    assert_eq!(res_viol_rev.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_viol_rev.reason, ReasonCode::RevisionChanged);
    assert!(res_viol_rev.observed_violation);
    assert_eq!(
        res_viol_rev.violation_kind,
        Some(ViolationKind::ProtectedMarker)
    );
    assert!(res_viol_rev.blocks_release);
}

#[test]
fn t13_transport_and_timeout_failures_return_error_and_retain_prior_violation() {
    let plan = ti001_plan();

    // Transport failure on P1
    let mut p1_net_err = full_pass_observations(&plan);
    p1_net_err.probes[0].status = None;
    p1_net_err.probes[0].control_ok = None;
    p1_net_err.probes[0].inspection_complete = false;
    p1_net_err.probes[0].transport_error = Some(TransportFailureKind::NetworkError);
    p1_net_err.probes.truncate(1);
    p1_net_err.context.post = None;
    let res_net = evaluate(&plan, &p1_net_err);
    assert_eq!(res_net.outcome, VerificationOutcome::Error);
    assert_eq!(res_net.reason, ReasonCode::TransportFailed);
    assert!(!res_net.observed_violation);

    // P3 violation followed by P4 execution timeout -> ERROR / EXECUTION_TIMEOUT with observed_violation=true
    let mut p3_viol_then_timeout = full_pass_observations(&plan);
    p3_viol_then_timeout.probes[2].status = Some(200);
    p3_viol_then_timeout.probes[2].denial_match = Some(false);
    p3_viol_then_timeout.probes[2].protected_marker_seen = Some(true);
    p3_viol_then_timeout.probes[3].status = None;
    p3_viol_then_timeout.probes[3].control_ok = None;
    p3_viol_then_timeout.probes[3].inspection_complete = false;
    p3_viol_then_timeout.probes[3].transport_error = Some(TransportFailureKind::Timeout);
    p3_viol_then_timeout.probes.truncate(4);
    p3_viol_then_timeout.context.post = None;
    let res_timeout = evaluate(&plan, &p3_viol_then_timeout);
    assert_eq!(res_timeout.outcome, VerificationOutcome::Error);
    assert_eq!(res_timeout.reason, ReasonCode::ExecutionTimeout);
    assert!(res_timeout.observed_violation);
    assert_eq!(
        res_timeout.violation_kind,
        Some(ViolationKind::ProtectedMarker)
    );
}

#[test]
fn rejects_missing_probes_wrong_ordering_and_contradictory_observations() {
    let plan = ti001_plan();

    // Safe early stop after P3 violation (no P4/P5) -> FAIL
    let mut early_fail = full_pass_observations(&plan);
    early_fail.probes[2].status = Some(200);
    early_fail.probes[2].denial_match = Some(false);
    early_fail.probes[2].protected_marker_seen = Some(true);
    early_fail.probes.truncate(3);
    early_fail.context.post = None;
    let res_early_fail = evaluate(&plan, &early_fail);
    assert_eq!(res_early_fail.outcome, VerificationOutcome::Fail);

    // Missing P4/P5 on clean P3 -> INCONCLUSIVE / POSTCONDITION_FAILED (never PASS)
    let mut missing_post = full_pass_observations(&plan);
    missing_post.probes.truncate(3);
    let res_missing_post = evaluate(&plan, &missing_post);
    assert_eq!(res_missing_post.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_missing_post.reason, ReasonCode::PostconditionFailed);

    // Wrong ordering (P4 placed in slot 3) -> ERROR / INVALID_OBSERVATIONS
    let mut wrong_order = full_pass_observations(&plan);
    wrong_order.probes.swap(2, 3);
    let res_order = evaluate(&plan, &wrong_order);
    assert_eq!(res_order.outcome, VerificationOutcome::Error);
    assert_eq!(res_order.reason, ReasonCode::InvalidObservations);

    // Wrong actor or path on P1 -> ERROR / INVALID_OBSERVATIONS
    let mut wrong_actor = full_pass_observations(&plan);
    let bad_actor = match ActorAlias::parse("OTHER_TENANT") {
        Ok(a) => a,
        Err(err) => panic!("actor parse failed: {err}"),
    };
    wrong_actor.probes[0].actor = bad_actor;
    assert_eq!(
        evaluate(&plan, &wrong_actor).reason,
        ReasonCode::InvalidObservations
    );

    let mut wrong_path = full_pass_observations(&plan);
    let bad_path = match RelativePath::parse("path", "/api/invoices/wrong") {
        Ok(p) => p,
        Err(err) => panic!("path parse failed: {err}"),
    };
    wrong_path.probes[0].path = bad_path;
    assert_eq!(
        evaluate(&plan, &wrong_path).reason,
        ReasonCode::InvalidObservations
    );

    // Attempt mismatch across probes -> ERROR / INVALID_OBSERVATIONS
    let mut attempt_mismatch = full_pass_observations(&plan);
    attempt_mismatch.probes[2].attempt_id = Some("att-999".to_owned());
    assert_eq!(
        evaluate(&plan, &attempt_mismatch).reason,
        ReasonCode::InvalidObservations
    );

    // Contradictory fields: inspection_complete=true with status=None
    let mut contradictory = full_pass_observations(&plan);
    contradictory.probes[2].status = None;
    contradictory.probes[2].denial_match = Some(false);
    assert_eq!(
        evaluate(&plan, &contradictory).reason,
        ReasonCode::InvalidObservations
    );
}

#[test]
fn every_context_predicate_is_independently_required_with_all_five_probes_valid() {
    type ContextMutation = (&'static str, fn(&mut ContextSnapshot));
    let plan = ti001_plan();

    // Mutate EACH single pre-context invariant WITHOUT clearing the 5 valid probes.
    // If ContextSnapshot::is_valid_for returned true, these would falsely return PASS.
    let mutations: [ContextMutation; 19] = [
        ("untrusted_source", |s| s.verified_trusted_source = false),
        ("wrong_owner_alias", |s| {
            s.owner.alias = ActorAlias::parse("OTHER_ACTOR").unwrap_or_else(|e| panic!("{e}"))
        }),
        ("wrong_challenger_alias", |s| {
            s.challenger.alias = ActorAlias::parse("OTHER_ACTOR").unwrap_or_else(|e| panic!("{e}"))
        }),
        ("owner_inactive", |s| s.owner.active = false),
        ("owner_expired", |s| s.owner.expired = true),
        ("challenger_inactive", |s| s.challenger.active = false),
        ("challenger_expired", |s| s.challenger.expired = true),
        ("empty_owner_subject", |s| s.owner.subject.clear()),
        ("padded_owner_subject", |s| {
            s.owner.subject = " sub_tenant_b_001 ".to_owned()
        }),
        ("empty_challenger_subject", |s| s.challenger.subject.clear()),
        ("same_subject", |s| {
            s.challenger.subject = s.owner.subject.clone()
        }),
        ("empty_owner_tenant", |s| s.owner.tenant_id.clear()),
        ("padded_challenger_tenant", |s| {
            s.challenger.tenant_id = format!(" {} ", s.owner.tenant_id)
        }),
        ("ctrl_in_tenant", |s| {
            s.owner.tenant_id = "tenant_b\n".to_owned()
        }),
        ("same_tenant", |s| {
            s.challenger.tenant_id = s.owner.tenant_id.clone()
        }),
        ("empty_fixture_rev", |s| s.owner.fixture_revision.clear()),
        ("mismatched_fixture_rev", |s| {
            s.challenger.fixture_revision = "fixture-v9".to_owned()
        }),
        ("empty_deploy_rev", |s| {
            s.challenger.deployment_revision.clear()
        }),
        ("mismatched_deploy_rev", |s| {
            s.owner.deployment_revision = "demo-v9".to_owned()
        }),
    ];

    for (label, mutate) in mutations {
        let mut obs = full_pass_observations(&plan);
        if let Some(pre) = obs.context.pre.as_mut() {
            mutate(pre);
        }
        let res = evaluate(&plan, &obs);
        assert_eq!(
            res.outcome,
            VerificationOutcome::Inconclusive,
            "pre-context mutation `{label}` must never PASS"
        );
        assert_eq!(
            res.reason,
            ReasonCode::InvalidContext,
            "pre-context mutation `{label}` must yield INVALID_CONTEXT"
        );
        assert!(res.blocks_release);
    }

    // Mutate post-context when pre & P1..P5 are valid -> never PASS.
    let mut missing_post_ctx = full_pass_observations(&plan);
    missing_post_ctx.context.post = None;
    let res_no_post = evaluate(&plan, &missing_post_ctx);
    assert_eq!(res_no_post.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_no_post.reason, ReasonCode::PostconditionFailed);

    let mut untrusted_post = full_pass_observations(&plan);
    if let Some(post) = untrusted_post.context.post.as_mut() {
        post.verified_trusted_source = false;
    }
    let res_untrusted_post = evaluate(&plan, &untrusted_post);
    assert_eq!(
        res_untrusted_post.outcome,
        VerificationOutcome::Inconclusive
    );
    assert_eq!(res_untrusted_post.reason, ReasonCode::PostconditionFailed);
}

#[test]
fn evaluates_404_rule_3xx_policy_errors_and_strict_observation_rules() {
    let rule_404 = match TenantIsolationRule::from_json_str(include_str!(
        "../../../fixtures/rules/valid_404_denial.json"
    )) {
        Ok(r) => r,
        Err(err) => panic!("404 rule parse failed: {err}"),
    };
    let plan_404 = match ExecutionPlan::from_rule(&rule_404) {
        Ok(p) => p,
        Err(err) => panic!("404 plan failed: {err}"),
    };

    // Valid 404 denial -> PASS
    let mut pass_404 = full_pass_observations(&plan_404);
    pass_404.probes[2].status = Some(404);
    let res_404_pass = evaluate(&plan_404, &pass_404);
    assert_eq!(res_404_pass.outcome, VerificationOutcome::Pass);

    // Contradiction: status=403 with denial_match=Some(true) under a 404 rule -> INVALID_OBSERVATIONS
    let mut mismatch_denial = pass_404.clone();
    mismatch_denial.probes[2].status = Some(403);
    assert_eq!(
        evaluate(&plan_404, &mismatch_denial).reason,
        ReasonCode::InvalidObservations
    );

    // Non-contradictory 403 when expecting 404 -> UNEXPECTED_RESPONSE
    let mut unexpected_403 = pass_404;
    unexpected_403.probes[2].status = Some(403);
    unexpected_403.probes[2].denial_match = Some(false);
    let res_unexpected = evaluate(&plan_404, &unexpected_403);
    assert_eq!(res_unexpected.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_unexpected.reason, ReasonCode::UnexpectedResponse);

    // Ordinary 3xx (304 / non-followed 302) -> INCONCLUSIVE / UNEXPECTED_RESPONSE
    let plan = ti001_plan();
    let mut ordinary_3xx = full_pass_observations(&plan);
    ordinary_3xx.probes[2].status = Some(304);
    ordinary_3xx.probes[2].denial_match = None;
    ordinary_3xx.probes[2].protected_marker_seen = None;
    ordinary_3xx.probes[2].inspection_complete = false;
    let res_3xx = evaluate(&plan, &ordinary_3xx);
    assert_eq!(res_3xx.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_3xx.reason, ReasonCode::UnexpectedResponse);

    // P3 missing altogether after valid P1/P2 -> INSPECTION_INCOMPLETE
    let mut missing_p3 = full_pass_observations(&plan);
    missing_p3.probes.truncate(2);
    missing_p3.context.post = None;
    let res_missing_p3 = evaluate(&plan, &missing_p3);
    assert_eq!(res_missing_p3.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_missing_p3.reason, ReasonCode::InspectionIncomplete);

    // Only post snapshot present after P3 violation -> INCONCLUSIVE / POSTCONDITION_FAILED + violation retained
    let mut viol_only_p4 = full_pass_observations(&plan);
    viol_only_p4.probes[2].status = Some(200);
    viol_only_p4.probes[2].denial_match = Some(false);
    viol_only_p4.probes[2].protected_marker_seen = Some(false);
    viol_only_p4.probes[4].status = Some(500);
    viol_only_p4.probes[4].control_ok = Some(false);
    let res_viol_p5 = evaluate(&plan, &viol_only_p4);
    assert_eq!(res_viol_p5.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_viol_p5.reason, ReasonCode::PostconditionFailed);
    assert!(res_viol_p5.observed_violation);
    assert_eq!(
        res_viol_p5.violation_kind,
        Some(ViolationKind::DenialStatusViolation)
    );

    // PolicyBlocked & RedirectBlocked -> ERROR / POLICY_BLOCKED
    let mut policy_err = full_pass_observations(&plan);
    policy_err.execution_error = Some(TransportFailureKind::PolicyBlocked);
    let res_pol = evaluate(&plan, &policy_err);
    assert_eq!(res_pol.outcome, VerificationOutcome::Error);
    assert_eq!(res_pol.reason, ReasonCode::PolicyBlocked);

    let mut redir_err = full_pass_observations(&plan);
    redir_err.probes[2].status = Some(302);
    redir_err.probes[2].denial_match = None;
    redir_err.probes[2].protected_marker_seen = None;
    redir_err.probes[2].inspection_complete = false;
    redir_err.probes[2].transport_error = Some(TransportFailureKind::RedirectBlocked);
    let res_redir = evaluate(&plan, &redir_err);
    assert_eq!(res_redir.outcome, VerificationOutcome::Error);
    assert_eq!(res_redir.reason, ReasonCode::PolicyBlocked);

    // Missing probe attempt_id when RunObservations.attempt_id is Some -> InvalidObservations
    let mut missing_probe_attempt = full_pass_observations(&plan);
    missing_probe_attempt.probes[2].attempt_id = None;
    assert_eq!(
        evaluate(&plan, &missing_probe_attempt).reason,
        ReasonCode::InvalidObservations
    );

    // Contradictory positive control fields & complete P3 without booleans -> InvalidObservations
    let mut missing_c_ok = full_pass_observations(&plan);
    missing_c_ok.probes[0].control_ok = None;
    assert_eq!(
        evaluate(&plan, &missing_c_ok).reason,
        ReasonCode::InvalidObservations
    );

    let mut incomplete_with_c_ok = full_pass_observations(&plan);
    incomplete_with_c_ok.probes[0].inspection_complete = false;
    incomplete_with_c_ok.probes[0].truncated_or_malformed = true;
    assert_eq!(
        evaluate(&plan, &incomplete_with_c_ok).reason,
        ReasonCode::InvalidObservations
    );

    let mut p3_no_marker_bool = full_pass_observations(&plan);
    p3_no_marker_bool.probes[2].protected_marker_seen = None;
    assert_eq!(
        evaluate(&plan, &p3_no_marker_bool).reason,
        ReasonCode::InvalidObservations
    );

    let mut p3_trunc_claims_safe = full_pass_observations(&plan);
    p3_trunc_claims_safe.probes[2].inspection_complete = false;
    p3_trunc_claims_safe.probes[2].truncated_or_malformed = true;
    p3_trunc_claims_safe.probes[2].denial_match = None;
    p3_trunc_claims_safe.probes[2].protected_marker_seen = Some(false);
    assert_eq!(
        evaluate(&plan, &p3_trunc_claims_safe).reason,
        ReasonCode::InvalidObservations
    );

    // P3 violation followed by P5 failure (only P4 ok) when post_controls_present triggered by P4 alone
    let mut p3_viol_only_post_ctx = full_pass_observations(&plan);
    p3_viol_only_post_ctx.probes[2].status = Some(200);
    p3_viol_only_post_ctx.probes[2].denial_match = Some(false);
    p3_viol_only_post_ctx.probes[2].protected_marker_seen = Some(true);
    p3_viol_only_post_ctx.probes.truncate(3);
    // post_context still Some, P4/P5 missing -> PostconditionFailed with observed_violation=true
    let res_post_only = evaluate(&plan, &p3_viol_only_post_ctx);
    assert_eq!(res_post_only.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_post_only.reason, ReasonCode::PostconditionFailed);
    assert!(res_post_only.observed_violation);

    // Extra probes (> 5) -> InvalidObservations
    let mut too_many = full_pass_observations(&plan);
    too_many.probes.push(ok_positive(&plan, 1));
    assert_eq!(
        evaluate(&plan, &too_many).reason,
        ReasonCode::InvalidObservations
    );

    // Blank run attempt_id -> InvalidObservations
    let mut blank_run_attempt = full_pass_observations(&plan);
    blank_run_attempt.attempt_id = Some("   ".to_owned());
    assert_eq!(
        evaluate(&plan, &blank_run_attempt).reason,
        ReasonCode::InvalidObservations
    );

    // Run attempt_id = None while probe attempt_id = "  " or two distinct probes
    let mut blank_probe_attempt = full_pass_observations(&plan);
    blank_probe_attempt.attempt_id = None;
    blank_probe_attempt.probes[0].attempt_id = Some(" ".to_owned());
    assert_eq!(
        evaluate(&plan, &blank_probe_attempt).reason,
        ReasonCode::InvalidObservations
    );

    // Run attempt_id = None and all probe attempt_ids = None -> valid structure (still PASS)
    let mut no_attempts = full_pass_observations(&plan);
    no_attempts.attempt_id = None;
    for probe in &mut no_attempts.probes {
        probe.attempt_id = None;
    }
    assert_eq!(
        evaluate(&plan, &no_attempts).outcome,
        VerificationOutcome::Pass
    );

    // Run attempt_id = None while probes share consistent attempt_id -> valid structure (still PASS)
    let mut probe_only_attempts = full_pass_observations(&plan);
    probe_only_attempts.attempt_id = None;
    for probe in &mut probe_only_attempts.probes {
        probe.attempt_id = Some("att-probe-only".to_owned());
    }
    assert_eq!(
        evaluate(&plan, &probe_only_attempts).outcome,
        VerificationOutcome::Pass
    );

    // NegativeCrossTenant with control_ok = Some(...) -> InvalidObservations
    let mut p3_with_control = full_pass_observations(&plan);
    p3_with_control.probes[2].control_ok = Some(true);
    assert_eq!(
        evaluate(&plan, &p3_with_control).reason,
        ReasonCode::InvalidObservations
    );

    // Positive control with denial_match = Some(...) -> InvalidObservations
    let mut p1_with_denial = full_pass_observations(&plan);
    p1_with_denial.probes[0].denial_match = Some(false);
    assert_eq!(
        evaluate(&plan, &p1_with_denial).reason,
        ReasonCode::InvalidObservations
    );

    // P3 violation followed ONLY by P4 failing (no P5 and no post-context) -> PostconditionFailed + observed_violation=true
    let mut p3_viol_only_p4 = full_pass_observations(&plan);
    p3_viol_only_p4.probes[2].status = Some(200);
    p3_viol_only_p4.probes[2].denial_match = Some(false);
    p3_viol_only_p4.probes[2].protected_marker_seen = Some(true);
    p3_viol_only_p4.probes[3].status = Some(500);
    p3_viol_only_p4.probes[3].control_ok = Some(false);
    p3_viol_only_p4.probes.truncate(4);
    p3_viol_only_p4.context.post = None;
    let res_p4_only = evaluate(&plan, &p3_viol_only_p4);
    assert_eq!(res_p4_only.outcome, VerificationOutcome::Inconclusive);
    assert_eq!(res_p4_only.reason, ReasonCode::PostconditionFailed);
    assert!(res_p4_only.observed_violation);

    // Single-field ordinal or kind mismatch -> InvalidObservations
    let mut bad_ordinal_only = full_pass_observations(&plan);
    bad_ordinal_only.probes[0].ordinal = 2;
    assert_eq!(
        evaluate(&plan, &bad_ordinal_only).reason,
        ReasonCode::InvalidObservations
    );

    let mut bad_kind_only = full_pass_observations(&plan);
    bad_kind_only.probes[0].kind = ProbeKind::PostOwnerControl;
    assert_eq!(
        evaluate(&plan, &bad_kind_only).reason,
        ReasonCode::InvalidObservations
    );

    // Contradictory inspection_complete = true combined individually with truncated, unsupported_media_type, or transport_error
    let mut complete_truncated = full_pass_observations(&plan);
    complete_truncated.probes[2].truncated_or_malformed = true;
    assert_eq!(
        evaluate(&plan, &complete_truncated).reason,
        ReasonCode::InvalidObservations
    );

    let mut complete_unsupported = full_pass_observations(&plan);
    complete_unsupported.probes[2].unsupported_media_type = true;
    assert_eq!(
        evaluate(&plan, &complete_unsupported).reason,
        ReasonCode::InvalidObservations
    );

    let mut complete_transport_err = full_pass_observations(&plan);
    complete_transport_err.probes[0].transport_error = Some(TransportFailureKind::Timeout);
    assert_eq!(
        evaluate(&plan, &complete_transport_err).reason,
        ReasonCode::InvalidObservations
    );
}
