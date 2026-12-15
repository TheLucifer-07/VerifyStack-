use crate::observation::{ProbeObservation, RunObservations, TransportFailureKind, ViolationKind};
use crate::outcome::{VerificationOutcome, VerificationResult};
use crate::plan::{ExecutionPlan, ProbeKind};
use crate::reason::ReasonCode;

/// Pure deterministic evaluator implementing SDE Section 5.4 verdict precedence.
///
/// Performs zero I/O, network requests, database calls, or credential resolution.
pub fn evaluate(plan: &ExecutionPlan, observations: &RunObservations) -> VerificationResult {
    let executed_probes = u8::try_from(observations.probes.len()).unwrap_or(u8::MAX);

    let pre_valid = observations
        .context
        .pre
        .as_ref()
        .is_some_and(|pre| pre.is_valid_for(plan));
    let post_valid = observations
        .context
        .post
        .as_ref()
        .is_some_and(|post| post.is_valid_for(plan));
    let distinct_tenants = observations
        .context
        .pre
        .as_ref()
        .is_some_and(|pre| pre.has_distinct_tenants())
        && observations
            .context
            .post
            .as_ref()
            .is_none_or(|post| post.has_distinct_tenants());
    let revision_changed = observations.context.revision_changed();
    let revision_stable = observations.context.revisions_match();

    let make_result =
        |outcome: VerificationOutcome,
         reason: ReasonCode,
         observed_violation: bool,
         violation_kind: Option<ViolationKind>| VerificationResult {
            outcome,
            reason,
            observed_violation,
            violation_kind,
            context_pre_valid: pre_valid,
            context_post_valid: post_valid,
            distinct_tenants,
            revision_stable,
            executed_probes,
            blocks_release: outcome.blocks_release(),
        };

    if plan.validate().is_err() || !validate_observation_structure(plan, observations) {
        return make_result(
            VerificationOutcome::Error,
            ReasonCode::InvalidObservations,
            false,
            None,
        );
    }

    let p1 = observations.probes.first();
    let p2 = observations.probes.get(1);
    let p3 = observations.probes.get(2);
    let p4 = observations.probes.get(3);
    let p5 = observations.probes.get(4);

    let p1_ok = p1.is_some_and(positive_control_passed);
    let p2_ok = p2.is_some_and(positive_control_passed);
    let pre_controls_ok = pre_valid && p1_ok && p2_ok;

    // Only establish a cross-tenant violation signal when pre-context & P1/P2 were valid
    // and P3 is structurally non-contradictory.
    let p3_violation = if pre_controls_ok {
        p3.and_then(extract_p3_violation)
    } else {
        None
    };

    // Priority 1: Policy rejection, transport failure, hard deadline, or internal execution failure.
    if let Some(err_kind) = first_transport_or_execution_error(observations) {
        let reason = map_transport_error_reason(err_kind);
        return make_result(
            VerificationOutcome::Error,
            reason,
            p3_violation.is_some(),
            p3_violation,
        );
    }

    // Priority 2: Pre-context or P1/P2 cannot establish distinct valid actors and fixtures.
    if !pre_controls_ok {
        return make_result(
            VerificationOutcome::Inconclusive,
            ReasonCode::InvalidContext,
            false,
            None,
        );
    }

    let p4_ok = p4.is_some_and(positive_control_passed);
    let p5_ok = p5.is_some_and(positive_control_passed);
    let post_controls_present = p4.is_some() || p5.is_some() || observations.context.post.is_some();
    let post_controls_ok = p4_ok && p5_ok && post_valid && !revision_changed;

    // Priority 3: P3 has confirmed protected marker or any 2xx forbidden response under valid pre-context.
    if let Some(vk) = p3_violation {
        // If no postconditions ran (safe early termination after violation), context stayed trustworthy -> FAIL.
        // If postconditions ran and failed (or revision changed), later context invalid -> INCONCLUSIVE with observed_violation=true.
        let later_context_invalid = post_controls_present && !post_controls_ok;
        if later_context_invalid {
            let reason = if revision_changed {
                ReasonCode::RevisionChanged
            } else {
                ReasonCode::PostconditionFailed
            };
            return make_result(VerificationOutcome::Inconclusive, reason, true, Some(vk));
        }

        let reason = match vk {
            ViolationKind::ProtectedMarker => ReasonCode::ProtectedMarkerDisclosed,
            ViolationKind::DenialStatusViolation => ReasonCode::DenialStatusViolation,
        };
        return make_result(VerificationOutcome::Fail, reason, true, Some(vk));
    }

    // Priority 4: P3 missing, incomplete, malformed, unsupported media type, or unexpected status/code.
    let Some(p3_obs) = p3 else {
        return make_result(
            VerificationOutcome::Inconclusive,
            ReasonCode::InspectionIncomplete,
            false,
            None,
        );
    };
    if !p3_obs.truncated_or_malformed
        && p3_obs
            .status
            .is_some_and(|status| (300..400).contains(&status))
    {
        return make_result(
            VerificationOutcome::Inconclusive,
            ReasonCode::UnexpectedResponse,
            false,
            None,
        );
    }
    if !p3_obs.inspection_complete || p3_obs.truncated_or_malformed || p3_obs.unsupported_media_type
    {
        return make_result(
            VerificationOutcome::Inconclusive,
            ReasonCode::InspectionIncomplete,
            false,
            None,
        );
    }

    let expected_denial_status = plan.denial.status.as_u16();
    if p3_obs.status != Some(expected_denial_status) || p3_obs.denial_match != Some(true) {
        return make_result(
            VerificationOutcome::Inconclusive,
            ReasonCode::UnexpectedResponse,
            false,
            None,
        );
    }

    // Priority 5: P4/P5 or post-context fails, is missing, or revision changed.
    if revision_changed {
        return make_result(
            VerificationOutcome::Inconclusive,
            ReasonCode::RevisionChanged,
            false,
            None,
        );
    }
    if !post_controls_ok {
        return make_result(
            VerificationOutcome::Inconclusive,
            ReasonCode::PostconditionFailed,
            false,
            None,
        );
    }

    // Priority 6: Expected denial status and structured code, no protected marker,
    // complete supported inspection, and all positive + context controls valid.
    if p3_obs.protected_marker_seen == Some(false) {
        return make_result(
            VerificationOutcome::Pass,
            ReasonCode::ExpectedDenialObserved,
            false,
            None,
        );
    }

    // Priority 7: Exhaustive fallback.
    make_result(
        VerificationOutcome::Inconclusive,
        ReasonCode::UnclassifiedObservation,
        false,
        None,
    )
}

fn validate_observation_structure(plan: &ExecutionPlan, observations: &RunObservations) -> bool {
    if observations.probes.len() > plan.probes.len() {
        return false;
    }

    let mut expected_attempt = observations.attempt_id.as_deref();
    if let Some(attempt) = expected_attempt {
        if attempt.trim().is_empty() {
            return false;
        }
    }

    let expected_denial_status = plan.denial.status.as_u16();
    for (step, obs) in plan.probes.iter().zip(observations.probes.iter()) {
        if obs.ordinal != step.ordinal
            || obs.kind != step.kind
            || obs.actor != step.actor
            || obs.path != step.path
        {
            return false;
        }

        match (expected_attempt, obs.attempt_id.as_deref()) {
            (Some(prev), Some(obs_attempt)) => {
                if obs_attempt.trim().is_empty() || prev != obs_attempt {
                    return false;
                }
            }
            (Some(_), None) => return false,
            (None, Some(obs_attempt)) => {
                if obs_attempt.trim().is_empty() {
                    return false;
                }
                expected_attempt = Some(obs_attempt);
            }
            (None, None) => {}
        }

        if !probe_fields_consistent(obs, expected_denial_status) {
            return false;
        }
    }

    true
}

fn probe_fields_consistent(obs: &ProbeObservation, expected_denial_status: u16) -> bool {
    if obs.transport_error.is_none() && obs.status.is_none() {
        return false;
    }
    if obs.inspection_complete
        && (obs.status.is_none()
            || obs.truncated_or_malformed
            || obs.unsupported_media_type
            || obs.transport_error.is_some())
    {
        return false;
    }

    match obs.kind {
        ProbeKind::NegativeCrossTenant => {
            if obs.control_ok.is_some() {
                return false;
            }
            if obs.inspection_complete
                && (obs.denial_match.is_none() || obs.protected_marker_seen.is_none())
            {
                return false;
            }
            if !obs.inspection_complete
                && (obs.denial_match.is_some() || obs.protected_marker_seen == Some(false))
            {
                return false;
            }
            if obs.denial_match == Some(true)
                && (!obs.inspection_complete || obs.status != Some(expected_denial_status))
            {
                return false;
            }
        }
        ProbeKind::PositiveOwnerControl
        | ProbeKind::PositiveChallengerControl
        | ProbeKind::PostOwnerControl
        | ProbeKind::PostChallengerControl => {
            if obs.denial_match.is_some() || obs.protected_marker_seen.is_some() {
                return false;
            }
            if obs.inspection_complete && obs.control_ok.is_none() {
                return false;
            }
            if !obs.inspection_complete && obs.control_ok.is_some() {
                return false;
            }
            if obs.control_ok == Some(true) && (!obs.inspection_complete || obs.status != Some(200))
            {
                return false;
            }
        }
    }

    true
}

fn positive_control_passed(obs: &ProbeObservation) -> bool {
    obs.kind.is_positive_control()
        && obs.transport_error.is_none()
        && obs.inspection_complete
        && !obs.truncated_or_malformed
        && !obs.unsupported_media_type
        && obs.status == Some(200)
        && obs.control_ok == Some(true)
}

fn extract_p3_violation(obs: &ProbeObservation) -> Option<ViolationKind> {
    if obs.protected_marker_seen == Some(true) {
        return Some(ViolationKind::ProtectedMarker);
    }
    if obs
        .status
        .is_some_and(|status| (200..300).contains(&status))
    {
        return Some(ViolationKind::DenialStatusViolation);
    }
    None
}

fn first_transport_or_execution_error(
    observations: &RunObservations,
) -> Option<TransportFailureKind> {
    if let Some(err) = observations.context.pre_error {
        return Some(err);
    }
    for probe in &observations.probes {
        if let Some(err) = probe.transport_error {
            return Some(err);
        }
    }
    if let Some(err) = observations.context.post_error {
        return Some(err);
    }
    observations.execution_error
}

fn map_transport_error_reason(kind: TransportFailureKind) -> ReasonCode {
    match kind {
        TransportFailureKind::PolicyBlocked | TransportFailureKind::RedirectBlocked => {
            ReasonCode::PolicyBlocked
        }
        TransportFailureKind::Timeout => ReasonCode::ExecutionTimeout,
        TransportFailureKind::TlsFailure
        | TransportFailureKind::NetworkError
        | TransportFailureKind::InternalError => ReasonCode::TransportFailed,
    }
}
