use vs_core::{
    ActorAlias, ContextObservation, HttpMethod, ProbeKind, ProbeObservation, ProbeStep,
    RelativePath, RunObservations, TransportFailureKind,
};

use crate::inspector::InspectedResponse;

/// Constructs a failed/unexecuted probe observation from a sanitized `TransportFailureKind`.
pub fn unexecuted_or_failed_probe_observation(
    step: &ProbeStep,
    attempt_id: Option<&str>,
    status: Option<u16>,
    latency_ms: u64,
    transport_error: TransportFailureKind,
    truncated_or_malformed: bool,
) -> ProbeObservation {
    ProbeObservation {
        ordinal: step.ordinal,
        kind: step.kind,
        actor: step.actor.clone(),
        path: step.path.clone(),
        attempt_id: attempt_id.map(str::to_owned),
        status,
        control_ok: None,
        denial_match: None,
        protected_marker_seen: None,
        inspection_complete: false,
        unsupported_media_type: false,
        truncated_or_malformed,
        latency_ms,
        transport_error: Some(transport_error),
    }
}

/// Builds a sanitized `ProbeObservation` from an inspected HTTP response.
pub fn build_inspected_probe_observation(
    step: &ProbeStep,
    attempt_id: Option<&str>,
    status: u16,
    inspected: InspectedResponse,
    latency_ms: u64,
    transport_error: Option<TransportFailureKind>,
) -> ProbeObservation {
    // Enforce core invariant: incomplete inspection NEVER asserts positive control succeeded
    // or protected markers were absent.
    let (control_ok, protected_marker_seen) = if inspected.inspection_complete {
        (inspected.control_ok, inspected.protected_marker_seen)
    } else {
        (
            None,
            match inspected.protected_marker_seen {
                Some(true) => Some(true),
                _ => None,
            },
        )
    };

    ProbeObservation {
        ordinal: step.ordinal,
        kind: step.kind,
        actor: step.actor.clone(),
        path: step.path.clone(),
        attempt_id: attempt_id.map(str::to_owned),
        status: Some(status),
        control_ok,
        denial_match: if inspected.inspection_complete {
            inspected.denial_match
        } else {
            None
        },
        protected_marker_seen,
        inspection_complete: inspected.inspection_complete,
        unsupported_media_type: inspected.unsupported_media_type,
        truncated_or_malformed: inspected.truncated_or_malformed,
        latency_ms,
        transport_error,
    }
}

/// Helper creating an unexecuted policy/transport-blocked `RunObservations` without contacting
/// any external origin.
pub fn failed_run_observations(
    attempt_id: &str,
    pre_error: TransportFailureKind,
) -> RunObservations {
    RunObservations {
        attempt_id: Some(attempt_id.to_owned()),
        context: ContextObservation {
            pre: None,
            post: None,
            pre_error: Some(pre_error),
            post_error: None,
        },
        probes: Vec::new(),
        execution_error: Some(pre_error),
    }
}

/// Returns a deterministic synthetic `ProbeStep` descriptor useful for transport-level tests.
pub fn probe_step(
    ordinal: u8,
    kind: ProbeKind,
    actor: ActorAlias,
    path: RelativePath,
) -> ProbeStep {
    ProbeStep {
        ordinal,
        kind,
        actor,
        method: HttpMethod::Get,
        path,
        expected_status: if kind == ProbeKind::NegativeCrossTenant {
            403
        } else {
            200
        },
        mandatory_before_negative: matches!(
            kind,
            ProbeKind::PositiveOwnerControl | ProbeKind::PositiveChallengerControl
        ),
        mandatory_for_pass: true,
    }
}
