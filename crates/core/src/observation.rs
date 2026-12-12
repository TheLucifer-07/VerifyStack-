use serde::{Deserialize, Serialize};

use crate::context::ContextObservation;
use crate::domain::{ActorAlias, RelativePath};
use crate::plan::ProbeKind;

/// Transport, policy, or execution error classes observed during a run (SDE Section 5.4 & 6).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum TransportFailureKind {
    PolicyBlocked,
    RedirectBlocked,
    Timeout,
    TlsFailure,
    NetworkError,
    InternalError,
}

/// Specific violation classification for cross-tenant probe P3 (SDE Section 5.4 & T02–T04).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ViolationKind {
    ProtectedMarker,
    DenialStatusViolation,
}

/// Sanitized observation produced for a single executed probe (never stores raw body/headers/tokens).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ProbeObservation {
    pub ordinal: u8,
    pub kind: ProbeKind,
    pub actor: ActorAlias,
    pub path: RelativePath,
    pub attempt_id: Option<String>,
    pub status: Option<u16>,
    pub control_ok: Option<bool>,
    pub denial_match: Option<bool>,
    pub protected_marker_seen: Option<bool>,
    pub inspection_complete: bool,
    pub unsupported_media_type: bool,
    pub truncated_or_malformed: bool,
    pub latency_ms: u64,
    pub transport_error: Option<TransportFailureKind>,
}

/// Complete sanitized observation bundle consumed by the pure deterministic evaluator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunObservations {
    pub attempt_id: Option<String>,
    pub context: ContextObservation,
    pub probes: Vec<ProbeObservation>,
    pub execution_error: Option<TransportFailureKind>,
}
