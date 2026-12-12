use serde::{Deserialize, Serialize};

/// Versioned machine-readable reason codes (SDE Section 5.4 & 9.1).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ReasonCode {
    ExpectedDenialObserved,
    InvalidContext,
    UnexpectedResponse,
    InspectionIncomplete,
    PostconditionFailed,
    RevisionChanged,
    UnclassifiedObservation,
    ProtectedMarkerDisclosed,
    DenialStatusViolation,
    PolicyBlocked,
    TransportFailed,
    ExecutionTimeout,
    InvalidObservations,
}

impl ReasonCode {
    /// Returns the canonical `SCREAMING_SNAKE_CASE` machine code string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::ExpectedDenialObserved => "EXPECTED_DENIAL_OBSERVED",
            Self::InvalidContext => "INVALID_CONTEXT",
            Self::UnexpectedResponse => "UNEXPECTED_RESPONSE",
            Self::InspectionIncomplete => "INSPECTION_INCOMPLETE",
            Self::PostconditionFailed => "POSTCONDITION_FAILED",
            Self::RevisionChanged => "REVISION_CHANGED",
            Self::UnclassifiedObservation => "UNCLASSIFIED_OBSERVATION",
            Self::ProtectedMarkerDisclosed => "PROTECTED_MARKER_DISCLOSED",
            Self::DenialStatusViolation => "DENIAL_STATUS_VIOLATION",
            Self::PolicyBlocked => "POLICY_BLOCKED",
            Self::TransportFailed => "TRANSPORT_FAILED",
            Self::ExecutionTimeout => "EXECUTION_TIMEOUT",
            Self::InvalidObservations => "INVALID_OBSERVATIONS",
        }
    }
}
