use serde::{Deserialize, Serialize};

use crate::observation::ViolationKind;
use crate::reason::ReasonCode;

/// Exact four terminal outcomes defined by VerifyStack (SDE Section 1.1 & 5.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum VerificationOutcome {
    Pass,
    Fail,
    Inconclusive,
    Error,
}

impl VerificationOutcome {
    /// Returns `true` for all outcomes other than `PASS` (SDE Section 5.4 & FR-08).
    pub const fn blocks_release(self) -> bool {
        !matches!(self, Self::Pass)
    }

    /// Returns the canonical uppercase string.
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Pass => "PASS",
            Self::Fail => "FAIL",
            Self::Inconclusive => "INCONCLUSIVE",
            Self::Error => "ERROR",
        }
    }
}

/// Deterministic output of evaluating an `ExecutionPlan` against `RunObservations`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VerificationResult {
    pub outcome: VerificationOutcome,
    pub reason: ReasonCode,
    pub observed_violation: bool,
    pub violation_kind: Option<ViolationKind>,
    pub context_pre_valid: bool,
    pub context_post_valid: bool,
    pub distinct_tenants: bool,
    pub revision_stable: bool,
    pub executed_probes: u8,
    pub blocks_release: bool,
}
