//! VerifyStack domain core (`vs-core`).
//!
//! Pure, deterministic verification rule validation, five-probe execution planning,
//! observation validation, and verdict evaluation (`docs/VerifyStack_SDE_v2.0.md` Section 5).
//!
//! Boundary invariant: this crate has zero HTTP, database, cloud SDK, or UI dependencies.

pub mod cedar;
pub mod context;
pub mod domain;
pub mod error;
pub mod evaluator;
pub mod observation;
pub mod outcome;
pub mod plan;
pub mod reason;
pub mod rule;
pub mod validation;

pub use cedar::*;
pub use context::{ActorIdentityObservation, ContextObservation, ContextSnapshot};
pub use domain::{
    ActorAlias, ContextContract, DenialContract, DenialStatus, JsonPointer, PositiveControl,
    RelativePath, RuleKey, RuleKind, SchemaVersion, SyntheticMarker, MAX_JSON_DEPTH,
    MAX_MARKER_BYTES, MAX_PATH_BYTES, MAX_POINTER_BYTES, MAX_PROTECTED_MARKERS, MAX_RULE_BYTES,
};
pub use error::CoreError;
pub use evaluator::evaluate;
pub use observation::{ProbeObservation, RunObservations, TransportFailureKind, ViolationKind};
pub use outcome::{VerificationOutcome, VerificationResult};
pub use plan::{ExecutionPlan, HttpMethod, ProbeKind, ProbeStep};
pub use reason::ReasonCode;
pub use rule::TenantIsolationRule;
pub use validation::{
    contains_any_protected_marker, extract_json_pointer_string, parse_strict_json_value,
    validate_strict_json_bytes,
};

/// Supported verification rule kind in VerifyStack v2.0 MVP (SDE Section 2.1).
pub const SUPPORTED_RULE_KIND: &str = "tenant_isolation_get";

/// Current crate boundary identifier.
pub const CRATE_ROLE: &str = "domain-core";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_rule_kind_matches_sde_v2() {
        assert_eq!(SUPPORTED_RULE_KIND, "tenant_isolation_get");
    }
}
