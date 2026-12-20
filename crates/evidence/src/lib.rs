//! VerifyStack canonical evidence, manifest validation, and release-gate policy (`vs-evidence`).
//!
//! Implements RFC 8785 (JCS) canonical JSON serialization, SHA-256 hashing,
//! Evidence Manifest V2 validation/redaction, and deterministic release-gate
//! verification (`docs/VerifyStack_SDE_v2.0.md` Section 5.1 & Section 9).

pub mod canonical;
pub mod hash;
pub mod manifest;
pub mod release;

pub use canonical::{
    canonicalize_rule, canonicalize_serializable, canonicalize_value, EvidenceError,
    MAX_SAFE_CANONICAL_INT, MIN_SAFE_CANONICAL_INT,
};
pub use hash::{canonical_rule_and_hash, rule_sha256, sha256_hex};
pub use manifest::{
    contains_secret_or_canary_pattern, is_valid_digest, is_valid_sha256_hex, CedarEvidenceBinding,
    DeploymentEvidenceMeta, EvidenceContextSummary, EvidenceEnvelope, EvidenceManifestV2,
    EvidenceObservationEntry, ManifestError, ProvenanceKind, CANONICAL_ALGORITHM_RFC8785_JCS,
    DIGEST_ALGORITHM_SHA256, MAX_EVIDENCE_BYTES, SIGNING_STATUS_SIGNED, SIGNING_STATUS_UNSIGNED,
};
pub use release::{
    evaluate_release_gate, MandatoryRuleExpectation, RegistryRuleState, ReleaseDecision,
    ReleaseGateReport, ReleasePolicyInput, RuleCoverageEntry, RuleRunEvidenceRecord,
};

/// Crate boundary role identifier.
pub const CRATE_ROLE: &str = "evidence";

/// Linked domain core role identifier.
pub const CORE_BOUNDARY_ROLE: &str = vs_core::CRATE_ROLE;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn evidence_links_domain_core() {
        assert_eq!(CRATE_ROLE, "evidence");
        assert_eq!(CORE_BOUNDARY_ROLE, "domain-core");
    }
}
