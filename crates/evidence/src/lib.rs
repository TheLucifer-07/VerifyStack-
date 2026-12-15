//! VerifyStack canonical evidence and hashing boundary (`vs-evidence`).
//!
//! Implements RFC 8785 (JCS) canonical JSON serialization and SHA-256 hashing
//! for validated rules and evidence payloads (`docs/VerifyStack_SDE_v2.0.md` Section 5.1 & 9.1).
//! Pilot KMS signing and release-gate binding are deferred to W06 and W11.

pub mod canonical;
pub mod hash;

pub use canonical::{
    canonicalize_rule, canonicalize_serializable, canonicalize_value, EvidenceError,
    MAX_SAFE_CANONICAL_INT, MIN_SAFE_CANONICAL_INT,
};
pub use hash::{canonical_rule_and_hash, rule_sha256, sha256_hex};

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
