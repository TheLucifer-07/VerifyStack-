//! VerifyStack canonical evidence and signing boundary (`vs-evidence`).
//!
//! Scaffolded in W01.1. RFC 8785 canonical JSON representation, SHA-256 hashing,
//! redacted manifest export, and pilot KMS signing interfaces will be implemented
//! in W06 and W11 per `docs/VerifyStack_SDE_v2.0.md` Section 4 and Section 9.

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
        assert_eq!(vs_core::CRATE_ROLE, "domain-core");
    }
}
