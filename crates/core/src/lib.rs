//! VerifyStack domain core (`vs-core`).
//!
//! Scaffolded in W01.1. Rule validation, execution plan compilation,
//! observation validation, deterministic five-probe evaluation, and typed
//! reason codes will be implemented in W02 per `docs/VerifyStack_SDE_v2.0.md`
//! Section 4 and Section 5.
//!
//! Boundary invariant: this crate has no HTTP, database, cloud SDK, or UI dependencies.

/// Supported verification rule kind in VerifyStack v2.0 MVP (SDE Section 2.1).
pub const SUPPORTED_RULE_KIND: &str = "tenant_isolation_get";

/// Current foundation scaffold identifier.
pub const CRATE_ROLE: &str = "domain-core";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn supported_rule_kind_matches_sde_v2() {
        assert_eq!(SUPPORTED_RULE_KIND, "tenant_isolation_get");
    }
}
