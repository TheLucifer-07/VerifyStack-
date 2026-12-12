//! VerifyStack safe probe transport and inspection (`vs-transport`).
//!
//! Scaffolded in W01.1. Target allowlist enforcement, connection-coupled DNS/IP
//! policy, bounded HTTP transport, strict JSON inspection, and credential/context
//! adapters will be implemented in W03 and W04 per `docs/VerifyStack_SDE_v2.0.md`
//! Section 4 and Section 6.

/// Crate boundary role identifier.
pub const CRATE_ROLE: &str = "safe-transport";

/// Linked domain core role identifier.
pub const CORE_BOUNDARY_ROLE: &str = vs_core::CRATE_ROLE;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_links_domain_core() {
        assert_eq!(CRATE_ROLE, "safe-transport");
        assert_eq!(vs_core::CRATE_ROLE, "domain-core");
    }
}
