//! VerifyStack execution plane runner (`vs-runner`).
//!
//! Scaffolded in W01.1. Internal job claiming, heartbeat renewal, bounded probe
//! execution, and sanitized observation submission will be implemented in W02–W05
//! per `docs/VerifyStack_SDE_v2.0.md`.
//!
//! Boundary invariant: runner has no direct database access and cannot assign
//! final PASS verdicts or sign evidence.

fn main() {
    eprintln!(
        "vs-runner scaffold only (W01.1); execution plane not yet implemented (core={}, transport={}, rule_kind={})",
        vs_core::CRATE_ROLE,
        vs_transport::CRATE_ROLE,
        vs_core::SUPPORTED_RULE_KIND,
    );
}
