//! VerifyStack execution plane runner (`vs-runner`).
//!
//! Boundary invariant: runner has no direct database access and cannot assign
//! final PASS verdicts or sign evidence.

use vs_runner::CRATE_ROLE;

fn main() {
    eprintln!(
        "vs-runner ready (role={CRATE_ROLE}, core={}, transport={}, rule_kind={}); internal job polling loop activates with W05 API",
        vs_core::CRATE_ROLE,
        vs_transport::CRATE_ROLE,
        vs_core::SUPPORTED_RULE_KIND,
    );
}
