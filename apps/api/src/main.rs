//! VerifyStack control plane API (`vs-api`).
//!
//! Scaffolded in W01.1. Axum HTTP server, Cognito/CI/runner authentication,
//! PostgreSQL persistence, job scheduling, lease management, and verdict
//! recomputation will be implemented in W04–W07 per `docs/VerifyStack_SDE_v2.0.md`.

fn main() {
    eprintln!(
        "vs-api scaffold only (W01.1); control plane not yet implemented (core={}, evidence={}, rule_kind={})",
        vs_core::CRATE_ROLE,
        vs_evidence::CRATE_ROLE,
        vs_core::SUPPORTED_RULE_KIND,
    );
}
