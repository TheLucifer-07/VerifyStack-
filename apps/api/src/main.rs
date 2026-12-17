//! VerifyStack control plane binary (`vs-api`).
//!
//! Validates W04 hosted/local startup configuration invariants (`T23`: fails closed when
//! hosted mode lacks persistent PostgreSQL authorization repositories or HTTPS Cognito setup).

use std::process::ExitCode;

use vs_api::{ApiStartupConfig, CRATE_ROLE};

fn main() -> ExitCode {
    match ApiStartupConfig::from_lookup(|k| std::env::var(k)) {
        Ok(cfg) => {
            eprintln!(
                "vs-api initialized (role={CRATE_ROLE}, env={}, core={}, evidence={}, public_bind={}, internal_bind={}); hosted HTTP server activation completes with W05 persistence",
                cfg.app_env.as_str(),
                vs_core::CRATE_ROLE,
                vs_evidence::CRATE_ROLE,
                cfg.public_bind,
                cfg.internal_bind,
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("vs-api startup failed closed: {err}");
            ExitCode::from(13)
        }
    }
}
