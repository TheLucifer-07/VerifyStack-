//! VerifyStack control plane binary (`vs-api`).
//!
//! Validates W04/W05 hosted/local startup configuration invariants (`T23`: fails closed when
//! hosted mode lacks persistent PostgreSQL configuration, `verify-full` TLS, or HTTPS Cognito).

use std::process::ExitCode;

use vs_api::{ApiFullStartupConfig, CRATE_ROLE};

fn main() -> ExitCode {
    match ApiFullStartupConfig::from_lookup(|k| std::env::var(k)) {
        Ok(cfg) => {
            eprintln!(
                "vs-api initialized (role={CRATE_ROLE}, env={}, core={}, evidence={}, public_bind={}, internal_bind={}, db={} ({}))",
                cfg.api.app_env.as_str(),
                vs_core::CRATE_ROLE,
                vs_evidence::CRATE_ROLE,
                cfg.api.public_bind,
                cfg.api.internal_bind,
                cfg.db.profile.as_str(),
                cfg.db.database_url.redacted(),
            );
            ExitCode::SUCCESS
        }
        Err(err) => {
            eprintln!("vs-api startup failed closed: {err}");
            ExitCode::from(13)
        }
    }
}
