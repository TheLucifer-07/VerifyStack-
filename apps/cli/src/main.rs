//! VerifyStack CLI (`verifystack`).
//!
//! Implements `validate` and `verify --local` (`docs/VerifyStack_SDE_v2.0.md` Section 10.2).
//! Hosted verification, evidence export, and KMS signature verification are deferred to W06–W11.

mod commands;

use std::path::PathBuf;
use std::process::ExitCode;

use clap::{Parser, Subcommand};

#[derive(Debug, Parser)]
#[command(
    name = "verifystack",
    version,
    about = "VerifyStack deterministic application authorization verifier"
)]
struct Cli {
    #[command(subcommand)]
    command: Commands,
}

#[derive(Debug, Subcommand)]
enum Commands {
    /// Validate a rule contract locally and report its RFC 8785 canonical SHA-256 digest.
    Validate {
        /// Path to the rule JSON file (e.g. rules/TI-001.json).
        #[arg(long)]
        rule: PathBuf,
    },
    /// Execute five-probe verification against an approved local synthetic fixture.
    Verify {
        /// Execute locally against the loopback synthetic fixture (not suitable for hosted promotion).
        #[arg(long)]
        local: bool,

        /// Path to the rule JSON file (e.g. rules/TI-001.json).
        #[arg(long)]
        rule: PathBuf,

        /// Optional loopback synthetic fixture origin override (defaults to LOCAL_FIXTURE_ORIGIN or http://127.0.0.1:8081).
        #[arg(long)]
        fixture_origin: Option<String>,
    },
}

#[tokio::main]
async fn main() -> ExitCode {
    let cli = match Cli::try_parse() {
        Ok(parsed) => parsed,
        Err(err) => {
            let exit = if err.use_stderr() {
                ExitCode::from(13)
            } else {
                ExitCode::SUCCESS
            };
            let _ = err.print();
            return exit;
        }
    };

    match cli.command {
        Commands::Validate { rule } => commands::validate::run(&rule),
        Commands::Verify {
            local,
            rule,
            fixture_origin,
        } => commands::verify::run(local, &rule, fixture_origin.as_deref()).await,
    }
}
