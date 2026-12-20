//! VerifyStack CLI (`verifystack`).
//!
//! Implements `init`, `validate`, `verify --local`, `run`, and `evidence export|verify`
//! (`docs/VerifyStack_SDE_v2.0.md` Section 10.2).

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
    /// Initialize a starter verification rule contract from a built-in template.
    Init {
        /// Template name (`tenant-isolation` or `winter-relief`).
        #[arg(long, default_value = "tenant-isolation")]
        template: String,

        /// Destination file path for the generated rule JSON.
        #[arg(long, default_value = "rule.json")]
        output: PathBuf,
    },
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
    /// Queue and poll a hosted verification run via the control API (reads VS_API_TOKEN from env).
    Run {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        api_origin: String,
        #[arg(long)]
        project: String,
        #[arg(long)]
        org: String,
        #[arg(long)]
        rule_version: String,
        #[arg(long)]
        target_version: String,
        #[arg(long)]
        owner_actor: String,
        #[arg(long)]
        challenger_actor: String,
        #[arg(long)]
        deployment: String,
        #[arg(long)]
        cedar_policy: Option<String>,
        #[arg(long)]
        idempotency_key: Option<String>,
    },
    /// Export or verify canonical RFC 8785 evidence manifests.
    Evidence {
        #[command(subcommand)]
        action: EvidenceSubcommand,
    },
}

#[derive(Debug, Subcommand)]
enum EvidenceSubcommand {
    /// Export canonical evidence envelope from the control API (`VS_API_TOKEN` in env).
    Export {
        #[arg(long, default_value = "http://127.0.0.1:8080")]
        api_origin: String,
        #[arg(long)]
        run: String,
        #[arg(long)]
        output: PathBuf,
    },
    /// Verify RFC 8785 canonical digest and optional deployment binding of an exported envelope.
    Verify {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        expected_deployment: Option<String>,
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
        Commands::Init { template, output } => commands::hosted::run_init(&template, &output),
        Commands::Validate { rule } => commands::validate::run(&rule),
        Commands::Verify {
            local,
            rule,
            fixture_origin,
        } => commands::verify::run(local, &rule, fixture_origin.as_deref()).await,
        Commands::Run {
            api_origin,
            project,
            org,
            rule_version,
            target_version,
            owner_actor,
            challenger_actor,
            deployment,
            cedar_policy,
            idempotency_key,
        } => {
            commands::hosted::run_hosted(
                &api_origin,
                &project,
                &org,
                &rule_version,
                &target_version,
                &owner_actor,
                &challenger_actor,
                &deployment,
                cedar_policy.as_deref(),
                idempotency_key.as_deref(),
            )
            .await
        }
        Commands::Evidence { action } => match action {
            EvidenceSubcommand::Export {
                api_origin,
                run,
                output,
            } => commands::hosted::run_evidence_export(&api_origin, &run, &output).await,
            EvidenceSubcommand::Verify {
                input,
                expected_deployment,
            } => commands::hosted::run_evidence_verify(&input, expected_deployment.as_deref()),
        },
    }
}
