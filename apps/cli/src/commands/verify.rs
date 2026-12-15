use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;
use vs_core::{evaluate, ExecutionPlan, RunObservations, VerificationOutcome, VerificationResult};
use vs_transport::{
    LocalFixtureCredentials, LocalFixtureRunner, LocalTransportConfig, DEFAULT_LOCAL_FIXTURE_ORIGIN,
};

use crate::commands::load_validated_rule;

#[derive(Serialize)]
struct LocalVerifyOutput {
    command: &'static str,
    provenance: &'static str,
    suitable_for_hosted_promotion: bool,
    fixture_origin: String,
    rule_sha256: String,
    plan: ExecutionPlan,
    observations: RunObservations,
    result: VerificationResult,
    scope: &'static str,
}

#[derive(Serialize)]
struct CliConfigErrorOutput {
    command: &'static str,
    provenance: &'static str,
    suitable_for_hosted_promotion: bool,
    error: String,
}

/// Runs `verifystack verify --local --rule <PATH> [--fixture-origin <URL>]`.
pub async fn run(local: bool, rule_path: &Path, fixture_origin: Option<&str>) -> ExitCode {
    if !local {
        return emit_config_error(
            "`--local` is required in W02; hosted verification requires W04–W07 control API",
        );
    }

    let (_rule, plan, _canonical, rule_sha256) = match load_validated_rule(rule_path) {
        Ok(loaded) => loaded,
        Err(err) => return emit_config_error(&err),
    };

    let origin_from_env = if fixture_origin.is_none() {
        match std::env::var("LOCAL_FIXTURE_ORIGIN") {
            Ok(v) => Some(v),
            Err(std::env::VarError::NotPresent) => None,
            Err(std::env::VarError::NotUnicode(_)) => {
                return emit_config_error("LOCAL_FIXTURE_ORIGIN contains invalid Unicode")
            }
        }
    } else {
        None
    };
    let origin_str = fixture_origin
        .or(origin_from_env.as_deref())
        .unwrap_or(DEFAULT_LOCAL_FIXTURE_ORIGIN);

    let transport_cfg = match LocalTransportConfig::for_local_origin(origin_str) {
        Ok(cfg) => cfg,
        Err(err) => return emit_config_error(&err.to_string()),
    };

    let creds = match LocalFixtureCredentials::from_env() {
        Ok(c) => c,
        Err(err) => return emit_config_error(&err.to_string()),
    };

    let runner = match LocalFixtureRunner::new(transport_cfg.clone()) {
        Ok(r) => r,
        Err(err) => return emit_config_error(&err.to_string()),
    };

    eprintln!(
        "verifystack local verify starting: rule={} fixture_origin={} (local untrusted provenance)",
        plan.rule_key, transport_cfg.fixture_origin
    );

    let (cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        if tokio::signal::ctrl_c().await.is_ok() {
            let _ = cancel_tx.send(true);
        }
    });

    let observations = runner
        .execute_local_run_with_cancel(&plan, &creds, cancel_rx)
        .await;
    let result = evaluate(&plan, &observations);
    let exit_code = outcome_exit_code(result.outcome);

    let output = LocalVerifyOutput {
        command: "verify",
        provenance: "local_untrusted",
        suitable_for_hosted_promotion: false,
        fixture_origin: transport_cfg.fixture_origin.to_string(),
        rule_sha256,
        plan,
        observations,
        result,
        scope:
            "Local synthetic fixture verification only; unsuitable for hosted release promotion.",
    };

    match serde_json::to_string_pretty(&output) {
        Ok(json) => println!("{json}"),
        Err(err) => {
            eprintln!("failed to serialize verification result: {err}");
            return ExitCode::from(12);
        }
    }

    eprintln!(
        "verifystack local verify finished: outcome={} reason={} blocks_release={}",
        output.result.outcome.as_str(),
        output.result.reason.as_str(),
        output.result.blocks_release
    );

    exit_code
}

/// Maps terminal outcomes to the SDE Section 10.2 CLI exit-code contract.
pub fn outcome_exit_code(outcome: VerificationOutcome) -> ExitCode {
    match outcome {
        VerificationOutcome::Pass => ExitCode::from(0),
        VerificationOutcome::Fail => ExitCode::from(10),
        VerificationOutcome::Inconclusive => ExitCode::from(11),
        VerificationOutcome::Error => ExitCode::from(12),
    }
}

fn emit_config_error(message: &str) -> ExitCode {
    let payload = CliConfigErrorOutput {
        command: "verify",
        provenance: "local_untrusted",
        suitable_for_hosted_promotion: false,
        error: message.to_owned(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&payload) {
        println!("{json}");
    }
    eprintln!("configuration/invocation error: {message}");
    ExitCode::from(13)
}
