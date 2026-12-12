use std::path::Path;
use std::process::ExitCode;

use serde::Serialize;

use crate::commands::load_validated_rule;

#[derive(Serialize)]
struct ValidateOutput {
    command: &'static str,
    valid: bool,
    rule_key: String,
    schema_version: u16,
    kind: &'static str,
    owner_actor: String,
    challenger_actor: String,
    owner_path: String,
    challenger_path: String,
    cross_path: String,
    canonical_sha256: String,
    gate_approval: bool,
    note: &'static str,
}

#[derive(Serialize)]
struct ValidateErrorOutput {
    command: &'static str,
    valid: bool,
    gate_approval: bool,
    error: String,
}

/// Runs `verifystack validate --rule <PATH>`.
///
/// Exit code 0 indicates rule schema/syntax validation success only (never release gate approval).
/// Exit code 13 indicates invalid file, invocation, or rule contract.
pub fn run(rule_path: &Path) -> ExitCode {
    match load_validated_rule(rule_path) {
        Ok((rule, plan, _canonical, rule_sha256)) => {
            let output = ValidateOutput {
                command: "validate",
                valid: true,
                rule_key: rule.rule_key.to_string(),
                schema_version: rule.schema_version.as_u16(),
                kind: rule.kind.as_str(),
                owner_actor: rule.owner_actor.to_string(),
                challenger_actor: rule.challenger_actor.to_string(),
                owner_path: rule.owner_path.to_string(),
                challenger_path: rule.challenger_path.to_string(),
                cross_path: plan.cross_path.to_string(),
                canonical_sha256: rule_sha256,
                gate_approval: false,
                note: "Validation checks rule schema and canonical hash only; it does not approve targets or authorize release promotion.",
            };
            match serde_json::to_string_pretty(&output) {
                Ok(json) => {
                    println!("{json}");
                    ExitCode::SUCCESS
                }
                Err(err) => {
                    eprintln!("error serializing validation output: {err}");
                    ExitCode::from(13)
                }
            }
        }
        Err(err) => {
            let output = ValidateErrorOutput {
                command: "validate",
                valid: false,
                gate_approval: false,
                error: err.clone(),
            };
            if let Ok(json) = serde_json::to_string_pretty(&output) {
                println!("{json}");
            }
            eprintln!("validate failed: {err}");
            ExitCode::from(13)
        }
    }
}
