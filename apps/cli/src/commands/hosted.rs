use std::fs;
use std::path::Path;
use std::process::ExitCode;
use std::time::{Duration, Instant};

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use uuid::Uuid;

use vs_core::VerificationOutcome;
use vs_evidence::{EvidenceEnvelope, EvidenceManifestV2};

use crate::commands::verify::outcome_exit_code;

const TEMPLATE_TI: &str = include_str!("../../../../rules/TI-001.json");
const TEMPLATE_WR: &str = include_str!("../../../../rules/WR-001.json");

#[derive(Serialize)]
struct InitOutput {
    command: &'static str,
    template: String,
    output_path: String,
}

#[derive(Deserialize)]
struct ApiRunSummary {
    run_id: Uuid,
    state: String,
    terminal_reason: Option<String>,
}

#[derive(Deserialize)]
struct ApiRunDetail {
    run: ApiRunSummary,
    result: Option<ApiRunResult>,
}

#[derive(Deserialize)]
struct ApiRunResult {
    reason: String,
    evidence_hash: String,
    signing_status: String,
    evidence_json: serde_json::Value,
}

#[derive(Serialize)]
struct HostedRunOutput {
    command: &'static str,
    run_id: Uuid,
    state: String,
    outcome: String,
    reason: Option<String>,
    evidence_hash: Option<String>,
    blocks_release: bool,
}

#[derive(Serialize)]
struct EvidenceVerifyOutput {
    command: &'static str,
    valid: bool,
    run_id: Option<Uuid>,
    deployment_id: Option<Uuid>,
    evidence_hash: Option<String>,
    outcome: Option<String>,
    error: Option<String>,
}

pub fn run_init(template: &str, output: &Path) -> ExitCode {
    let content = match template.trim().to_ascii_lowercase().as_str() {
        "tenant-isolation" | "ti-001" => TEMPLATE_TI,
        "winter-relief" | "wr-001" => TEMPLATE_WR,
        other => {
            eprintln!(
                "unsupported template `{other}` (expected tenant-isolation or winter-relief)"
            );
            return ExitCode::from(13);
        }
    };
    if output.exists() {
        eprintln!(
            "output path `{}` already exists; refusing to overwrite",
            output.display()
        );
        return ExitCode::from(13);
    }
    if let Err(err) = fs::write(output, content) {
        eprintln!("failed to write template `{}`: {err}", output.display());
        return ExitCode::from(13);
    }
    let out = InitOutput {
        command: "init",
        template: template.to_owned(),
        output_path: output.display().to_string(),
    };
    if let Ok(json) = serde_json::to_string_pretty(&out) {
        println!("{json}");
    }
    ExitCode::SUCCESS
}

#[allow(clippy::too_many_arguments)]
pub async fn run_hosted(
    api_origin: &str,
    project_id: &str,
    org_id: &str,
    rule_version_id: &str,
    target_version_id: &str,
    owner_actor_version_id: &str,
    challenger_actor_version_id: &str,
    deployment_id: &str,
    cedar_policy_id: Option<&str>,
    idempotency_key: Option<&str>,
) -> ExitCode {
    let Ok(token) = std::env::var("VS_API_TOKEN") else {
        eprintln!("VS_API_TOKEN environment variable is required (never pass secrets as CLI args)");
        return ExitCode::from(13);
    };
    if token.trim().is_empty() {
        eprintln!("VS_API_TOKEN must not be empty");
        return ExitCode::from(13);
    }
    let origin = api_origin.trim_end_matches('/');
    let Ok(proj_uuid) = Uuid::parse_str(project_id) else {
        eprintln!("invalid --project UUID");
        return ExitCode::from(13);
    };
    let Ok(org_uuid) = Uuid::parse_str(org_id) else {
        eprintln!("invalid --org UUID");
        return ExitCode::from(13);
    };
    let Ok(rule_ver_uuid) = Uuid::parse_str(rule_version_id) else {
        eprintln!("invalid --rule-version UUID");
        return ExitCode::from(13);
    };
    let Ok(target_ver_uuid) = Uuid::parse_str(target_version_id) else {
        eprintln!("invalid --target-version UUID");
        return ExitCode::from(13);
    };
    let Ok(owner_uuid) = Uuid::parse_str(owner_actor_version_id) else {
        eprintln!("invalid --owner-actor UUID");
        return ExitCode::from(13);
    };
    let Ok(chall_uuid) = Uuid::parse_str(challenger_actor_version_id) else {
        eprintln!("invalid --challenger-actor UUID");
        return ExitCode::from(13);
    };
    let Ok(dep_uuid) = Uuid::parse_str(deployment_id) else {
        eprintln!("invalid --deployment UUID");
        return ExitCode::from(13);
    };
    let cedar_uuid = match cedar_policy_id {
        Some(raw) => match Uuid::parse_str(raw) {
            Ok(u) => Some(u),
            Err(_) => {
                eprintln!("invalid --cedar-policy UUID");
                return ExitCode::from(13);
            }
        },
        None => None,
    };

    let client = match build_cli_http_client() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("failed to initialize HTTP client: {err}");
            return ExitCode::from(12);
        }
    };

    let idem = idempotency_key
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| format!("cli-{}", Uuid::new_v4()));

    let mut body = serde_json::json!({
        "org_id": org_uuid,
        "rule_version_id": rule_ver_uuid,
        "target_version_id": target_ver_uuid,
        "owner_actor_version_id": owner_uuid,
        "challenger_actor_version_id": chall_uuid,
        "deployment_id": dep_uuid,
        "idempotency_key": idem,
    });
    if let Some(cp) = cedar_uuid {
        body["cedar_policy_id"] = serde_json::json!(cp);
    }

    let Ok(body_bytes) = serde_json::to_vec(&body) else {
        eprintln!("failed to serialize create-run request");
        return ExitCode::from(13);
    };
    let create_url = format!("{origin}/v1/projects/{proj_uuid}/runs");
    let create_resp = match client
        .post(&create_url)
        .bearer_auth(token.trim())
        .header("Idempotency-Key", &idem)
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body_bytes)
        .send()
        .await
    {
        Ok(r) => r,
        Err(err) => {
            eprintln!("failed to reach control API: {err}");
            return ExitCode::from(12);
        }
    };

    if !create_resp.status().is_success() {
        eprintln!("create run rejected with HTTP {}", create_resp.status());
        return ExitCode::from(12);
    }

    let Ok(create_bytes) = create_resp.bytes().await else {
        eprintln!("failed to read create-run response body");
        return ExitCode::from(12);
    };
    let Ok(summary) = serde_json::from_slice::<ApiRunSummary>(&create_bytes) else {
        eprintln!("invalid create-run JSON response");
        return ExitCode::from(12);
    };

    let poll_url = format!("{origin}/v1/runs/{}", summary.run_id);
    let started = Instant::now();
    let deadline = Duration::from_secs(180);
    let mut delay_ms = 1000u64;

    loop {
        if started.elapsed() >= deadline {
            eprintln!("hosted verification reached 180s poll deadline");
            return ExitCode::from(12);
        }
        let resp = match client.get(&poll_url).bearer_auth(token.trim()).send().await {
            Ok(r) => r,
            Err(err) => {
                eprintln!("poll error: {err}");
                return ExitCode::from(12);
            }
        };
        if resp.status() == StatusCode::TOO_MANY_REQUESTS {
            tokio::time::sleep(Duration::from_secs(2)).await;
            continue;
        }
        if !resp.status().is_success() {
            eprintln!("poll returned HTTP {}", resp.status());
            return ExitCode::from(12);
        }
        let Ok(poll_bytes) = resp.bytes().await else {
            eprintln!("failed to read poll response body");
            return ExitCode::from(12);
        };
        let Ok(detail) = serde_json::from_slice::<ApiRunDetail>(&poll_bytes) else {
            eprintln!("malformed run detail JSON");
            return ExitCode::from(12);
        };
        if matches!(
            detail.run.state.as_str(),
            "PASS" | "FAIL" | "INCONCLUSIVE" | "ERROR"
        ) {
            let outcome = match detail.run.state.as_str() {
                "PASS" => VerificationOutcome::Pass,
                "FAIL" => VerificationOutcome::Fail,
                "INCONCLUSIVE" => VerificationOutcome::Inconclusive,
                _ => VerificationOutcome::Error,
            };
            let out = HostedRunOutput {
                command: "run",
                run_id: detail.run.run_id,
                state: detail.run.state.clone(),
                outcome: outcome.as_str().to_owned(),
                reason: detail
                    .result
                    .as_ref()
                    .map(|r| r.reason.clone())
                    .or(detail.run.terminal_reason),
                evidence_hash: detail.result.as_ref().map(|r| r.evidence_hash.clone()),
                blocks_release: outcome.blocks_release(),
            };
            if let Ok(json) = serde_json::to_string_pretty(&out) {
                println!("{json}");
            }
            return outcome_exit_code(outcome);
        }
        tokio::time::sleep(Duration::from_millis(delay_ms)).await;
        delay_ms = (delay_ms + 500).min(3000);
    }
}

pub async fn run_evidence_export(api_origin: &str, run_id: &str, output: &Path) -> ExitCode {
    let Ok(token) = std::env::var("VS_API_TOKEN") else {
        eprintln!("VS_API_TOKEN environment variable is required");
        return ExitCode::from(13);
    };
    let Ok(run_uuid) = Uuid::parse_str(run_id) else {
        eprintln!("invalid --run UUID");
        return ExitCode::from(13);
    };
    let client = match build_cli_http_client() {
        Ok(c) => c,
        Err(err) => {
            eprintln!("HTTP client error: {err}");
            return ExitCode::from(12);
        }
    };
    let url = format!(
        "{}/v1/runs/{run_uuid}/evidence",
        api_origin.trim_end_matches('/')
    );
    let resp = match client.get(&url).bearer_auth(token.trim()).send().await {
        Ok(r) => r,
        Err(err) => {
            eprintln!("failed to fetch evidence: {err}");
            return ExitCode::from(12);
        }
    };
    if !resp.status().is_success() {
        eprintln!("evidence fetch failed with HTTP {}", resp.status());
        return ExitCode::from(14);
    }
    let Ok(ev_bytes) = resp.bytes().await else {
        eprintln!("failed to read evidence response body");
        return ExitCode::from(14);
    };
    let Ok(res) = serde_json::from_slice::<ApiRunResult>(&ev_bytes) else {
        eprintln!("invalid evidence response payload");
        return ExitCode::from(14);
    };
    let Ok(manifest) = serde_json::from_value::<EvidenceManifestV2>(res.evidence_json) else {
        eprintln!("evidence payload does not conform to EvidenceManifestV2");
        return ExitCode::from(14);
    };
    let Ok(mut envelope) = EvidenceEnvelope::seal(manifest) else {
        eprintln!("failed to seal canonical evidence envelope");
        return ExitCode::from(14);
    };
    envelope.signing_status = res.signing_status;
    if envelope.evidence_hash != res.evidence_hash {
        eprintln!("evidence hash mismatch between server record and canonical manifest");
        return ExitCode::from(14);
    }
    let Ok(pretty) = serde_json::to_string_pretty(&envelope) else {
        return ExitCode::from(14);
    };
    if let Err(err) = fs::write(output, &pretty) {
        eprintln!("failed to write output file: {err}");
        return ExitCode::from(13);
    }
    println!("{pretty}");
    ExitCode::SUCCESS
}

pub fn run_evidence_verify(input: &Path, expected_deployment: Option<&str>) -> ExitCode {
    let bytes = match fs::read(input) {
        Ok(b) => b,
        Err(err) => {
            emit_verify_err(format!("failed to read `{}`: {err}", input.display()));
            return ExitCode::from(14);
        }
    };
    let envelope = match EvidenceEnvelope::from_json_bytes(&bytes) {
        Ok(env) => env,
        Err(err) => {
            emit_verify_err(format!("evidence integrity verification failed: {err}"));
            return ExitCode::from(14);
        }
    };
    if let Some(exp_dep_raw) = expected_deployment {
        let Ok(exp_dep) = Uuid::parse_str(exp_dep_raw) else {
            emit_verify_err("invalid --expected-deployment UUID".to_owned());
            return ExitCode::from(13);
        };
        if envelope.manifest.deployment.deployment_id != Some(exp_dep) {
            emit_verify_err(format!(
                "deployment mismatch: expected {exp_dep}, got {:?}",
                envelope.manifest.deployment.deployment_id
            ));
            return ExitCode::from(14);
        }
    }
    let out = EvidenceVerifyOutput {
        command: "evidence-verify",
        valid: true,
        run_id: Some(envelope.manifest.run_id),
        deployment_id: envelope.manifest.deployment.deployment_id,
        evidence_hash: Some(envelope.evidence_hash),
        outcome: Some(envelope.manifest.outcome.as_str().to_owned()),
        error: None,
    };
    if let Ok(json) = serde_json::to_string_pretty(&out) {
        println!("{json}");
    }
    ExitCode::SUCCESS
}

fn emit_verify_err(msg: String) {
    let out = EvidenceVerifyOutput {
        command: "evidence-verify",
        valid: false,
        run_id: None,
        deployment_id: None,
        evidence_hash: None,
        outcome: None,
        error: Some(msg.clone()),
    };
    if let Ok(json) = serde_json::to_string_pretty(&out) {
        println!("{json}");
    }
    eprintln!("evidence verification failed: {msg}");
}

fn build_cli_http_client() -> Result<reqwest::Client, reqwest::Error> {
    reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(15))
        .build()
}
