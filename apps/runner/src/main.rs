//! VerifyStack execution plane runner (`vs-runner`).
//!
//! Boundary invariant: runner has no direct database access (`sqlx` is absent) and cannot
//! assign final `PASS` verdicts or sign evidence.

use std::collections::BTreeSet;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use reqwest::StatusCode;
use serde::{Deserialize, Serialize};
use url::Url;
use uuid::Uuid;

use vs_core::{
    ActorAlias, ExecutionPlan, RelativePath, RunObservations, TenantIsolationRule,
    TransportFailureKind,
};
use vs_runner::{
    evaluate_credential_preflight_failure, execute_scoped_verification, ApprovedLocalEnvSlot,
    AwsSdkSecretsManagerBackend, AwsSecretsManagerCredentialProvider, CredentialBinding,
    CredentialProvider, CredentialReference, LocalSyntheticCredentialProvider, OrganizationId,
    ProjectId, RunnerAssignmentId, RunnerId, RunnerIdentityContext, SecretValue, TargetId,
    CRATE_ROLE,
};
use vs_transport::{
    failed_run_observations, AppEnvironment, ApprovalState, CancellationSource, ExecutionProfile,
    ProbeTransport, ProbeTransportConfig, TargetApproval, TargetApprovalId, TargetOrigin,
    TargetVersion, TransportPolicy,
};

#[derive(Debug, Deserialize)]
struct ClaimedJobPayload {
    run_id: Uuid,
    org_id: Uuid,
    project_id: Uuid,
    attempt_id: Uuid,
    #[allow(dead_code)]
    slot_id: i16,
    target_version_id: Uuid,
    target_profile: String,
    target_origin: String,
    target_policy_json: serde_json::Value,
    owner_actor_secret_ref: String,
    owner_expected_subject: String,
    owner_expected_tenant: String,
    challenger_actor_secret_ref: String,
    challenger_expected_subject: String,
    challenger_expected_tenant: String,
    rule_json: serde_json::Value,
    rule_sha256: String,
    #[allow(dead_code)]
    plan_hash: String,
    #[allow(dead_code)]
    expected_deployment_revision: String,
}

#[derive(Debug, Serialize)]
struct HeartbeatPayload {
    attempt_id: Uuid,
}

#[derive(Debug, Serialize)]
struct CompleteJobPayload {
    attempt_id: Uuid,
    observations: RunObservations,
}

#[derive(Debug, Deserialize)]
struct CompleteJobAck {
    run_id: Uuid,
    outcome: String,
    reason: String,
    evidence_hash: String,
}

fn now_epoch_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

fn parse_runner_id_from_token(token: &str) -> Option<String> {
    let rest = token.strip_prefix("vs_run_")?;
    let (id, secret) = rest.split_once('.')?;
    if id.is_empty() || secret.len() < 16 {
        return None;
    }
    Some(id.to_owned())
}

fn validate_internal_origin(raw: &str, app_env: AppEnvironment) -> Result<String, String> {
    let parsed = Url::parse(raw.trim()).map_err(|e| format!("invalid INTERNAL_API_ORIGIN: {e}"))?;
    let host = parsed
        .host_str()
        .ok_or_else(|| "INTERNAL_API_ORIGIN missing host".to_owned())?;
    let loopback = host.eq_ignore_ascii_case("localhost") || host == "127.0.0.1" || host == "::1";
    match app_env {
        AppEnvironment::Local => {
            if !loopback || (parsed.scheme() != "http" && parsed.scheme() != "https") {
                return Err("local runner requires loopback INTERNAL_API_ORIGIN".to_owned());
            }
        }
        AppEnvironment::Demo | AppEnvironment::Pilot => {
            if parsed.scheme() != "https" || loopback {
                return Err(
                    "hosted runner requires non-loopback https:// INTERNAL_API_ORIGIN".to_owned(),
                );
            }
        }
    }
    Ok(parsed.origin().ascii_serialization())
}

fn build_credential_ref(
    secret_ref: &str,
    alias: ActorAlias,
    is_owner: bool,
    profile: ExecutionProfile,
) -> Result<CredentialReference, String> {
    if profile == ExecutionProfile::Local && secret_ref.starts_with("local-env:") {
        let slot = if is_owner {
            ApprovedLocalEnvSlot::OwnerActor
        } else {
            ApprovedLocalEnvSlot::ChallengerActor
        };
        return Ok(CredentialReference::LocalSynthetic {
            slot,
            actor_alias: alias,
        });
    }
    if secret_ref.starts_with("arn:aws:secretsmanager:") {
        let parts: Vec<&str> = secret_ref.split(':').collect();
        if parts.len() == 7 {
            let region = parts[3];
            let account = parts[4];
            let name_prefix = parts[6].split('/').next().unwrap_or(parts[6]);
            return CredentialReference::aws_secrets_manager(
                secret_ref,
                account,
                region,
                name_prefix,
                None,
            )
            .map_err(|e| format!("invalid AWS SM secret_ref: {e}"));
        }
    }
    Err(format!(
        "unsupported or disallowed secret_ref for profile {profile:?}"
    ))
}

#[tokio::main]
async fn main() -> ExitCode {
    let app_env = match AppEnvironment::from_env(Some(AppEnvironment::Local)) {
        Ok(env) => env,
        Err(err) => {
            eprintln!("vs-runner failed closed: {err}");
            return ExitCode::from(13);
        }
    };

    let internal_origin_raw = std::env::var("INTERNAL_API_ORIGIN").unwrap_or_else(|_| {
        let bind = std::env::var("INTERNAL_BIND").unwrap_or_else(|_| "127.0.0.1:8082".to_owned());
        format!("http://{bind}")
    });
    let internal_origin = match validate_internal_origin(&internal_origin_raw, app_env) {
        Ok(o) => o,
        Err(err) => {
            eprintln!("vs-runner failed closed: {err}");
            return ExitCode::from(13);
        }
    };

    let once_mode = std::env::args().any(|a| a == "--once");
    let check_only = std::env::args().any(|a| a == "--check");

    if check_only {
        eprintln!(
            "vs-runner ready (role={CRATE_ROLE}, core={}, transport={}, rule_kind={})",
            vs_core::CRATE_ROLE,
            vs_transport::CRATE_ROLE,
            vs_core::SUPPORTED_RULE_KIND,
        );
        return ExitCode::SUCCESS;
    }

    let runner_token_raw = match std::env::var("RUNNER_AUTH_TOKEN") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_owned(),
        _ => {
            eprintln!("vs-runner requires RUNNER_AUTH_TOKEN (`vs_run_<runner_id>.<secret>`)");
            return ExitCode::from(13);
        }
    };
    let Some(runner_id_str) = parse_runner_id_from_token(&runner_token_raw) else {
        eprintln!("vs-runner failed closed: malformed RUNNER_AUTH_TOKEN");
        return ExitCode::from(13);
    };
    let runner_secret = match SecretValue::new(runner_token_raw) {
        Ok(s) => s,
        Err(err) => {
            eprintln!("vs-runner failed closed: {err}");
            return ExitCode::from(13);
        }
    };

    let http = match reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .no_proxy()
        .connect_timeout(Duration::from_secs(3))
        .timeout(Duration::from_secs(15))
        .build()
    {
        Ok(c) => c,
        Err(err) => {
            eprintln!("vs-runner failed to build internal HTTP client: {err}");
            return ExitCode::from(13);
        }
    };

    let provider: Arc<dyn CredentialProvider> = match app_env {
        AppEnvironment::Local => {
            match LocalSyntheticCredentialProvider::from_env(AppEnvironment::Local) {
                Ok(p) => Arc::new(p),
                Err(err) => {
                    eprintln!("vs-runner failed to init local provider: {err}");
                    return ExitCode::from(13);
                }
            }
        }
        AppEnvironment::Demo | AppEnvironment::Pilot => {
            let Ok(account) = std::env::var("AWS_SM_ACCOUNT") else {
                eprintln!("hosted runner requires AWS_SM_ACCOUNT");
                return ExitCode::from(13);
            };
            let Ok(region) = std::env::var("AWS_SM_REGION") else {
                eprintln!("hosted runner requires AWS_SM_REGION");
                return ExitCode::from(13);
            };
            let aws_cfg = aws_config::load_defaults(aws_config::BehaviorVersion::latest()).await;
            let sm_client = aws_sdk_secretsmanager::Client::new(&aws_cfg);
            let backend = Arc::new(AwsSdkSecretsManagerBackend::from_client(sm_client));
            match AwsSecretsManagerCredentialProvider::new(
                backend,
                account.trim(),
                region.trim(),
                Duration::from_secs(5),
            ) {
                Ok(p) => Arc::new(p),
                Err(err) => {
                    eprintln!("vs-runner failed to init AWS SM provider: {err}");
                    return ExitCode::from(13);
                }
            }
        }
    };

    eprintln!(
        "vs-runner polling started: runner_id={} env={:?} internal_origin={}",
        runner_id_str, app_env, internal_origin
    );

    let (stop_tx, mut stop_rx) = tokio::sync::watch::channel(false);
    tokio::spawn(async move {
        let _ = tokio::signal::ctrl_c().await;
        let _ = stop_tx.send(true);
    });

    let mut idle_delay_ms = 1500u64;
    loop {
        if *stop_rx.borrow() {
            break;
        }

        let claim_url = format!("{internal_origin}/internal/v1/jobs/claim");
        let resp = http
            .post(&claim_url)
            .header(
                reqwest::header::AUTHORIZATION,
                format!("Bearer {}", runner_secret.expose_secret()),
            )
            .send()
            .await;

        match resp {
            Ok(r) if r.status() == StatusCode::NO_CONTENT => {
                if once_mode {
                    break;
                }
                tokio::select! {
                    _ = tokio::time::sleep(Duration::from_millis(idle_delay_ms)) => {}
                    _ = stop_rx.changed() => break,
                }
                idle_delay_ms = (idle_delay_ms + 500).min(3500);
            }
            Ok(r) if r.status().is_success() => {
                idle_delay_ms = 500;
                match r.bytes().await {
                    Ok(bytes) => match serde_json::from_slice::<ClaimedJobPayload>(&bytes) {
                        Ok(job) => {
                            execute_claimed_job(
                                &http,
                                &internal_origin,
                                &runner_id_str,
                                &runner_secret,
                                app_env,
                                provider.as_ref(),
                                job,
                            )
                            .await;
                            if once_mode {
                                break;
                            }
                        }
                        Err(err) => {
                            eprintln!("vs-runner failed to parse claimed job payload: {err}");
                        }
                    },
                    Err(err) => {
                        eprintln!("vs-runner failed to read claimed job body: {err}");
                    }
                }
            }
            Ok(r) => {
                eprintln!(
                    "vs-runner claim_next_job returned non-success status: {}",
                    r.status()
                );
                if once_mode {
                    return ExitCode::FAILURE;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
            Err(err) => {
                eprintln!("vs-runner internal API unreachable during job claim: {err}");
                if once_mode {
                    return ExitCode::FAILURE;
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        }
    }

    ExitCode::SUCCESS
}

async fn execute_claimed_job(
    http: &reqwest::Client,
    internal_origin: &str,
    runner_id_str: &str,
    runner_secret: &SecretValue,
    app_env: AppEnvironment,
    provider: &dyn CredentialProvider,
    job: ClaimedJobPayload,
) {
    let run_id = job.run_id;
    let attempt_id = job.attempt_id;
    eprintln!("vs-runner claimed job run_id={run_id} attempt_id={attempt_id}");

    let observations = run_probes_for_job(
        http,
        internal_origin,
        runner_id_str,
        runner_secret,
        app_env,
        provider,
        &job,
    )
    .await;

    let complete_url = format!("{internal_origin}/internal/v1/jobs/{run_id}/complete");
    let payload = CompleteJobPayload {
        attempt_id,
        observations,
    };
    let Ok(body_bytes) = serde_json::to_vec(&payload) else {
        eprintln!("vs-runner failed to serialize completion payload for run_id={run_id}");
        return;
    };

    match http
        .post(&complete_url)
        .header(
            reqwest::header::AUTHORIZATION,
            format!("Bearer {}", runner_secret.expose_secret()),
        )
        .header(reqwest::header::CONTENT_TYPE, "application/json")
        .body(body_bytes)
        .send()
        .await
    {
        Ok(r) if r.status().is_success() => {
            if let Ok(bytes) = r.bytes().await {
                if let Ok(ack) = serde_json::from_slice::<CompleteJobAck>(&bytes) {
                    eprintln!(
                        "vs-runner completed run_id={} outcome={} reason={} evidence_hash={}",
                        ack.run_id, ack.outcome, ack.reason, ack.evidence_hash
                    );
                }
            }
        }
        Ok(r) => {
            eprintln!(
                "vs-runner complete_job rejected by API for run_id={run_id} status={}",
                r.status()
            );
        }
        Err(err) => {
            eprintln!("vs-runner failed to submit job completion for run_id={run_id}: {err}");
        }
    }
}

async fn run_probes_for_job(
    http: &reqwest::Client,
    internal_origin: &str,
    runner_id_str: &str,
    runner_secret: &SecretValue,
    app_env: AppEnvironment,
    provider: &dyn CredentialProvider,
    job: &ClaimedJobPayload,
) -> RunObservations {
    let attempt_str = job.attempt_id.to_string();
    let Ok(rule_bytes) = serde_json::to_vec(&job.rule_json) else {
        return failed_run_observations(&attempt_str, TransportFailureKind::InternalError);
    };
    let Ok(rule) = TenantIsolationRule::from_json_bytes(&rule_bytes) else {
        return failed_run_observations(&attempt_str, TransportFailureKind::PolicyBlocked);
    };
    let Ok(plan) =
        ExecutionPlan::from_rule(&rule).and_then(|p| p.with_rule_sha256(job.rule_sha256.clone()))
    else {
        return failed_run_observations(&attempt_str, TransportFailureKind::PolicyBlocked);
    };

    let profile = match job.target_profile.as_str() {
        "local" => ExecutionProfile::Local,
        "aws_demo" => ExecutionProfile::AwsDemo,
        "controlled_pilot" => ExecutionProfile::ControlledPilot,
        _ => return failed_run_observations(&attempt_str, TransportFailureKind::PolicyBlocked),
    };

    let Ok(origin) = TargetOrigin::parse_for_profile(&job.target_origin, profile) else {
        return failed_run_observations(&attempt_str, TransportFailureKind::PolicyBlocked);
    };

    let mut allowed_paths = BTreeSet::new();
    if let Some(arr) = job
        .target_policy_json
        .get("allowed_paths")
        .and_then(|v| v.as_array())
    {
        for p in arr.iter().filter_map(|v| v.as_str()) {
            if let Ok(rp) = RelativePath::parse("allowed_path", p) {
                allowed_paths.insert(rp.as_str().to_owned());
            }
        }
    }
    let _ = allowed_paths.insert(rule.owner_path.as_str().to_owned());
    let _ = allowed_paths.insert(rule.challenger_path.as_str().to_owned());
    let Ok(identity_path) = RelativePath::parse("identity_path", "/api/context/identity") else {
        return failed_run_observations(&attempt_str, TransportFailureKind::InternalError);
    };
    allowed_paths.insert(identity_path.as_str().to_owned());

    let now = now_epoch_secs();
    let (Ok(approval_id), Ok(target_version)) = (
        TargetApprovalId::parse(&format!("job-{}", job.target_version_id)),
        TargetVersion::parse(&job.target_version_id.to_string()),
    ) else {
        return failed_run_observations(&attempt_str, TransportFailureKind::InternalError);
    };

    let approval = TargetApproval {
        approval_id,
        version: target_version,
        profile,
        origin: origin.clone(),
        allowed_paths,
        state: ApprovalState::Active,
        expires_at_epoch_secs: now.saturating_add(3600),
    };

    let Ok(policy) = TransportPolicy::from_approval(&approval, now, None, None) else {
        return failed_run_observations(&attempt_str, TransportFailureKind::PolicyBlocked);
    };
    if policy.validate_runtime_gate(app_env).is_err() {
        return failed_run_observations(&attempt_str, TransportFailureKind::PolicyBlocked);
    }

    let Ok(transport) = ProbeTransport::new(ProbeTransportConfig::new(policy, app_env)) else {
        return failed_run_observations(&attempt_str, TransportFailureKind::InternalError);
    };

    let (
        Ok(runner_id),
        Ok(org_id),
        Ok(project_id),
        Ok(target_id),
        Ok(assignment_id),
        Ok(owner_actor_ver),
        Ok(chall_actor_ver),
    ) = (
        RunnerId::parse(runner_id_str),
        OrganizationId::parse(&job.org_id.to_string()),
        ProjectId::parse(&job.project_id.to_string()),
        TargetId::parse(&job.target_version_id.to_string()),
        RunnerAssignmentId::parse(&attempt_str),
        vs_runner::ActorVersionId::parse(&format!("owner-{}", job.run_id)),
        vs_runner::ActorVersionId::parse(&format!("challenger-{}", job.run_id)),
    )
    else {
        return failed_run_observations(&attempt_str, TransportFailureKind::InternalError);
    };

    let (Ok(owner_cred_ref), Ok(chall_cred_ref)) = (
        build_credential_ref(
            &job.owner_actor_secret_ref,
            rule.owner_actor.clone(),
            true,
            profile,
        ),
        build_credential_ref(
            &job.challenger_actor_secret_ref,
            rule.challenger_actor.clone(),
            false,
            profile,
        ),
    ) else {
        return failed_run_observations(&attempt_str, TransportFailureKind::PolicyBlocked);
    };

    let runner_ctx = RunnerIdentityContext::new(
        runner_id,
        org_id.clone(),
        project_id.clone(),
        target_id.clone(),
        assignment_id.clone(),
        true,
        runner_secret.clone(),
    );

    let owner_binding = CredentialBinding {
        org_id: org_id.clone(),
        project_id: project_id.clone(),
        target_id: target_id.clone(),
        target_origin: origin.clone(),
        profile,
        actor_alias: rule.owner_actor.clone(),
        actor_version: owner_actor_ver,
        expected_subject: job.owner_expected_subject.clone(),
        expected_tenant: job.owner_expected_tenant.clone(),
        assignment_id: assignment_id.clone(),
        credential_ref: owner_cred_ref,
    };
    let challenger_binding = CredentialBinding {
        org_id,
        project_id,
        target_id,
        target_origin: origin,
        profile,
        actor_alias: rule.challenger_actor.clone(),
        actor_version: chall_actor_ver,
        expected_subject: job.challenger_expected_subject.clone(),
        expected_tenant: job.challenger_expected_tenant.clone(),
        assignment_id,
        credential_ref: chall_cred_ref,
    };

    let (cancel_src, cancel_token) = CancellationSource::new();

    // Concurrent lease heartbeat task.
    let hb_http = http.clone();
    let hb_url = format!(
        "{internal_origin}/internal/v1/jobs/{}/heartbeat",
        job.run_id
    );
    let hb_auth = format!("Bearer {}", runner_secret.expose_secret());
    let hb_attempt = job.attempt_id;
    let hb_cancel = cancel_token.clone();
    let hb_handle = tokio::spawn(async move {
        let mut interval = tokio::time::interval(Duration::from_secs(5));
        interval.tick().await;
        loop {
            interval.tick().await;
            if hb_cancel.is_cancelled() {
                break;
            }
            let Ok(hb_bytes) = serde_json::to_vec(&HeartbeatPayload {
                attempt_id: hb_attempt,
            }) else {
                break;
            };
            let res = hb_http
                .post(&hb_url)
                .header(reqwest::header::AUTHORIZATION, &hb_auth)
                .header(reqwest::header::CONTENT_TYPE, "application/json")
                .body(hb_bytes)
                .send()
                .await;
            if let Ok(r) = res {
                if r.status() == StatusCode::CONFLICT || r.status() == StatusCode::FORBIDDEN {
                    eprintln!(
                        "vs-runner heartbeat rejected attempt_id={hb_attempt} status={}; cancelling probes",
                        r.status()
                    );
                    break;
                }
            }
        }
    });

    let exec_result = execute_scoped_verification(
        &runner_ctx,
        &transport,
        provider,
        &plan,
        &owner_binding,
        &challenger_binding,
        &identity_path,
        now,
        &cancel_token,
    )
    .await;

    cancel_src.cancel();
    hb_handle.abort();

    match exec_result {
        Ok(out) => out.observations,
        Err(vs_runner::RunnerError::Credential(err)) => {
            let _ = evaluate_credential_preflight_failure(&plan, &attempt_str, &err);
            RunObservations {
                attempt_id: Some(attempt_str),
                context: vs_core::ContextObservation {
                    pre: None,
                    post: None,
                    pre_error: None,
                    post_error: None,
                },
                probes: Vec::new(),
                execution_error: None,
            }
        }
        Err(_) => failed_run_observations(&attempt_str, TransportFailureKind::PolicyBlocked),
    }
}
