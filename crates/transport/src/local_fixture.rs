use std::fmt;
use std::net::IpAddr;
use std::time::{Duration, Instant};

use reqwest::header::{
    ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, CONTENT_ENCODING, CONTENT_TYPE, LOCATION,
};
use reqwest::redirect::Policy;
use serde::Deserialize;
use thiserror::Error;
use url::Url;
use vs_core::{
    contains_any_protected_marker, extract_json_pointer_string, parse_strict_json_value,
    ActorAlias, ActorIdentityObservation, ContextContract, ContextObservation, ContextSnapshot,
    ExecutionPlan, ProbeObservation, ProbeStep, RelativePath, RunObservations,
    TransportFailureKind,
};

/// Default local synthetic fixture origin (SDE Section 11.1).
pub const DEFAULT_LOCAL_FIXTURE_ORIGIN: &str = "http://127.0.0.1:8081";

/// Default per-probe connect timeout (2 s, SDE Section 6.2).
pub const DEFAULT_CONNECT_TIMEOUT: Duration = Duration::from_secs(2);

/// Default per-probe full GET timeout (5 s, SDE Section 6.2).
pub const DEFAULT_PROBE_TIMEOUT: Duration = Duration::from_secs(5);

/// Default total local run execution deadline (45 s, SDE Section 6.2).
pub const DEFAULT_RUN_DEADLINE: Duration = Duration::from_secs(45);

/// Maximum bounded HTTP response body size (64 KiB, SDE Section 6.2).
pub const MAX_RESPONSE_BODY_BYTES: usize = 64 * 1024;

/// Maximum bounded HTTP response header sum (16 KiB, SDE Section 6.2).
pub const MAX_RESPONSE_HEADER_BYTES: usize = 16 * 1024;

/// Opaque local credential wrapper with redacted `Debug` output and no `Serialize`.
#[derive(Clone)]
pub struct LocalSecret(String);

impl LocalSecret {
    /// Wraps a non-empty local fixture token.
    pub fn new(raw: String) -> Result<Self, TransportConfigError> {
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return Err(TransportConfigError::EmptyCredential);
        }
        Ok(Self(trimmed.to_owned()))
    }

    fn bearer_header(&self) -> String {
        format!("Bearer {}", self.0)
    }
}

impl fmt::Debug for LocalSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("[REDACTED]")
    }
}

/// Pair of synthetic actor credentials loaded from environment variables (never CLI args).
#[derive(Debug, Clone)]
pub struct LocalFixtureCredentials {
    pub owner_token: LocalSecret,
    pub challenger_token: LocalSecret,
}

impl LocalFixtureCredentials {
    /// Loads local synthetic credentials from environment variables or local placeholders.
    ///
    /// Rejects non-local `APP_ENV` and non-Unicode credential/environment variables.
    pub fn from_env() -> Result<Self, TransportConfigError> {
        Self::from_lookup(std::env::var)
    }

    fn from_lookup<F>(mut lookup: F) -> Result<Self, TransportConfigError>
    where
        F: FnMut(&'static str) -> Result<String, std::env::VarError>,
    {
        enforce_local_app_env_with(&mut lookup)?;

        let owner_raw = match read_optional_env_with("DEMO_API_OWNER_TOKEN", &mut lookup)? {
            Some(v) => v,
            None => read_optional_env_with("FIXTURE_OWNER_ACTOR_SECRET", &mut lookup)?
                .unwrap_or_else(|| "synthetic-local-owner-placeholder".to_owned()),
        };
        let challenger_raw = match read_optional_env_with("DEMO_API_CHALLENGER_TOKEN", &mut lookup)?
        {
            Some(v) => v,
            None => read_optional_env_with("FIXTURE_CHALLENGER_ACTOR_SECRET", &mut lookup)?
                .unwrap_or_else(|| "synthetic-local-challenger-placeholder".to_owned()),
        };

        Ok(Self {
            owner_token: LocalSecret::new(owner_raw)?,
            challenger_token: LocalSecret::new(challenger_raw)?,
        })
    }

    fn token_for(&self, plan: &ExecutionPlan, actor: &ActorAlias) -> Option<&LocalSecret> {
        if actor == &plan.owner_actor {
            Some(&self.owner_token)
        } else if actor == &plan.challenger_actor {
            Some(&self.challenger_token)
        } else {
            None
        }
    }
}

/// Configuration errors for the restricted W02 local fixture transport.
#[derive(Debug, Error)]
pub enum TransportConfigError {
    #[error("local fixture transport is only permitted when APP_ENV=local (got `{0}`)")]
    LocalTransportForbiddenOutsideLocal(String),

    #[error("invalid fixture origin URL `{0}`")]
    InvalidOriginUrl(String),

    #[error("unapproved fixture origin `{0}`: local transport only permits loopback http/https origins without credentials, query, fragment, or base path")]
    UnapprovedOrigin(String),

    #[error("local fixture credential must not be empty")]
    EmptyCredential,

    #[error("environment variable `{0}` contains non-Unicode bytes")]
    InvalidEnvVar(&'static str),

    #[error("failed to initialize HTTP client: {0}")]
    ClientInit(String),
}

/// Validated configuration for local synthetic fixture verification (`W02.4` only).
///
/// Not safe for arbitrary external or hosted targets (full production egress enforcement is `W03`).
#[derive(Debug, Clone)]
pub struct LocalTransportConfig {
    pub fixture_origin: Url,
    pub connect_timeout: Duration,
    pub probe_timeout: Duration,
    pub run_deadline: Duration,
    pub max_body_bytes: usize,
    pub max_header_bytes: usize,
}

impl LocalTransportConfig {
    /// Parses and enforces loopback-only fixture origin policy.
    pub fn for_local_origin(raw_origin: &str) -> Result<Self, TransportConfigError> {
        let parsed = Url::parse(raw_origin.trim()).map_err(|_| {
            TransportConfigError::InvalidOriginUrl(redact_origin_for_error(raw_origin))
        })?;

        if !matches!(parsed.scheme(), "http" | "https") {
            return Err(TransportConfigError::UnapprovedOrigin(
                redact_origin_for_error(raw_origin),
            ));
        }
        if !parsed.username().is_empty()
            || parsed.password().is_some()
            || parsed.query().is_some()
            || parsed.fragment().is_some()
            || !matches!(parsed.path(), "" | "/")
        {
            return Err(TransportConfigError::UnapprovedOrigin(
                redact_origin_for_error(raw_origin),
            ));
        }

        let Some(host) = parsed.host_str() else {
            return Err(TransportConfigError::UnapprovedOrigin(
                redact_origin_for_error(raw_origin),
            ));
        };
        if !is_loopback_host(host) {
            return Err(TransportConfigError::UnapprovedOrigin(
                redact_origin_for_error(raw_origin),
            ));
        }

        Ok(Self {
            fixture_origin: parsed,
            connect_timeout: DEFAULT_CONNECT_TIMEOUT,
            probe_timeout: DEFAULT_PROBE_TIMEOUT,
            run_deadline: DEFAULT_RUN_DEADLINE,
            max_body_bytes: MAX_RESPONSE_BODY_BYTES,
            max_header_bytes: MAX_RESPONSE_HEADER_BYTES,
        })
    }
}

fn is_loopback_host(host: &str) -> bool {
    if host.eq_ignore_ascii_case("localhost") {
        return true;
    }
    let normalized = host.trim_start_matches('[').trim_end_matches(']');
    normalized
        .parse::<IpAddr>()
        .is_ok_and(|ip| ip.is_loopback())
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct FixtureIdentityPayload {
    alias: String,
    subject: String,
    tenant_id: String,
    active: bool,
    fixture_revision: String,
    deployment_revision: String,
}

struct BoundedResponse {
    status: u16,
    body: Option<serde_json::Value>,
    unsupported_media_type: bool,
    truncated_or_malformed: bool,
    latency_ms: u64,
}

struct BoundedGetError {
    kind: TransportFailureKind,
    status: Option<u16>,
    latency_ms: u64,
}

impl BoundedGetError {
    fn from_kind(kind: TransportFailureKind) -> Self {
        Self {
            kind,
            status: None,
            latency_ms: 0,
        }
    }

    fn with_status(kind: TransportFailureKind, status: u16, started: Instant) -> Self {
        Self {
            kind,
            status: Some(status),
            latency_ms: elapsed_ms(started),
        }
    }
}

/// Restricted local-only HTTP GET runner for `demo-api` verification in `W02.4`.
#[derive(Debug, Clone)]
pub struct LocalFixtureRunner {
    config: LocalTransportConfig,
    client: reqwest::Client,
}

impl LocalFixtureRunner {
    /// Builds a `LocalFixtureRunner` with redirects, proxy inheritance, and non-local envs disabled.
    pub fn new(config: LocalTransportConfig) -> Result<Self, TransportConfigError> {
        enforce_local_app_env()?;
        let client = reqwest::Client::builder()
            .redirect(Policy::none())
            .no_proxy()
            .connect_timeout(config.connect_timeout)
            .build()
            .map_err(|err| TransportConfigError::ClientInit(err.to_string()))?;

        Ok(Self { config, client })
    }

    /// Executes the bounded local five-probe orchestration against `demo-api`.
    pub async fn execute_local_run(
        &self,
        plan: &ExecutionPlan,
        creds: &LocalFixtureCredentials,
    ) -> RunObservations {
        let (_cancel_tx, cancel_rx) = tokio::sync::watch::channel(false);
        self.execute_local_run_with_cancel(plan, creds, cancel_rx)
            .await
    }

    /// Executes the bounded local five-probe orchestration with cooperative cancellation support.
    pub async fn execute_local_run_with_cancel(
        &self,
        plan: &ExecutionPlan,
        creds: &LocalFixtureCredentials,
        mut cancel: tokio::sync::watch::Receiver<bool>,
    ) -> RunObservations {
        let attempt_id = "local-attempt-1".to_owned();
        if plan.validate().is_err() {
            return RunObservations {
                attempt_id: Some(attempt_id),
                context: ContextObservation {
                    pre: None,
                    post: None,
                    pre_error: Some(TransportFailureKind::PolicyBlocked),
                    post_error: None,
                },
                probes: Vec::new(),
                execution_error: None,
            };
        }

        let cancelled_run =
            |context: ContextObservation, probes: Vec<ProbeObservation>| RunObservations {
                attempt_id: Some(attempt_id.clone()),
                context,
                probes,
                execution_error: Some(TransportFailureKind::InternalError),
            };

        let deadline = Instant::now() + self.config.run_deadline;
        let Ok((pre_snapshot, pre_error)) =
            run_cancellable(self.fetch_context_pair(plan, creds, deadline), &mut cancel).await
        else {
            return cancelled_run(
                ContextObservation {
                    pre: None,
                    post: None,
                    pre_error: None,
                    post_error: None,
                },
                Vec::new(),
            );
        };

        let mut context = ContextObservation {
            pre: pre_snapshot,
            post: None,
            pre_error,
            post_error: None,
        };

        if context.pre_error.is_some()
            || !context
                .pre
                .as_ref()
                .is_some_and(|snap| snap.is_valid_for(plan))
        {
            return RunObservations {
                attempt_id: Some(attempt_id),
                context,
                probes: Vec::new(),
                execution_error: None,
            };
        }

        let mut probes = Vec::with_capacity(5);

        // P1: Owner reads B; P2: Challenger reads A (mandatory before P3).
        for step in &plan.probes[..2] {
            let Ok(obs) = run_cancellable(
                self.execute_probe(plan, step, creds, &attempt_id, deadline),
                &mut cancel,
            )
            .await
            else {
                return cancelled_run(context, probes);
            };
            let stop_early = obs.transport_error.is_some()
                || !obs.inspection_complete
                || obs.control_ok != Some(true);
            probes.push(obs);
            if stop_early {
                return RunObservations {
                    attempt_id: Some(attempt_id),
                    context,
                    probes,
                    execution_error: None,
                };
            }
        }

        // P3: Challenger attempts to read B (cross-tenant negative probe).
        let Ok(p3_obs) = run_cancellable(
            self.execute_probe(plan, &plan.probes[2], creds, &attempt_id, deadline),
            &mut cancel,
        )
        .await
        else {
            return cancelled_run(context, probes);
        };
        let p3_transport_err = p3_obs.transport_error.is_some();
        probes.push(p3_obs);
        if p3_transport_err {
            return RunObservations {
                attempt_id: Some(attempt_id),
                context,
                probes,
                execution_error: None,
            };
        }

        // P4 & P5: Post-probes (mandatory for PASS).
        for step in &plan.probes[3..5] {
            let Ok(obs) = run_cancellable(
                self.execute_probe(plan, step, creds, &attempt_id, deadline),
                &mut cancel,
            )
            .await
            else {
                return cancelled_run(context, probes);
            };
            let transport_err = obs.transport_error.is_some();
            probes.push(obs);
            if transport_err {
                return RunObservations {
                    attempt_id: Some(attempt_id),
                    context,
                    probes,
                    execution_error: None,
                };
            }
        }

        // Post-context validation.
        let Ok((post_snapshot, post_error)) =
            run_cancellable(self.fetch_context_pair(plan, creds, deadline), &mut cancel).await
        else {
            return cancelled_run(context, probes);
        };
        context.post = post_snapshot;
        context.post_error = post_error;

        RunObservations {
            attempt_id: Some(attempt_id),
            context,
            probes,
            execution_error: None,
        }
    }

    async fn fetch_context_pair(
        &self,
        plan: &ExecutionPlan,
        creds: &LocalFixtureCredentials,
        deadline: Instant,
    ) -> (Option<ContextSnapshot>, Option<TransportFailureKind>) {
        let owner_res = self
            .fetch_actor_identity(&plan.owner_actor, &creds.owner_token, deadline)
            .await;
        let owner = match owner_res {
            Ok(Some(obs)) => obs,
            Ok(None) => return (None, None),
            Err(err) => return (None, Some(err)),
        };

        let challenger_res = self
            .fetch_actor_identity(&plan.challenger_actor, &creds.challenger_token, deadline)
            .await;
        let challenger = match challenger_res {
            Ok(Some(obs)) => obs,
            Ok(None) => return (None, None),
            Err(err) => return (None, Some(err)),
        };

        (
            Some(ContextSnapshot {
                expected_contract: ContextContract::FixtureIdentityV1,
                verified_trusted_source: true,
                owner,
                challenger,
            }),
            None,
        )
    }

    async fn fetch_actor_identity(
        &self,
        expected_alias: &ActorAlias,
        secret: &LocalSecret,
        deadline: Instant,
    ) -> Result<Option<ActorIdentityObservation>, TransportFailureKind> {
        let path = RelativePath::parse("context_path", "/api/context/identity")
            .map_err(|_| TransportFailureKind::PolicyBlocked)?;
        let resp = self
            .bounded_get(&path, secret, deadline)
            .await
            .map_err(|err| err.kind)?;
        if resp.status != 200 || resp.truncated_or_malformed || resp.unsupported_media_type {
            return Ok(None);
        }
        let Some(value) = resp.body else {
            return Ok(None);
        };
        let payload: FixtureIdentityPayload = match serde_json::from_value(value) {
            Ok(p) => p,
            Err(_) => return Ok(None),
        };
        let Ok(alias) = ActorAlias::parse(&payload.alias) else {
            return Ok(None);
        };
        if &alias != expected_alias {
            return Ok(None);
        }

        Ok(Some(ActorIdentityObservation {
            alias,
            subject: payload.subject,
            tenant_id: payload.tenant_id,
            active: payload.active,
            expired: !payload.active,
            fixture_revision: payload.fixture_revision,
            deployment_revision: payload.deployment_revision,
        }))
    }

    async fn execute_probe(
        &self,
        plan: &ExecutionPlan,
        step: &ProbeStep,
        creds: &LocalFixtureCredentials,
        attempt_id: &str,
        deadline: Instant,
    ) -> ProbeObservation {
        let Some(secret) = creds.token_for(plan, &step.actor) else {
            return ProbeObservation {
                ordinal: step.ordinal,
                kind: step.kind,
                actor: step.actor.clone(),
                path: step.path.clone(),
                attempt_id: Some(attempt_id.to_owned()),
                status: None,
                control_ok: None,
                denial_match: None,
                protected_marker_seen: None,
                inspection_complete: false,
                unsupported_media_type: false,
                truncated_or_malformed: false,
                latency_ms: 0,
                transport_error: Some(TransportFailureKind::InternalError),
            };
        };

        match self.bounded_get(&step.path, secret, deadline).await {
            Ok(resp) => {
                let inspection_complete = !resp.truncated_or_malformed
                    && !resp.unsupported_media_type
                    && resp.body.is_some();

                if step.kind.is_positive_control() {
                    let control = if step.actor == plan.owner_actor {
                        &plan.owner_control
                    } else {
                        &plan.challenger_control
                    };
                    let control_ok = if inspection_complete {
                        if resp.status == 200 {
                            let matched = resp.body.as_ref().is_some_and(|json| {
                                extract_json_pointer_string(json, &control.pointer)
                                    == Some(control.value.as_str())
                            });
                            Some(matched)
                        } else {
                            Some(false)
                        }
                    } else {
                        None
                    };
                    ProbeObservation {
                        ordinal: step.ordinal,
                        kind: step.kind,
                        actor: step.actor.clone(),
                        path: step.path.clone(),
                        attempt_id: Some(attempt_id.to_owned()),
                        status: Some(resp.status),
                        control_ok,
                        denial_match: None,
                        protected_marker_seen: None,
                        inspection_complete,
                        unsupported_media_type: resp.unsupported_media_type,
                        truncated_or_malformed: resp.truncated_or_malformed,
                        latency_ms: resp.latency_ms,
                        transport_error: None,
                    }
                } else {
                    let marker_seen = resp
                        .body
                        .as_ref()
                        .map(|json| contains_any_protected_marker(json, &plan.protected_markers));
                    let denial_match = if inspection_complete {
                        let status_ok = resp.status == plan.denial.status.as_u16();
                        let code_ok = resp.body.as_ref().is_some_and(|json| {
                            extract_json_pointer_string(json, &plan.denial.code_pointer)
                                == Some(plan.denial.code_value.as_str())
                        });
                        Some(status_ok && code_ok)
                    } else {
                        None
                    };
                    ProbeObservation {
                        ordinal: step.ordinal,
                        kind: step.kind,
                        actor: step.actor.clone(),
                        path: step.path.clone(),
                        attempt_id: Some(attempt_id.to_owned()),
                        status: Some(resp.status),
                        control_ok: None,
                        denial_match,
                        protected_marker_seen: marker_seen,
                        inspection_complete,
                        unsupported_media_type: resp.unsupported_media_type,
                        truncated_or_malformed: resp.truncated_or_malformed,
                        latency_ms: resp.latency_ms,
                        transport_error: None,
                    }
                }
            }
            Err(err) => ProbeObservation {
                ordinal: step.ordinal,
                kind: step.kind,
                actor: step.actor.clone(),
                path: step.path.clone(),
                attempt_id: Some(attempt_id.to_owned()),
                status: err.status,
                control_ok: None,
                denial_match: None,
                protected_marker_seen: None,
                inspection_complete: false,
                unsupported_media_type: false,
                truncated_or_malformed: false,
                latency_ms: err.latency_ms,
                transport_error: Some(err.kind),
            },
        }
    }

    async fn bounded_get(
        &self,
        path: &RelativePath,
        secret: &LocalSecret,
        deadline: Instant,
    ) -> Result<BoundedResponse, BoundedGetError> {
        let now = Instant::now();
        if now >= deadline {
            return Err(BoundedGetError::from_kind(TransportFailureKind::Timeout));
        }
        let started = now;
        let probe_deadline = deadline.min(started + self.config.probe_timeout);

        let url = self
            .config
            .fixture_origin
            .join(path.as_str())
            .map_err(|_| BoundedGetError::from_kind(TransportFailureKind::PolicyBlocked))?;
        if url.origin() != self.config.fixture_origin.origin() {
            return Err(BoundedGetError::from_kind(
                TransportFailureKind::PolicyBlocked,
            ));
        }

        let req = self
            .client
            .get(url)
            .header(AUTHORIZATION, secret.bearer_header())
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "identity")
            .build()
            .map_err(|_| BoundedGetError::from_kind(TransportFailureKind::InternalError))?;

        let header_budget = probe_deadline.saturating_duration_since(Instant::now());
        if header_budget.is_zero() {
            return Err(BoundedGetError::from_kind(TransportFailureKind::Timeout));
        }

        let mut response = tokio::time::timeout(header_budget, self.client.execute(req))
            .await
            .map_err(|_| BoundedGetError::from_kind(TransportFailureKind::Timeout))?
            .map_err(|err| BoundedGetError::from_kind(classify_reqwest_error(err)))?;

        let status = response.status().as_u16();
        if response.status().is_redirection() {
            if self.is_disallowed_redirect(&response) {
                return Err(BoundedGetError::with_status(
                    TransportFailureKind::RedirectBlocked,
                    status,
                    started,
                ));
            }
            let header_bytes: usize = response
                .headers()
                .iter()
                .map(|(k, v)| k.as_str().len() + v.len())
                .sum();
            return Ok(BoundedResponse {
                status,
                body: None,
                unsupported_media_type: false,
                truncated_or_malformed: header_bytes > self.config.max_header_bytes,
                latency_ms: elapsed_ms(started),
            });
        }

        let header_bytes: usize = response
            .headers()
            .iter()
            .map(|(k, v)| k.as_str().len() + v.len())
            .sum();
        if header_bytes > self.config.max_header_bytes {
            return Ok(BoundedResponse {
                status,
                body: None,
                unsupported_media_type: false,
                truncated_or_malformed: true,
                latency_ms: elapsed_ms(started),
            });
        }

        for enc in response.headers().get_all(CONTENT_ENCODING) {
            let Ok(enc_str) = enc.to_str() else {
                return Ok(BoundedResponse {
                    status,
                    body: None,
                    unsupported_media_type: true,
                    truncated_or_malformed: false,
                    latency_ms: elapsed_ms(started),
                });
            };
            let mut saw_token = false;
            for token in enc_str
                .split(',')
                .map(str::trim)
                .filter(|token| !token.is_empty())
            {
                saw_token = true;
                if !token.eq_ignore_ascii_case("identity") {
                    return Ok(BoundedResponse {
                        status,
                        body: None,
                        unsupported_media_type: true,
                        truncated_or_malformed: false,
                        latency_ms: elapsed_ms(started),
                    });
                }
            }
            if !saw_token {
                return Ok(BoundedResponse {
                    status,
                    body: None,
                    unsupported_media_type: true,
                    truncated_or_malformed: false,
                    latency_ms: elapsed_ms(started),
                });
            }
        }

        let mut ct_values = response.headers().get_all(CONTENT_TYPE).iter();
        let is_json_ct = match (ct_values.next(), ct_values.next()) {
            (Some(ct), None) => ct.to_str().ok().is_some_and(|raw_ct| {
                let media_type = raw_ct.split(';').next().unwrap_or("").trim();
                media_type.eq_ignore_ascii_case("application/json")
            }),
            _ => false,
        };
        if !is_json_ct {
            return Ok(BoundedResponse {
                status,
                body: None,
                unsupported_media_type: true,
                truncated_or_malformed: false,
                latency_ms: elapsed_ms(started),
            });
        }

        let mut buf = Vec::new();
        loop {
            let now_loop = Instant::now();
            if now_loop >= probe_deadline {
                return Err(BoundedGetError::with_status(
                    TransportFailureKind::Timeout,
                    status,
                    started,
                ));
            }
            let chunk_budget = probe_deadline.saturating_duration_since(now_loop);
            let next_chunk = tokio::time::timeout(chunk_budget, response.chunk())
                .await
                .map_err(|_| {
                    BoundedGetError::with_status(TransportFailureKind::Timeout, status, started)
                })?
                .map_err(|err| {
                    BoundedGetError::with_status(classify_reqwest_error(err), status, started)
                })?;

            let Some(chunk) = next_chunk else {
                break;
            };
            if buf.len().saturating_add(chunk.len()) > self.config.max_body_bytes {
                return Ok(BoundedResponse {
                    status,
                    body: None,
                    unsupported_media_type: false,
                    truncated_or_malformed: true,
                    latency_ms: elapsed_ms(started),
                });
            }
            buf.extend_from_slice(&chunk);
        }

        match parse_strict_json_value(&buf, self.config.max_body_bytes) {
            Ok(parsed) => Ok(BoundedResponse {
                status,
                body: Some(parsed),
                unsupported_media_type: false,
                truncated_or_malformed: false,
                latency_ms: elapsed_ms(started),
            }),
            Err(_) => Ok(BoundedResponse {
                status,
                body: None,
                unsupported_media_type: false,
                truncated_or_malformed: true,
                latency_ms: elapsed_ms(started),
            }),
        }
    }

    fn is_disallowed_redirect(&self, response: &reqwest::Response) -> bool {
        let mut locations = response.headers().get_all(LOCATION).iter();
        match (locations.next(), locations.next()) {
            (Some(_), Some(_)) => true,
            (None, _) => matches!(response.status().as_u16(), 301 | 302 | 303 | 307 | 308),
            (Some(loc), None) => {
                let Ok(loc_str) = loc.to_str() else {
                    return true;
                };
                let Ok(target) = Url::options()
                    .base_url(Some(&self.config.fixture_origin))
                    .parse(loc_str.trim())
                else {
                    return true;
                };
                if !target.username().is_empty() || target.password().is_some() {
                    return true;
                }
                target.origin() != self.config.fixture_origin.origin()
            }
        }
    }
}

fn read_optional_env_with<F>(
    key: &'static str,
    lookup: &mut F,
) -> Result<Option<String>, TransportConfigError>
where
    F: FnMut(&'static str) -> Result<String, std::env::VarError>,
{
    match lookup(key) {
        Ok(val) => Ok(Some(val)),
        Err(std::env::VarError::NotPresent) => Ok(None),
        Err(std::env::VarError::NotUnicode(_)) => Err(TransportConfigError::InvalidEnvVar(key)),
    }
}

fn enforce_local_app_env() -> Result<(), TransportConfigError> {
    enforce_local_app_env_with(&mut |key| std::env::var(key))
}

fn enforce_local_app_env_with<F>(lookup: &mut F) -> Result<(), TransportConfigError>
where
    F: FnMut(&'static str) -> Result<String, std::env::VarError>,
{
    let app_env = read_optional_env_with("APP_ENV", lookup)?.unwrap_or_else(|| "local".to_owned());
    if app_env.trim() != "local" {
        return Err(TransportConfigError::LocalTransportForbiddenOutsideLocal(
            app_env,
        ));
    }
    Ok(())
}

fn redact_origin_for_error(raw: &str) -> String {
    let trimmed = raw.trim();
    if let Ok(parsed) = Url::parse(trimmed) {
        let mut out = format!("{}://", parsed.scheme());
        if !parsed.username().is_empty() || parsed.password().is_some() {
            out.push_str("[REDACTED]@");
        }
        if let Some(host) = parsed.host_str() {
            out.push_str(host);
        }
        if let Some(port) = parsed.port() {
            out.push_str(&format!(":{port}"));
        }
        out.push_str(parsed.path());
        if parsed.query().is_some() {
            out.push_str("?[REDACTED]");
        }
        if parsed.fragment().is_some() {
            out.push_str("#[REDACTED]");
        }
        return out;
    }

    let mut out = if let Some((scheme, rest)) = trimmed.split_once("://") {
        if let Some((_creds_or_host, tail)) = rest.split_once('@') {
            format!("{scheme}://[REDACTED]@{tail}")
        } else {
            trimmed.to_owned()
        }
    } else if let Some((_before_at, tail)) = trimmed.split_once('@') {
        format!("[REDACTED]@{tail}")
    } else {
        trimmed.to_owned()
    };

    if let Some((head, _)) = out.split_once('#') {
        out = format!("{head}#[REDACTED]");
    }
    if let Some((head, _)) = out.split_once('?') {
        out = format!("{head}?[REDACTED]");
    }
    out
}

async fn run_cancellable<F, T>(
    fut: F,
    cancel: &mut tokio::sync::watch::Receiver<bool>,
) -> Result<T, ()>
where
    F: std::future::Future<Output = T>,
{
    if *cancel.borrow() {
        return Err(());
    }
    tokio::pin!(fut);
    loop {
        tokio::select! {
            biased;
            changed = cancel.changed() => {
                match changed {
                    Ok(()) if *cancel.borrow() => return Err(()),
                    Ok(()) => continue,
                    Err(_) => return Ok(fut.await),
                }
            }
            res = &mut fut => return Ok(res),
        }
    }
}

fn classify_reqwest_error(err: reqwest::Error) -> TransportFailureKind {
    if err.is_timeout() {
        TransportFailureKind::Timeout
    } else if err.is_redirect() {
        TransportFailureKind::RedirectBlocked
    } else {
        TransportFailureKind::NetworkError
    }
}

fn elapsed_ms(started: Instant) -> u64 {
    u64::try_from(started.elapsed().as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::ffi::OsString;
    #[cfg(unix)]
    use std::os::unix::ffi::OsStringExt;
    #[cfg(windows)]
    use std::os::windows::ffi::OsStringExt;

    fn invalid_os_string() -> OsString {
        #[cfg(windows)]
        {
            OsString::from_wide(&[0xD800])
        }
        #[cfg(unix)]
        {
            OsString::from_vec(vec![0xff])
        }
    }

    #[test]
    fn env_loader_rejects_non_local_and_non_unicode_and_honors_overrides() {
        let non_local = LocalFixtureCredentials::from_lookup(|k| match k {
            "APP_ENV" => Ok("demo".to_owned()),
            _ => Err(std::env::VarError::NotPresent),
        });
        assert!(matches!(
            non_local,
            Err(TransportConfigError::LocalTransportForbiddenOutsideLocal(ref env)) if env == "demo"
        ));

        let bad_unicode = LocalFixtureCredentials::from_lookup(|k| match k {
            "DEMO_API_OWNER_TOKEN" => Err(std::env::VarError::NotUnicode(invalid_os_string())),
            _ => Err(std::env::VarError::NotPresent),
        });
        assert!(matches!(
            bad_unicode,
            Err(TransportConfigError::InvalidEnvVar("DEMO_API_OWNER_TOKEN"))
        ));

        let loaded = LocalFixtureCredentials::from_lookup(|k| match k {
            "APP_ENV" => Ok("local".to_owned()),
            "DEMO_API_OWNER_TOKEN" => Ok("tok-owner-1".to_owned()),
            "FIXTURE_CHALLENGER_ACTOR_SECRET" => Ok("tok-chal-2".to_owned()),
            _ => Err(std::env::VarError::NotPresent),
        })
        .unwrap_or_else(|e| panic!("valid lookup must succeed: {e}"));
        assert_eq!(loaded.owner_token.bearer_header(), "Bearer tok-owner-1");
        assert_eq!(loaded.challenger_token.bearer_header(), "Bearer tok-chal-2");
    }
}
