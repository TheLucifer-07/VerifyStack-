use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use reqwest::header::{
    HeaderMap, HeaderValue, ACCEPT, ACCEPT_ENCODING, AUTHORIZATION, LOCATION, USER_AGENT,
};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::tls::{Certificate, Version as TlsVersion};
use reqwest::{Client, Method, Response};
use serde::Deserialize;
use url::Url;
use vs_core::{
    parse_strict_json_value, ActorAlias, ActorIdentityObservation, ContextObservation,
    ContextSnapshot, ExecutionPlan, ProbeKind, ProbeObservation, ProbeStep, RelativePath,
    RunObservations, TransportFailureKind,
};

use crate::cancellation::CancellationToken;
use crate::deadline::RunDeadline;
use crate::error::{LocalSecret, PolicyViolation, TransportError};
use crate::inspector::{
    estimate_header_bytes, incomplete_truncated, incomplete_unsupported_media,
    inspect_denial_and_markers_body, inspect_positive_control_body, inspect_response_headers,
    is_supported_content_encoding, parse_strict_content_length, HeaderInspectionOutcome,
    InspectedResponse,
};
use crate::limits::{ExecutionLimits, MAX_RESPONSE_BODY_BYTES};
use crate::observation::{
    build_inspected_probe_observation, failed_run_observations,
    unexecuted_or_failed_probe_observation,
};
use crate::policy::{AppEnvironment, TransportPolicy};
use crate::resolver::{
    DnsAuditRecord, DnsLookup, PolicyDnsError, PolicyValidatingResolver, SystemDnsLookup,
};
use crate::target::{ApprovedRequestTarget, ApprovedTarget, TargetOrigin};

/// Strict HTTP method domain for W03 verification probes: HTTP `GET` only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProbeMethod {
    /// HTTP `GET`.
    Get,
}

impl ProbeMethod {
    /// Validates a caller-supplied HTTP method string, rejecting every non-`GET` verb.
    pub fn parse(raw: &str) -> Result<Self, TransportError> {
        if raw.eq_ignore_ascii_case("GET") {
            Ok(Self::Get)
        } else {
            Err(TransportError::UnsupportedMethod)
        }
    }

    /// Converts strictly to `reqwest::Method::GET`.
    pub fn to_reqwest(self) -> Method {
        match self {
            Self::Get => Method::GET,
        }
    }
}

/// Server TLS certificate trust policy.
#[derive(Debug, Clone, Default)]
pub enum TlsTrustConfig {
    /// Standard production `rustls` WebPKI verification (certificate chain + hostname + SNI).
    #[default]
    StandardWebPki,
    /// Dedicated test-only isolated trust anchor set using `tls_certs_only` (never disables
    /// certificate or hostname verification, never accepts untrusted or invalid certs).
    CustomTestRoots(Vec<Certificate>),
}

/// Expected trusted subject and tenant bindings enforced before executing probes.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExpectedIdentityPair {
    pub owner_subject: String,
    pub owner_tenant: String,
    pub challenger_subject: String,
    pub challenger_tenant: String,
}

impl ExpectedIdentityPair {
    /// Returns `true` when an observed `ContextSnapshot` matches both trusted actors' subjects and tenants.
    pub fn matches_snapshot(&self, snap: &vs_core::ContextSnapshot) -> bool {
        snap.verified_trusted_source
            && snap.owner.subject == self.owner_subject
            && snap.owner.tenant_id == self.owner_tenant
            && snap.challenger.subject == self.challenger_subject
            && snap.challenger.tenant_id == self.challenger_tenant
    }
}

/// Pair of actor bearer secrets bound strictly to an approved origin.
#[derive(Debug, Clone)]
pub struct ActorCredentials {
    /// Bearer token for `owner_actor`.
    pub owner_token: LocalSecret,
    /// Bearer token for `challenger_actor`.
    pub challenger_token: LocalSecret,
}

impl ActorCredentials {
    /// Resolves the exact bearer credential belonging to `actor` without cross-actor mixing.
    pub fn credential_for<'a>(
        &'a self,
        actor: &ActorAlias,
        owner_actor: &ActorAlias,
        challenger_actor: &ActorAlias,
    ) -> Result<&'a LocalSecret, PolicyViolation> {
        if actor == owner_actor {
            Ok(&self.owner_token)
        } else if actor == challenger_actor {
            Ok(&self.challenger_token)
        } else {
            Err(PolicyViolation::InvalidEnvironmentConfiguration(
                "probe actor did not match rule owner or challenger",
            ))
        }
    }
}

/// Configuration constructing the centralized W03 `ProbeTransport`.
#[derive(Debug, Clone)]
pub struct ProbeTransportConfig {
    /// Authoritative target, origin, allowlist, and destination policy.
    pub policy: TransportPolicy,
    /// Current runtime environment (`APP_ENV`).
    pub app_env: AppEnvironment,
    /// Bounded timeout and byte caps.
    pub limits: ExecutionLimits,
    /// Custom or system DNS lookup backend validated at connection time.
    pub dns_lookup: Arc<dyn DnsLookup>,
    /// Pin the validated DNS answer across probes within one run to prevent rebinding.
    pub pin_dns_across_run: bool,
    /// Server TLS trust roots (`StandardWebPki` or explicit test-only CA certificates).
    pub tls_trust: TlsTrustConfig,
}

impl ProbeTransportConfig {
    /// Constructs a production-safe configuration using `SystemDnsLookup` and `StandardWebPki`.
    pub fn new(policy: TransportPolicy, app_env: AppEnvironment) -> Self {
        Self {
            policy,
            app_env,
            limits: ExecutionLimits::default(),
            dns_lookup: Arc::new(SystemDnsLookup),
            pin_dns_across_run: true,
            tls_trust: TlsTrustConfig::StandardWebPki,
        }
    }
}

/// Counters tracking exact listener requests, blocked attempts, and consumed bytes.
#[derive(Debug, Default)]
struct AtomicMetrics {
    requests_attempted: AtomicU64,
    requests_blocked: AtomicU64,
    redirects_detected: AtomicU64,
    bytes_consumed: AtomicU64,
}

/// Immutable snapshot of transport counters for observability and security tests.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct TransportMetrics {
    /// Number of HTTP requests actually dispatched over the wire.
    pub requests_attempted: u64,
    /// Number of operations stopped by policy or destination validation before/after dial.
    pub requests_blocked: u64,
    /// Number of unexpected `3xx` responses detected without following.
    pub redirects_detected: u64,
    /// Total response body bytes consumed across requests.
    pub bytes_consumed: u64,
}

/// Raw outcome of a single bounded GET request preserving HTTP `status` on mid-stream truncation/timeout.
#[derive(Debug)]
struct BoundedHttpResponse {
    status: u16,
    same_origin_redirect: bool,
    body: Result<Vec<u8>, TransportError>,
}

/// Single centralized W03 HTTP/TLS verification transport built strictly over Reqwest + rustls + Tokio.
#[derive(Debug, Clone)]
pub struct ProbeTransport {
    client: Client,
    policy: TransportPolicy,
    app_env: AppEnvironment,
    limits: ExecutionLimits,
    resolver: PolicyValidatingResolver,
    metrics: Arc<AtomicMetrics>,
}

impl ProbeTransport {
    /// Constructs a hardened centralized HTTP transport enforcing all policy, TLS, redirect,
    /// proxy, retry, cookie, compression, and DNS-pinning invariants.
    pub fn new(config: ProbeTransportConfig) -> Result<Self, TransportError> {
        if !config.limits.is_valid() {
            return Err(TransportError::InvalidLimits);
        }

        config.policy.validate_runtime_gate(config.app_env)?;

        // Re-verify the origin explicitly under the active profile (no accidental localhost bypass).
        let canonical = TargetOrigin::parse_for_profile(
            config.policy.approved_target().origin().as_str(),
            config.policy.profile(),
        )?;
        config.policy.check_origin(&canonical)?;

        let resolver = PolicyValidatingResolver::new(
            config.policy.destination_policy().clone(),
            Arc::clone(&config.dns_lookup),
            config.pin_dns_across_run,
        );

        let mut builder = Client::builder()
            .redirect(RedirectPolicy::none())
            .no_proxy()
            .retry(reqwest::retry::never())
            .pool_max_idle_per_host(0)
            .no_gzip()
            .no_brotli()
            .no_deflate()
            .no_zstd()
            .referer(false)
            .tls_sni(true)
            .min_tls_version(TlsVersion::TLS_1_2)
            .https_only(config.policy.profile().is_hosted())
            .http1_max_headers(config.limits.max_header_count)
            .http2_max_header_list_size(
                u32::try_from(config.limits.max_header_bytes).unwrap_or(u32::MAX),
            )
            .connect_timeout(config.limits.connect_timeout)
            .dns_resolver(Arc::new(resolver.clone()));

        match &config.tls_trust {
            TlsTrustConfig::StandardWebPki => {}
            TlsTrustConfig::CustomTestRoots(certs) => {
                if certs.is_empty() {
                    return Err(TransportError::TlsConfiguration(
                        "custom test trust roots cannot be empty",
                    ));
                }
                builder = builder.tls_certs_only(certs.clone());
            }
        }

        let client = builder.build().map_err(|_| TransportError::ClientBuild)?;

        Ok(Self {
            client,
            policy: config.policy,
            app_env: config.app_env,
            limits: config.limits,
            resolver,
            metrics: Arc::new(AtomicMetrics::default()),
        })
    }

    /// Returns the validated target policy bound to this transport instance.
    pub fn policy(&self) -> &TransportPolicy {
        &self.policy
    }

    /// Returns the execution limits enforced by this transport.
    pub fn limits(&self) -> ExecutionLimits {
        self.limits
    }

    /// Returns sanitized connection-time DNS resolution records.
    pub fn dns_audit_log(&self) -> Vec<DnsAuditRecord> {
        self.resolver.audit_log()
    }

    /// Returns sanitized transport metric counters.
    pub fn metrics_snapshot(&self) -> TransportMetrics {
        TransportMetrics {
            requests_attempted: self.metrics.requests_attempted.load(Ordering::Relaxed),
            requests_blocked: self.metrics.requests_blocked.load(Ordering::Relaxed),
            redirects_detected: self.metrics.redirects_detected.load(Ordering::Relaxed),
            bytes_consumed: self.metrics.bytes_consumed.load(Ordering::Relaxed),
        }
    }

    /// Executes a raw GET request against an `ApprovedRequestTarget` (must match `self.policy`).
    /// Primarily exposed cleanly for unit/TLS/network-policy tests as well as the full probe runner.
    pub async fn execute_approved_get(
        &self,
        request_target: &ApprovedRequestTarget,
        method: ProbeMethod,
        credential: Option<&LocalSecret>,
        deadline: &RunDeadline,
        cancel: &CancellationToken,
    ) -> Result<(u16, HeaderMap, Vec<u8>), (Option<u16>, TransportError)> {
        let (resp, probe_deadline) = self
            .send_and_validate(request_target, method, credential, deadline, cancel)
            .await?;
        let status = resp.status().as_u16();
        let headers = resp.headers().clone();
        let outcome = self
            .validate_response_head(status, &headers)
            .map_err(|err| (Some(status), err))?;
        let declared_len = match outcome {
            HeadAction::ReturnEmptySameOriginRedirect => return Ok((status, headers, Vec::new())),
            HeadAction::StreamBody { declared_len } => declared_len,
        };
        let body = self
            .bounded_stream_body(resp, declared_len, probe_deadline, deadline, cancel)
            .await
            .map_err(|err| (Some(status), err))?;

        Ok((status, headers, body))
    }

    async fn execute_probe_raw(
        &self,
        request_target: &ApprovedRequestTarget,
        credential: Option<&LocalSecret>,
        deadline: &RunDeadline,
        cancel: &CancellationToken,
    ) -> Result<BoundedHttpResponse, (Option<u16>, TransportError)> {
        let (resp, probe_deadline) = self
            .send_and_validate(
                request_target,
                ProbeMethod::Get,
                credential,
                deadline,
                cancel,
            )
            .await?;
        let status = resp.status().as_u16();
        let headers = resp.headers();
        let declared_len = match self.validate_response_head(status, headers) {
            Ok(HeadAction::ReturnEmptySameOriginRedirect) => {
                return Ok(BoundedHttpResponse {
                    status,
                    same_origin_redirect: true,
                    body: Ok(Vec::new()),
                });
            }
            Ok(HeadAction::StreamBody { declared_len }) => declared_len,
            Err(TransportError::Policy(PolicyViolation::RedirectPolicyViolation)) => {
                return Err((
                    Some(status),
                    TransportError::Policy(PolicyViolation::RedirectPolicyViolation),
                ));
            }
            Err(err) => {
                return Ok(BoundedHttpResponse {
                    status,
                    same_origin_redirect: false,
                    body: Err(err),
                });
            }
        };

        let body = self
            .bounded_stream_body(resp, declared_len, probe_deadline, deadline, cancel)
            .await;

        Ok(BoundedHttpResponse {
            status,
            same_origin_redirect: false,
            body,
        })
    }

    async fn send_and_validate(
        &self,
        request_target: &ApprovedRequestTarget,
        method: ProbeMethod,
        credential: Option<&LocalSecret>,
        deadline: &RunDeadline,
        cancel: &CancellationToken,
    ) -> Result<(Response, tokio::time::Instant), (Option<u16>, TransportError)> {
        if let Err(err) = self.policy.check_origin(request_target.origin()) {
            self.metrics
                .requests_blocked
                .fetch_add(1, Ordering::Relaxed);
            return Err((None, TransportError::Policy(err)));
        }
        if let Err(err) = self.policy.validate_runtime_gate(self.app_env) {
            self.metrics
                .requests_blocked
                .fetch_add(1, Ordering::Relaxed);
            return Err((None, TransportError::Policy(err)));
        }
        if cancel.is_cancelled() {
            return Err((None, TransportError::Cancelled));
        }
        let Some(probe_deadline) = deadline.operation_deadline(self.limits.probe_timeout) else {
            return Err((None, TransportError::ExecutionDeadlineExceeded));
        };

        if let Ok(ip) = request_target.origin().host().parse::<std::net::IpAddr>() {
            if let Err(violation) = self.policy.destination_policy().validate_ip(ip) {
                self.metrics
                    .requests_blocked
                    .fetch_add(1, Ordering::Relaxed);
                return Err((None, TransportError::Policy(violation)));
            }
        }

        let mut req_builder = self
            .client
            .request(method.to_reqwest(), request_target.as_url().clone())
            .header(USER_AGENT, "VerifyStack/0.0.0")
            .header(ACCEPT, "application/json")
            .header(ACCEPT_ENCODING, "identity");

        if let Some(secret) = credential {
            if !self
                .policy
                .approved_target()
                .origin()
                .matches_url_origin(request_target.as_url())
            {
                self.metrics
                    .requests_blocked
                    .fetch_add(1, Ordering::Relaxed);
                return Err((
                    None,
                    TransportError::Policy(PolicyViolation::UnapprovedOrigin),
                ));
            }
            let auth_value =
                HeaderValue::from_str(&format!("Bearer {}", secret.expose_for_origin_auth()))
                    .map_err(|_| (None, TransportError::EmptyCredential))?;
            req_builder = req_builder.header(AUTHORIZATION, auth_value);
        }

        self.metrics
            .requests_attempted
            .fetch_add(1, Ordering::Relaxed);

        let response = match cancel
            .run_cancellable(tokio::time::timeout_at(probe_deadline, req_builder.send()))
            .await
        {
            Ok(Ok(Ok(resp))) => resp,
            Ok(Ok(Err(req_err))) => return Err((None, classify_reqwest_error(&req_err))),
            Ok(Err(_elapsed)) => {
                return Err((
                    None,
                    if deadline.is_expired() {
                        TransportError::ExecutionDeadlineExceeded
                    } else {
                        TransportError::Timeout
                    },
                ));
            }
            Err(cancel_err) => return Err((None, cancel_err)),
        };

        if let Some(remote) = response.remote_addr() {
            if let Err(violation) = self
                .policy
                .destination_policy()
                .validate_socket_addr(remote)
            {
                self.metrics
                    .requests_blocked
                    .fetch_add(1, Ordering::Relaxed);
                return Err((None, TransportError::Policy(violation)));
            }
        }

        Ok((response, probe_deadline))
    }

    fn validate_response_head(
        &self,
        status: u16,
        headers: &HeaderMap,
    ) -> Result<HeadAction, TransportError> {
        // Redirect statuses only (304 Not Modified is non-redirect and has no Location header).
        if matches!(status, 300 | 301 | 302 | 303 | 307 | 308) {
            self.metrics
                .redirects_detected
                .fetch_add(1, Ordering::Relaxed);
            if is_disallowed_redirect(headers, self.policy.approved_target().origin()) {
                return Err(TransportError::Policy(
                    PolicyViolation::RedirectPolicyViolation,
                ));
            }
            if headers.len() > self.limits.max_header_count
                || estimate_header_bytes(headers) > self.limits.max_header_bytes
            {
                return Err(TransportError::HeaderBudgetExceeded);
            }
            if !is_supported_content_encoding(headers) {
                return Err(TransportError::UnsupportedContentEncoding);
            }
            return Ok(HeadAction::ReturnEmptySameOriginRedirect);
        }

        match inspect_response_headers(
            headers,
            self.limits.max_header_count,
            self.limits.max_header_bytes,
            self.limits.max_body_bytes,
        ) {
            HeaderInspectionOutcome::HeaderBudgetExceeded => {
                Err(TransportError::HeaderBudgetExceeded)
            }
            HeaderInspectionOutcome::UnsupportedContentEncoding => {
                Err(TransportError::UnsupportedContentEncoding)
            }
            HeaderInspectionOutcome::UnsupportedMediaType => {
                Err(TransportError::UnsupportedMediaType)
            }
            HeaderInspectionOutcome::SupportedJson {
                declared_content_length,
            } => Ok(HeadAction::StreamBody {
                declared_len: declared_content_length,
            }),
        }
    }

    async fn bounded_stream_body(
        &self,
        mut response: Response,
        declared_content_length: Option<u64>,
        probe_deadline: tokio::time::Instant,
        deadline: &RunDeadline,
        cancel: &CancellationToken,
    ) -> Result<Vec<u8>, TransportError> {
        let initial_cap = parse_strict_content_length(response.headers())
            .and_then(|n| usize::try_from(n).ok())
            .unwrap_or(0)
            .min(self.limits.max_body_bytes);
        let mut buf = Vec::with_capacity(initial_cap);

        loop {
            if cancel.is_cancelled() {
                return Err(TransportError::Cancelled);
            }
            if deadline.is_expired() {
                return Err(TransportError::ExecutionDeadlineExceeded);
            }
            let next = cancel
                .run_cancellable(tokio::time::timeout_at(probe_deadline, response.chunk()))
                .await?;
            match next {
                Ok(Ok(Some(chunk))) => {
                    let next_len = buf
                        .len()
                        .checked_add(chunk.len())
                        .ok_or(TransportError::BodySizeExceeded)?;
                    if next_len > self.limits.max_body_bytes {
                        return Err(TransportError::BodySizeExceeded);
                    }
                    self.metrics
                        .bytes_consumed
                        .fetch_add(chunk.len() as u64, Ordering::Relaxed);
                    buf.extend_from_slice(&chunk);
                }
                Ok(Ok(None)) => {
                    if let Some(expected) = declared_content_length {
                        if buf.len() as u64 != expected {
                            return Err(TransportError::TruncatedResponse);
                        }
                    }
                    return Ok(buf);
                }
                Ok(Err(chunk_err)) => return Err(classify_reqwest_error(&chunk_err)),
                Err(_elapsed) => {
                    return Err(if deadline.is_expired() {
                        TransportError::ExecutionDeadlineExceeded
                    } else {
                        TransportError::Timeout
                    });
                }
            }
        }
    }

    /// Executes the authoritative five-probe verification lifecycle (`P1..P5`) + pre/post context
    /// under a single monotonic `RunDeadline` and cooperative `CancellationToken`.
    ///
    /// Guarantees:
    /// - Validated `ExecutionPlan` and active `ApprovedTarget` required before any network call.
    /// - `P3` cannot execute unless pre-context AND `P1`/`P2` positive controls succeeded.
    /// - `P4`/`P5` and post-context preserve earlier confirmed `P3` violations across errors.
    /// - Raw credentials and raw response bodies never escape into `RunObservations`.
    pub async fn execute_verified_run(
        &self,
        approved_target: &ApprovedTarget,
        plan: &ExecutionPlan,
        creds: &ActorCredentials,
        identity_context_path: &RelativePath,
        cancel: &CancellationToken,
    ) -> RunObservations {
        self.execute_verified_run_bound(
            approved_target,
            plan,
            creds,
            identity_context_path,
            None,
            "w03-run-0001",
            cancel,
        )
        .await
    }

    /// Executes the verified five-probe protocol while strictly verifying context responses against
    /// trusted actor identity bindings (`ExpectedIdentityPair`) and an explicit attempt ID.
    #[allow(clippy::too_many_arguments)]
    pub async fn execute_verified_run_bound(
        &self,
        approved_target: &ApprovedTarget,
        plan: &ExecutionPlan,
        creds: &ActorCredentials,
        identity_context_path: &RelativePath,
        expected_identities: Option<&ExpectedIdentityPair>,
        attempt_id: &str,
        cancel: &CancellationToken,
    ) -> RunObservations {
        let attempt_id = attempt_id.to_owned();

        if self.policy.validate_runtime_gate(self.app_env).is_err()
            || self.policy.check_origin(approved_target.origin()).is_err()
            || plan.validate().is_err()
        {
            return failed_run_observations(&attempt_id, TransportFailureKind::PolicyBlocked);
        }

        if approved_target.approval_id() != self.policy.approved_target().approval_id()
            || approved_target.version() != self.policy.approved_target().version()
        {
            return failed_run_observations(&attempt_id, TransportFailureKind::PolicyBlocked);
        }

        if cancel.is_cancelled() {
            return failed_run_observations(&attempt_id, TransportFailureKind::Timeout);
        }

        let deadline = RunDeadline::start(self.limits.run_deadline);
        let run_ctx = RunExecutionContext {
            approved_target,
            plan,
            creds,
            attempt_id: &attempt_id,
            deadline: &deadline,
            cancel,
        };

        let mut context = ContextObservation {
            pre: None,
            post: None,
            pre_error: None,
            post_error: None,
        };

        let pre_valid = match self
            .fetch_context_snapshot(&run_ctx, identity_context_path)
            .await
        {
            Ok(Some(snapshot)) => {
                let id_matches =
                    expected_identities.is_none_or(|exp| exp.matches_snapshot(&snapshot));
                let valid = id_matches && snapshot.is_valid_for(plan);
                if id_matches {
                    context.pre = Some(snapshot);
                }
                valid
            }
            Ok(None) => false,
            Err(kind) => {
                context.pre_error = Some(kind);
                return RunObservations {
                    attempt_id: Some(attempt_id),
                    context,
                    probes: Vec::new(),
                    execution_error: Some(kind),
                };
            }
        };

        if !pre_valid {
            return RunObservations {
                attempt_id: Some(attempt_id),
                context,
                probes: Vec::new(),
                execution_error: None,
            };
        }

        let mut probes = Vec::with_capacity(plan.probes.len());
        for step in &plan.probes {
            if step.kind == ProbeKind::NegativeCrossTenant {
                let pre_ok = context.pre.as_ref().is_some_and(|c| c.is_valid_for(plan));
                let p1_ok = probes.first().is_some_and(|p: &ProbeObservation| {
                    p.kind == ProbeKind::PositiveOwnerControl
                        && p.control_ok == Some(true)
                        && p.inspection_complete
                });
                let p2_ok = probes.get(1).is_some_and(|p: &ProbeObservation| {
                    p.kind == ProbeKind::PositiveChallengerControl
                        && p.control_ok == Some(true)
                        && p.inspection_complete
                });
                if !(pre_ok && p1_ok && p2_ok) {
                    return RunObservations {
                        attempt_id: Some(attempt_id),
                        context,
                        probes,
                        execution_error: None,
                    };
                }
            }

            if cancel.is_cancelled() || deadline.is_expired() {
                return RunObservations {
                    attempt_id: Some(attempt_id),
                    context,
                    probes,
                    execution_error: Some(if cancel.is_cancelled() {
                        TransportFailureKind::NetworkError
                    } else {
                        TransportFailureKind::Timeout
                    }),
                };
            }

            let obs = self.execute_planned_step(&run_ctx, step).await;
            let step_err = obs.transport_error;
            let mandatory_failed = step.mandatory_before_negative
                && !(obs.control_ok == Some(true) && obs.inspection_complete);
            probes.push(obs);

            if let Some(err) = step_err {
                return RunObservations {
                    attempt_id: Some(attempt_id),
                    context,
                    probes,
                    execution_error: Some(err),
                };
            }
            if mandatory_failed {
                return RunObservations {
                    attempt_id: Some(attempt_id),
                    context,
                    probes,
                    execution_error: None,
                };
            }
        }

        if cancel.is_cancelled() || deadline.is_expired() {
            context.post_error = Some(TransportFailureKind::Timeout);
            return RunObservations {
                attempt_id: Some(attempt_id),
                context,
                probes,
                execution_error: Some(TransportFailureKind::Timeout),
            };
        }

        match self
            .fetch_context_snapshot(&run_ctx, identity_context_path)
            .await
        {
            Ok(Some(snapshot)) => context.post = Some(snapshot),
            Ok(None) => context.post = None,
            Err(kind) => context.post_error = Some(kind),
        }

        RunObservations {
            attempt_id: Some(attempt_id),
            context,
            probes,
            execution_error: None,
        }
    }

    async fn execute_planned_step(
        &self,
        run: &RunExecutionContext<'_>,
        step: &ProbeStep,
    ) -> ProbeObservation {
        let start = tokio::time::Instant::now();
        let req_target = match run.approved_target.authorize_request_target(&step.path) {
            Ok(t) => t,
            Err(_) => {
                return unexecuted_or_failed_probe_observation(
                    step,
                    Some(run.attempt_id),
                    None,
                    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                    TransportFailureKind::PolicyBlocked,
                    false,
                );
            }
        };

        let secret = match run.creds.credential_for(
            &step.actor,
            &run.plan.owner_actor,
            &run.plan.challenger_actor,
        ) {
            Ok(s) => s,
            Err(_) => {
                return unexecuted_or_failed_probe_observation(
                    step,
                    Some(run.attempt_id),
                    None,
                    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                    TransportFailureKind::PolicyBlocked,
                    false,
                );
            }
        };

        let raw = match self
            .execute_probe_raw(&req_target, Some(secret), run.deadline, run.cancel)
            .await
        {
            Ok(resp) => resp,
            Err((status, err)) => {
                let kind = err.to_transport_failure_kind();
                return unexecuted_or_failed_probe_observation(
                    step,
                    Some(run.attempt_id),
                    status,
                    u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX),
                    kind,
                    false,
                );
            }
        };

        let latency_ms = u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX);
        let bytes = match raw.body {
            Ok(b) => b,
            Err(TransportError::UnsupportedContentEncoding)
            | Err(TransportError::UnsupportedMediaType) => {
                return build_inspected_probe_observation(
                    step,
                    Some(run.attempt_id),
                    raw.status,
                    incomplete_unsupported_media(),
                    latency_ms,
                    None,
                );
            }
            Err(TransportError::HeaderBudgetExceeded)
            | Err(TransportError::BodySizeExceeded)
            | Err(TransportError::TruncatedResponse)
            | Err(TransportError::MalformedJson) => {
                return build_inspected_probe_observation(
                    step,
                    Some(run.attempt_id),
                    raw.status,
                    incomplete_truncated(),
                    latency_ms,
                    None,
                );
            }
            Err(err) => {
                let kind = err.to_transport_failure_kind();
                return unexecuted_or_failed_probe_observation(
                    step,
                    Some(run.attempt_id),
                    Some(raw.status),
                    latency_ms,
                    kind,
                    true,
                );
            }
        };

        let inspected = if raw.same_origin_redirect {
            match step.kind {
                ProbeKind::PositiveOwnerControl
                | ProbeKind::PositiveChallengerControl
                | ProbeKind::PostOwnerControl
                | ProbeKind::PostChallengerControl => InspectedResponse {
                    control_ok: Some(false),
                    denial_match: None,
                    protected_marker_seen: None,
                    inspection_complete: true,
                    unsupported_media_type: false,
                    truncated_or_malformed: false,
                },
                ProbeKind::NegativeCrossTenant => InspectedResponse {
                    control_ok: None,
                    denial_match: Some(false),
                    protected_marker_seen: Some(false),
                    inspection_complete: true,
                    unsupported_media_type: false,
                    truncated_or_malformed: false,
                },
            }
        } else {
            match step.kind {
                ProbeKind::PositiveOwnerControl | ProbeKind::PostOwnerControl => {
                    inspect_positive_control_body(raw.status, &bytes, &run.plan.owner_control)
                }
                ProbeKind::PositiveChallengerControl | ProbeKind::PostChallengerControl => {
                    inspect_positive_control_body(raw.status, &bytes, &run.plan.challenger_control)
                }
                ProbeKind::NegativeCrossTenant => inspect_denial_and_markers_body(
                    raw.status,
                    &bytes,
                    &run.plan.denial,
                    &run.plan.protected_markers,
                ),
            }
        };

        build_inspected_probe_observation(
            step,
            Some(run.attempt_id),
            raw.status,
            inspected,
            latency_ms,
            None,
        )
    }

    async fn fetch_context_snapshot(
        &self,
        run: &RunExecutionContext<'_>,
        ident_path: &RelativePath,
    ) -> Result<Option<ContextSnapshot>, TransportFailureKind> {
        let ident_target = run
            .approved_target
            .authorize_request_target(ident_path)
            .map_err(|_| TransportFailureKind::PolicyBlocked)?;

        let Some(owner_ctx) = self
            .fetch_actor_identity(
                &ident_target,
                &run.creds.owner_token,
                run.deadline,
                run.cancel,
            )
            .await?
        else {
            return Ok(None);
        };
        let Some(challenger_ctx) = self
            .fetch_actor_identity(
                &ident_target,
                &run.creds.challenger_token,
                run.deadline,
                run.cancel,
            )
            .await?
        else {
            return Ok(None);
        };

        Ok(Some(ContextSnapshot {
            expected_contract: run.plan.context_contract,
            verified_trusted_source: true,
            owner: owner_ctx,
            challenger: challenger_ctx,
        }))
    }

    async fn fetch_actor_identity(
        &self,
        ident_target: &ApprovedRequestTarget,
        token: &LocalSecret,
        deadline: &RunDeadline,
        cancel: &CancellationToken,
    ) -> Result<Option<ActorIdentityObservation>, TransportFailureKind> {
        let resp = self
            .execute_probe_raw(ident_target, Some(token), deadline, cancel)
            .await
            .map_err(|(_, err)| err.to_transport_failure_kind())?;
        if resp.status != 200 {
            return Ok(None);
        }
        let Ok(bytes) = resp.body else {
            return Ok(None);
        };
        let Ok(val) = parse_strict_json_value(&bytes, MAX_RESPONSE_BODY_BYTES) else {
            return Ok(None);
        };
        let Ok(dto) = serde_json::from_value::<ActorIdentityDto>(val) else {
            return Ok(None);
        };
        let Ok(alias) = ActorAlias::parse(&dto.alias) else {
            return Ok(None);
        };
        Ok(Some(ActorIdentityObservation {
            alias,
            subject: dto.subject,
            tenant_id: dto.tenant_id,
            active: dto.active,
            expired: dto.expired.unwrap_or(false),
            fixture_revision: dto.fixture_revision,
            deployment_revision: dto.deployment_revision,
        }))
    }
}

/// Validates unexpected `3xx` `Location` headers cleanly without ever connecting to the target.
pub fn is_disallowed_redirect(headers: &HeaderMap, approved_origin: &TargetOrigin) -> bool {
    let Ok(base) = Url::parse(approved_origin.as_str()) else {
        return true;
    };
    let Some(loc_raw) = headers.get(LOCATION) else {
        return true;
    };
    let Ok(loc_str) = loc_raw.to_str() else {
        return true;
    };
    let trimmed = loc_str.trim();
    if trimmed.is_empty() || trimmed.chars().any(char::is_control) {
        return true;
    }
    let Ok(resolved) = base.join(trimmed) else {
        return true;
    };
    if !resolved.username().is_empty() || resolved.password().is_some() {
        return true;
    }
    !approved_origin.matches_url_origin(&resolved)
}

/// Maps Reqwest errors cleanly into sanitized `TransportError` inspecting `PolicyDnsError`, TLS,
/// timeout, redirect, and connection causes without exposing raw credentials or bodies.
pub(crate) fn classify_reqwest_error(err: &reqwest::Error) -> TransportError {
    if let Some(policy_err) = find_source::<PolicyDnsError>(err) {
        return TransportError::Policy(policy_err.0.clone());
    }
    if err.is_redirect() {
        return TransportError::Policy(PolicyViolation::RedirectPolicyViolation);
    }
    if err.is_timeout() {
        return TransportError::Timeout;
    }
    if is_tls_error(err) {
        return TransportError::TlsFailure;
    }
    TransportError::NetworkError
}

fn find_source<'a, E: std::error::Error + 'static>(
    err: &'a (dyn std::error::Error + 'static),
) -> Option<&'a E> {
    let mut cur: Option<&'a (dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        if let Some(found) = e.downcast_ref::<E>() {
            return Some(found);
        }
        cur = e.source();
    }
    None
}

fn is_tls_error(err: &(dyn std::error::Error + 'static)) -> bool {
    let mut cur: Option<&(dyn std::error::Error + 'static)> = Some(err);
    while let Some(e) = cur {
        let msg = e.to_string().to_ascii_lowercase();
        if msg.contains("tls")
            || msg.contains("certificate")
            || msg.contains("rustls")
            || msg.contains("webpki")
            || msg.contains("invalid peer")
            || msg.contains("handshake")
            || msg.contains("unknown issuer")
        {
            return true;
        }
        cur = e.source();
    }
    false
}

struct RunExecutionContext<'a> {
    approved_target: &'a ApprovedTarget,
    plan: &'a ExecutionPlan,
    creds: &'a ActorCredentials,
    attempt_id: &'a str,
    deadline: &'a RunDeadline,
    cancel: &'a CancellationToken,
}

enum HeadAction {
    ReturnEmptySameOriginRedirect,
    StreamBody { declared_len: Option<u64> },
}

#[derive(Debug, Deserialize)]
struct ActorIdentityDto {
    alias: String,
    subject: String,
    tenant_id: String,
    active: bool,
    #[serde(default)]
    expired: Option<bool>,
    fixture_revision: String,
    deployment_revision: String,
}
