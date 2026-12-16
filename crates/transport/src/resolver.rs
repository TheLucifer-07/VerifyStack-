use std::collections::VecDeque;
use std::future::Future;
use std::io;
use std::net::{IpAddr, SocketAddr};
use std::pin::Pin;
use std::sync::{Arc, Mutex};

use reqwest::dns::{Addrs, Name, Resolve, Resolving};

use crate::destination::{DestinationPolicy, ValidatedDestination};
use crate::error::PolicyViolation;

/// Asynchronous hostname-to-IP lookup abstraction allowing production OS resolution and
/// deterministic offline mocked DNS testing without raw socket traffic.
pub trait DnsLookup: Send + Sync + std::fmt::Debug {
    /// Resolves `host` for target TCP `port` into zero or more candidate IP addresses.
    fn resolve_ips<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, io::Error>> + Send + 'a>>;
}

/// System OS resolver delegating through `tokio::net::lookup_host`.
#[derive(Debug, Default)]
pub struct SystemDnsLookup;

impl DnsLookup for SystemDnsLookup {
    fn resolve_ips<'a>(
        &'a self,
        host: &'a str,
        port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, io::Error>> + Send + 'a>> {
        Box::pin(async move {
            let iter = tokio::net::lookup_host((host, port)).await?;
            Ok(iter.map(|addr| addr.ip()).collect())
        })
    }
}

/// Deterministic offline DNS lookup supporting static answers or scripted sequential answers
/// (for DNS rebinding, mixed public+private answers, empty results, and error injection).
#[derive(Debug, Default)]
pub struct StaticDnsLookup {
    responses: Mutex<VecDeque<Result<Vec<IpAddr>, String>>>,
    fallback: Option<Vec<IpAddr>>,
}

impl StaticDnsLookup {
    /// Builds a resolver always returning `ips` on every lookup.
    pub fn fixed(ips: Vec<IpAddr>) -> Self {
        Self {
            responses: Mutex::new(VecDeque::new()),
            fallback: Some(ips),
        }
    }

    /// Builds a resolver returning a fixed sequence of answers in order; after the queue drains,
    /// subsequent lookups return an error.
    pub fn scripted(sequence: Vec<Result<Vec<IpAddr>, String>>) -> Self {
        Self {
            responses: Mutex::new(VecDeque::from(sequence)),
            fallback: None,
        }
    }
}

impl DnsLookup for StaticDnsLookup {
    fn resolve_ips<'a>(
        &'a self,
        _host: &'a str,
        _port: u16,
    ) -> Pin<Box<dyn Future<Output = Result<Vec<IpAddr>, io::Error>> + Send + 'a>> {
        Box::pin(async move {
            let next = match self.responses.lock() {
                Ok(mut queue) => queue.pop_front(),
                Err(poisoned) => poisoned.into_inner().pop_front(),
            };
            match next {
                Some(Ok(ips)) => Ok(ips),
                Some(Err(msg)) => Err(io::Error::other(msg)),
                None => match &self.fallback {
                    Some(ips) => Ok(ips.clone()),
                    None => Err(io::Error::new(
                        io::ErrorKind::NotFound,
                        "no scripted DNS answer remaining",
                    )),
                },
            }
        })
    }
}

/// Sanitized connection-time DNS resolution audit record without credentials or secrets.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DnsAuditRecord {
    /// Approved hostname queried.
    pub host: String,
    /// Target TCP port.
    pub port: u16,
    /// Whether destination policy accepted the entire answer set.
    pub accepted: bool,
    /// Optional policy violation reason if rejected.
    pub violation: Option<PolicyViolation>,
}

/// Connection-coupled DNS resolver wired directly into `reqwest::ClientBuilder::dns_resolver`.
///
/// Validates:
/// 1. The dialed hostname strictly matches the approved target origin host.
/// 2. Every returned IP passes `DestinationPolicy` fail-closed (rejecting mixed public+private sets).
/// 3. Resolved address sets remain consistent across repeated lookups within the same verification run
///    when consistency pinning is enabled (blocking mid-run DNS rebinding TOCTOU).
#[derive(Debug, Clone)]
pub struct PolicyValidatingResolver {
    policy: DestinationPolicy,
    lookup: Arc<dyn DnsLookup>,
    pin_first_answer: bool,
    pinned_addrs: Arc<Mutex<Option<Vec<IpAddr>>>>,
    audit_log: Arc<Mutex<Vec<DnsAuditRecord>>>,
}

impl PolicyValidatingResolver {
    /// Creates a policy-enforcing resolver bound to `policy` and `lookup`.
    pub fn new(
        policy: DestinationPolicy,
        lookup: Arc<dyn DnsLookup>,
        pin_first_answer: bool,
    ) -> Self {
        Self {
            policy,
            lookup,
            pin_first_answer,
            pinned_addrs: Arc::new(Mutex::new(None)),
            audit_log: Arc::new(Mutex::new(Vec::new())),
        }
    }

    /// Returns a snapshot of sanitized DNS resolution decisions recorded by this resolver.
    pub fn audit_log(&self) -> Vec<DnsAuditRecord> {
        match self.audit_log.lock() {
            Ok(guard) => guard.clone(),
            Err(poisoned) => poisoned.into_inner().clone(),
        }
    }

    /// Evaluates resolution for `host` directly against policy and pinning invariants.
    pub async fn resolve_and_validate(
        &self,
        host: &str,
    ) -> Result<ValidatedDestination, PolicyViolation> {
        let normalized_host = host.trim_start_matches('[').trim_end_matches(']');
        if !normalized_host.eq_ignore_ascii_case(self.policy.approved_host()) {
            self.record_decision(
                normalized_host,
                false,
                Some(PolicyViolation::UnapprovedOrigin),
            );
            return Err(PolicyViolation::UnapprovedOrigin);
        }

        let ips = if let Ok(literal_ip) = normalized_host.parse::<IpAddr>() {
            vec![literal_ip]
        } else {
            match self
                .lookup
                .resolve_ips(normalized_host, self.policy.approved_port())
                .await
            {
                Ok(list) => list,
                Err(_) => {
                    self.record_decision(
                        normalized_host,
                        false,
                        Some(PolicyViolation::EmptyDnsResult),
                    );
                    return Err(PolicyViolation::EmptyDnsResult);
                }
            }
        };

        let socket_addrs: Vec<SocketAddr> = ips
            .iter()
            .copied()
            .map(|ip| SocketAddr::new(ip, self.policy.approved_port()))
            .collect();

        let validated = match self.policy.validate_resolved_addrs(&socket_addrs) {
            Ok(v) => v,
            Err(err) => {
                self.record_decision(normalized_host, false, Some(err.clone()));
                return Err(err);
            }
        };

        if self.pin_first_answer {
            let mut canonical_ips = ips;
            canonical_ips.sort_unstable();
            canonical_ips.dedup();
            let mut guard = match self.pinned_addrs.lock() {
                Ok(g) => g,
                Err(poisoned) => poisoned.into_inner(),
            };
            match &*guard {
                Some(previous) if previous != &canonical_ips => {
                    drop(guard);
                    self.record_decision(
                        normalized_host,
                        false,
                        Some(PolicyViolation::InconsistentDnsAnswers),
                    );
                    return Err(PolicyViolation::InconsistentDnsAnswers);
                }
                None => {
                    *guard = Some(canonical_ips);
                }
                Some(_) => {}
            }
        }

        self.record_decision(normalized_host, true, None);
        Ok(validated)
    }

    fn record_decision(&self, host: &str, accepted: bool, violation: Option<PolicyViolation>) {
        let rec = DnsAuditRecord {
            host: host.to_owned(),
            port: self.policy.approved_port(),
            accepted,
            violation,
        };
        match self.audit_log.lock() {
            Ok(mut log) => log.push(rec),
            Err(poisoned) => poisoned.into_inner().push(rec),
        }
    }
}

/// Wraps a `PolicyViolation` into `Error + Send + Sync` for `reqwest::dns::Resolve`.
#[derive(Debug)]
pub(crate) struct PolicyDnsError(pub(crate) PolicyViolation);

impl std::fmt::Display for PolicyDnsError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "destination policy blocked: {}", self.0)
    }
}

impl std::error::Error for PolicyDnsError {}

impl Resolve for PolicyValidatingResolver {
    fn resolve(&self, name: Name) -> Resolving {
        let resolver = self.clone();
        let host = name.as_str().to_owned();
        Box::pin(async move {
            let validated = resolver
                .resolve_and_validate(&host)
                .await
                .map_err(PolicyDnsError)?;
            let addrs: Addrs = Box::new(validated.socket_addrs().to_vec().into_iter());
            Ok(addrs)
        })
    }
}
