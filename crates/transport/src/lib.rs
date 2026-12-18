//! VerifyStack W03 secure HTTP transport, target-policy boundary, and strict response inspection.

pub mod cancellation;
pub mod client;
pub mod deadline;
pub mod destination;
pub mod error;
pub mod inspector;
pub mod limits;
pub mod local_fixture;
pub mod observation;
pub mod policy;
pub mod resolver;
pub mod target;

pub use cancellation::{CancellationSource, CancellationToken};
pub use client::{
    is_disallowed_redirect, ActorCredentials, ExpectedIdentityPair, ProbeMethod, ProbeTransport,
    ProbeTransportConfig, TlsTrustConfig, TransportMetrics,
};
pub use deadline::RunDeadline;
pub use destination::{
    classify_ip, DestinationPolicy, IpClassification, PrivateFixtureCidr, ValidatedDestination,
};
pub use error::{
    redact_origin_for_error, LocalSecret, PolicyViolation, TransportConfigError, TransportError,
};
pub use inspector::{
    estimate_header_bytes, incomplete_truncated, incomplete_unsupported_media,
    inspect_bounded_probe_payload, inspect_denial_and_markers_body, inspect_positive_control_body,
    inspect_response_headers, is_supported_content_encoding, is_supported_json_content_type,
    parse_strict_content_length, BodyReadFailure, HeaderInspectionOutcome, InspectedResponse,
};
pub use limits::{
    ExecutionLimits, HeaderBudgetSupport, DEFAULT_CONNECT_TIMEOUT, DEFAULT_PROBE_TIMEOUT,
    DEFAULT_RUN_DEADLINE, MAX_REQUEST_TARGET_BYTES, MAX_RESPONSE_BODY_BYTES,
    MAX_RESPONSE_HEADER_BYTES, MAX_RESPONSE_HEADER_COUNT, MAX_RESPONSE_JSON_DEPTH,
};
pub use local_fixture::{
    LocalFixtureCredentials, LocalFixtureRunner, LocalTransportConfig, DEFAULT_LOCAL_FIXTURE_ORIGIN,
};
pub use observation::{
    build_inspected_probe_observation, failed_run_observations, probe_step,
    unexecuted_or_failed_probe_observation,
};
pub use policy::{
    AppEnvironment, InMemoryApprovalRegistry, RevocationChecker, TargetApprovalMode,
    TransportPolicy,
};
pub use resolver::{
    DnsAuditRecord, DnsLookup, PolicyValidatingResolver, StaticDnsLookup, SystemDnsLookup,
};
pub use target::{
    AllowedPath, ApprovalState, ApprovedRequestTarget, ApprovedTarget, ExecutionProfile,
    TargetApproval, TargetApprovalId, TargetOrigin, TargetVersion,
};

/// Architectural boundary marker for `vs-transport`.
pub const CRATE_ROLE: &str = "safe_http_transport_policy_and_response_inspection";

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_links_domain_core() {
        assert_eq!(vs_core::SUPPORTED_RULE_KIND, "tenant_isolation_get");
    }

    #[test]
    fn local_transport_rejects_arbitrary_external_origins() {
        assert!(LocalTransportConfig::for_local_origin("https://example.com").is_err());
        assert!(LocalTransportConfig::for_local_origin("http://169.254.169.254").is_err());
        assert!(LocalTransportConfig::for_local_origin(DEFAULT_LOCAL_FIXTURE_ORIGIN).is_ok());
    }
}
