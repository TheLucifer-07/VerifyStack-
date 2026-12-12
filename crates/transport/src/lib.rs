//! VerifyStack safe probe transport and inspection (`vs-transport`).
//!
//! In `W02.4`, provides the restricted local-only fixture transport (`local_fixture`)
//! for `verifystack verify --local`. Full production egress enforcement, connection-coupled
//! DNS/IP validation, and wire-level header limits are deferred to `W03`.

pub mod local_fixture;

pub use local_fixture::{
    LocalFixtureCredentials, LocalFixtureRunner, LocalSecret, LocalTransportConfig,
    TransportConfigError, DEFAULT_LOCAL_FIXTURE_ORIGIN, MAX_RESPONSE_BODY_BYTES,
    MAX_RESPONSE_HEADER_BYTES,
};

/// Crate boundary role identifier.
pub const CRATE_ROLE: &str = "safe-transport";

/// Linked domain core role identifier.
pub const CORE_BOUNDARY_ROLE: &str = vs_core::CRATE_ROLE;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn transport_links_domain_core() {
        assert_eq!(CRATE_ROLE, "safe-transport");
        assert_eq!(CORE_BOUNDARY_ROLE, "domain-core");
    }

    #[test]
    fn local_transport_rejects_arbitrary_external_origins() {
        assert!(LocalTransportConfig::for_local_origin("https://example.com").is_err());
        assert!(LocalTransportConfig::for_local_origin("http://169.254.169.254").is_err());
        assert!(LocalTransportConfig::for_local_origin("http://127.0.0.1:8081/extra").is_err());
        assert!(LocalTransportConfig::for_local_origin("http://127.0.0.1:8081").is_ok());
    }
}
