use std::collections::BTreeSet;
use std::net::IpAddr;

use url::Url;
use vs_core::RelativePath;

use crate::destination::{classify_ip, IpClassification};
use crate::error::{redact_origin_for_error, PolicyViolation, TransportError};
use crate::limits::MAX_REQUEST_TARGET_BYTES;

/// Authoritative execution profile controlling transport scheme, TLS, and destination rules.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecutionProfile {
    /// Local developer mode allowing only an explicitly approved synthetic loopback fixture.
    Local,
    /// Hosted AWS demo profile requiring verified HTTPS and fixed operator-approved origin/paths.
    AwsDemo,
    /// Hosted controlled pilot staging profile requiring verified HTTPS and global destinations only.
    ControlledPilot,
}

impl ExecutionProfile {
    /// Returns `true` when the profile enforces hosted production-grade TLS/network rules.
    pub fn is_hosted(self) -> bool {
        matches!(self, Self::AwsDemo | Self::ControlledPilot)
    }
}

/// Canonical validated approval version identifier (`[A-Za-z0-9._-]+`, `1..=128` bytes).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TargetVersion(String);

impl TargetVersion {
    /// Validates and wraps a target approval version string.
    pub fn parse(raw: &str) -> Result<Self, PolicyViolation> {
        if raw.is_empty()
            || raw.len() > 128
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(PolicyViolation::TargetVersionMismatch);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the validated version string.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Canonical validated approval record identifier (`[A-Za-z0-9._-]+`, `1..=128` bytes).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct TargetApprovalId(String);

impl TargetApprovalId {
    /// Validates and wraps an approval identifier.
    pub fn parse(raw: &str) -> Result<Self, PolicyViolation> {
        if raw.is_empty()
            || raw.len() > 128
            || !raw
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
        {
            return Err(PolicyViolation::UnapprovedOrigin);
        }
        Ok(Self(raw.to_owned()))
    }

    /// Returns the identifier as `&str`.
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

/// Approval lifecycle state tracked by the operator registry or revocation interface.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ApprovalState {
    /// Approval is active and eligible if within `expires_at_epoch_secs`.
    Active,
    /// Approval has been revoked and must fail closed immediately.
    Revoked,
}

/// Parsed, canonicalized target origin (`scheme://host[:port]`) validated against profile rules.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetOrigin {
    scheme: String,
    host: String,
    port: u16,
    canonical_origin: String,
    parsed_url: Url,
}

impl TargetOrigin {
    /// Parses and validates an untrusted origin string under `profile`.
    pub fn parse_for_profile(raw: &str, profile: ExecutionProfile) -> Result<Self, TransportError> {
        let redacted = redact_origin_for_error(raw);
        if raw != raw.trim() || raw.is_empty() || raw.chars().any(char::is_control) {
            return Err(TransportError::InvalidOrigin {
                redacted_origin: redacted,
                reason: "origin is empty or contains whitespace or control characters",
            });
        }
        let trimmed = raw;

        let parsed = Url::parse(trimmed).map_err(|_| TransportError::InvalidOrigin {
            redacted_origin: redacted.clone(),
            reason: "origin is not a valid URL",
        })?;

        if !parsed.username().is_empty() || parsed.password().is_some() {
            return Err(TransportError::InvalidOrigin {
                redacted_origin: redacted,
                reason: "origin must not contain embedded credentials",
            });
        }

        if parsed.query().is_some() || parsed.fragment().is_some() {
            return Err(TransportError::InvalidOrigin {
                redacted_origin: redacted,
                reason: "origin must not contain query strings or fragments",
            });
        }

        if parsed.path() != "/" && !parsed.path().is_empty() {
            return Err(TransportError::InvalidOrigin {
                redacted_origin: redacted,
                reason: "origin must not include a base path",
            });
        }

        let scheme = parsed.scheme().to_ascii_lowercase();
        let Some(host_raw) = parsed.host_str() else {
            return Err(TransportError::InvalidOrigin {
                redacted_origin: redacted,
                reason: "origin is missing a host",
            });
        };

        if host_raw.is_empty() || host_raw.ends_with('.') {
            return Err(TransportError::Policy(PolicyViolation::InvalidHost));
        }

        let port = parsed
            .port_or_known_default()
            .ok_or(TransportError::Policy(PolicyViolation::UnapprovedPort))?;
        if port == 0 {
            return Err(TransportError::Policy(PolicyViolation::UnapprovedPort));
        }

        let host_normalized = normalize_url_host(host_raw);
        let is_local_name = host_normalized.eq_ignore_ascii_case("localhost");
        let parsed_ip = host_normalized.parse::<IpAddr>().ok();
        let is_loopback = is_local_name
            || parsed_ip.is_some_and(|ip| classify_ip(ip) == IpClassification::Loopback);

        match profile {
            ExecutionProfile::Local => {
                if scheme != "http" && scheme != "https" {
                    return Err(TransportError::Policy(PolicyViolation::UnsupportedScheme));
                }
                if !is_loopback {
                    return Err(TransportError::Policy(
                        PolicyViolation::ForbiddenDestinationIp,
                    ));
                }
            }
            ExecutionProfile::AwsDemo | ExecutionProfile::ControlledPilot => {
                if scheme != "https" {
                    if scheme == "http" {
                        return Err(TransportError::Policy(PolicyViolation::UnsupportedScheme));
                    }
                    return Err(TransportError::Policy(PolicyViolation::UnsupportedScheme));
                }
                if is_loopback {
                    return Err(TransportError::Policy(
                        PolicyViolation::LocalExceptionInHostedProfile,
                    ));
                }
                if let Some(ip) = parsed_ip {
                    // ControlledPilot never accepts raw non-global IPs; AwsDemo private fixture CIDR
                    // (if used) is validated later by DestinationPolicy rather than literal origin bypass.
                    if profile == ExecutionProfile::ControlledPilot
                        && !classify_ip(ip).is_globally_routable()
                    {
                        return Err(TransportError::Policy(
                            PolicyViolation::ForbiddenDestinationIp,
                        ));
                    }
                }
            }
        }

        let canonical_origin = format_origin(&scheme, host_raw, parsed.port(), port);
        let canonical_url =
            Url::parse(&canonical_origin).map_err(|_| TransportError::InvalidOrigin {
                redacted_origin: redacted,
                reason: "canonical origin normalization failed",
            })?;

        Ok(Self {
            scheme,
            host: host_normalized,
            port,
            canonical_origin,
            parsed_url: canonical_url,
        })
    }

    /// Returns `"http"` or `"https"`.
    pub fn scheme(&self) -> &str {
        &self.scheme
    }

    /// Returns the normalized host (without IPv6 brackets).
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the effective TCP port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the canonical sanitized `scheme://host[:port]` origin string.
    pub fn as_str(&self) -> &str {
        &self.canonical_origin
    }
}

impl std::fmt::Display for TargetOrigin {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.canonical_origin)
    }
}

impl TargetOrigin {
    /// Builds a strict `ApprovedRequestTarget` URL from an already-authorized path.
    pub(crate) fn join_authorized_path(&self, path: &AllowedPath) -> Result<Url, PolicyViolation> {
        let mut url = self.parsed_url.clone();
        url.set_path(path.as_str());
        url.set_query(None);
        url.set_fragment(None);
        Ok(url)
    }

    /// Checks whether an external URL has the exact same scheme, normalized host, and effective port.
    pub fn matches_url_origin(&self, other: &Url) -> bool {
        if other.scheme().to_ascii_lowercase() != self.scheme {
            return false;
        }
        let Some(other_host) = other.host_str() else {
            return false;
        };
        let Some(other_port) = other.port_or_known_default() else {
            return false;
        };
        normalize_url_host(other_host).eq_ignore_ascii_case(&self.host) && other_port == self.port
    }
}

fn normalize_url_host(raw: &str) -> String {
    raw.trim_start_matches('[')
        .trim_end_matches(']')
        .to_ascii_lowercase()
}

fn format_origin(scheme: &str, raw_host: &str, explicit_port: Option<u16>, port: u16) -> String {
    match explicit_port {
        Some(p) => format!("{scheme}://{raw_host}:{p}"),
        None if (scheme == "http" && port != 80) || (scheme == "https" && port != 443) => {
            format!("{scheme}://{raw_host}:{port}")
        }
        None => format!("{scheme}://{raw_host}"),
    }
}

/// Validated approved path (`<= 512` bytes, strict `[A-Za-z0-9/_-]`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct AllowedPath(RelativePath);

impl AllowedPath {
    /// Validates an untrusted relative path against `vs_core::RelativePath` constraints.
    pub fn parse(raw: &str) -> Result<Self, PolicyViolation> {
        if raw.len() > MAX_REQUEST_TARGET_BYTES {
            return Err(PolicyViolation::RequestTargetTooLong);
        }
        let rel = RelativePath::parse("allowed_path", raw)
            .map_err(|_| PolicyViolation::UnapprovedPath)?;
        Ok(Self(rel))
    }

    /// Wraps an already-validated `vs_core::RelativePath`.
    pub fn from_relative_path(path: RelativePath) -> Result<Self, PolicyViolation> {
        if path.as_str().len() > MAX_REQUEST_TARGET_BYTES {
            return Err(PolicyViolation::RequestTargetTooLong);
        }
        Ok(Self(path))
    }

    /// Returns the normalized path string.
    pub fn as_str(&self) -> &str {
        self.0.as_str()
    }
}

/// Operator-authored target approval contract containing origin, path allowlist, version, expiry,
/// and revocation status.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetApproval {
    /// Approval identifier.
    pub approval_id: TargetApprovalId,
    /// Approval version required for drift/tamper detection.
    pub version: TargetVersion,
    /// Execution profile bound to this approval.
    pub profile: ExecutionProfile,
    /// Canonical approved origin (`scheme://host[:port]`).
    pub origin: TargetOrigin,
    /// Exact allowlisted relative paths authorized for `GET` verification probes.
    pub allowed_paths: BTreeSet<String>,
    /// Inclusive UNIX epoch seconds timestamp after which approval expires (`0` = expired).
    pub expires_at_epoch_secs: u64,
    /// Current approval state (`Active` or `Revoked`).
    pub state: ApprovalState,
}

impl TargetApproval {
    /// Validates approval state, expiry relative to `now_epoch_secs`, and non-empty path allowlist.
    pub fn validate(&self, now_epoch_secs: u64) -> Result<(), PolicyViolation> {
        if self.state == ApprovalState::Revoked {
            return Err(PolicyViolation::ApprovalRevoked);
        }
        if now_epoch_secs >= self.expires_at_epoch_secs {
            return Err(PolicyViolation::ApprovalExpired);
        }
        if self.allowed_paths.is_empty() {
            return Err(PolicyViolation::UnapprovedPath);
        }
        for path in &self.allowed_paths {
            let _ = AllowedPath::parse(path)?;
        }
        Ok(())
    }

    /// Validates an individual relative path against the approval allowlist and length cap.
    pub fn authorize_path(&self, path: &RelativePath) -> Result<AllowedPath, PolicyViolation> {
        let allowed = AllowedPath::from_relative_path(path.clone())?;
        if !self.allowed_paths.contains(allowed.as_str()) {
            return Err(PolicyViolation::UnapprovedPath);
        }
        Ok(allowed)
    }
}

/// Authoritative validated target proof token required to construct probe requests or execute runs.
/// Raw strings or URLs cannot instantiate `ApprovedTarget` directly without policy verification.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedTarget {
    approval_id: TargetApprovalId,
    version: TargetVersion,
    profile: ExecutionProfile,
    origin: TargetOrigin,
    allowed_paths: BTreeSet<String>,
}

impl ApprovedTarget {
    /// Verifies `approval` at `now_epoch_secs` (and optional expected version) to mint an `ApprovedTarget`.
    pub(crate) fn from_validated_approval(
        approval: &TargetApproval,
        now_epoch_secs: u64,
        expected_version: Option<&TargetVersion>,
    ) -> Result<Self, PolicyViolation> {
        if let Some(expected) = expected_version {
            if expected != &approval.version {
                return Err(PolicyViolation::TargetVersionMismatch);
            }
        }
        approval.validate(now_epoch_secs)?;
        Ok(Self {
            approval_id: approval.approval_id.clone(),
            version: approval.version.clone(),
            profile: approval.profile,
            origin: approval.origin.clone(),
            allowed_paths: approval.allowed_paths.clone(),
        })
    }

    /// Returns the approval ID.
    pub fn approval_id(&self) -> &TargetApprovalId {
        &self.approval_id
    }

    /// Returns the target approval version.
    pub fn version(&self) -> &TargetVersion {
        &self.version
    }

    /// Returns the execution profile.
    pub fn profile(&self) -> ExecutionProfile {
        self.profile
    }

    /// Returns the canonical approved target origin.
    pub fn origin(&self) -> &TargetOrigin {
        &self.origin
    }

    /// Returns the exact path allowlist.
    pub fn allowed_paths(&self) -> &BTreeSet<String> {
        &self.allowed_paths
    }

    /// Authorizes one exact relative path against the approved allowlist and returns a typed
    /// `ApprovedRequestTarget` bound exclusively to `self.origin`.
    pub fn authorize_request_target(
        &self,
        path: &RelativePath,
    ) -> Result<ApprovedRequestTarget, PolicyViolation> {
        let allowed = AllowedPath::from_relative_path(path.clone())?;
        if !self.allowed_paths.contains(allowed.as_str()) {
            return Err(PolicyViolation::UnapprovedPath);
        }
        let url = self.origin.join_authorized_path(&allowed)?;
        Ok(ApprovedRequestTarget {
            origin: self.origin.clone(),
            path: allowed,
            url,
        })
    }
}

/// Proof-carrying request URL constructed exclusively from an `ApprovedTarget` + allowlisted path.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ApprovedRequestTarget {
    origin: TargetOrigin,
    path: AllowedPath,
    url: Url,
}

impl ApprovedRequestTarget {
    /// Returns the canonical origin associated with this request target.
    pub fn origin(&self) -> &TargetOrigin {
        &self.origin
    }

    /// Returns the allowlisted relative path.
    pub fn path(&self) -> &AllowedPath {
        &self.path
    }

    /// Returns the constructed URL strictly matching the approved origin and path.
    pub(crate) fn as_url(&self) -> &Url {
        &self.url
    }
}
