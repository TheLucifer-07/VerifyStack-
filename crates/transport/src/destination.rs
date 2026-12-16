use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};

use crate::error::PolicyViolation;
use crate::target::ExecutionProfile;

/// Explicit classification of an IPv4 or IPv6 destination address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum IpClassification {
    /// Publicly routable unicast address permitted for hosted egress (subject to allowlist).
    GlobalUnicast,
    /// `127.0.0.0/8` or `::1/128`.
    Loopback,
    /// `0.0.0.0/8` or `::/128`.
    Unspecified,
    /// RFC 1918 private networks (`10/8`, `172.16/12`, `192.168/16`).
    PrivateRfc1918,
    /// `169.254.0.0/16` (RFC 3927 link-local + cloud IMDS `169.254.169.254`) or `fe80::/10`.
    LinkLocalOrImds,
    /// RFC 6598 shared carrier-grade NAT (`100.64.0.0/10`).
    CarrierGradeNat,
    /// `224.0.0.0/4` or `ff00::/8`.
    Multicast,
    /// RFC 2544 / RFC 5180 benchmarking ranges (`198.18.0.0/15`, `2001:2::/48`).
    Benchmarking,
    /// Documentation ranges (`192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`, `2001:db8::/32`).
    Documentation,
    /// Special IETF / deprecated transition assignments (`192.0.0.0/24`, `192.88.99.0/24`, `100::/64`, `2001::/23`).
    IetfProtocolOrSpecialUse,
    /// Reserved future use (`240.0.0.0/4`), limited broadcast (`255.255.255.255`), or deprecated `fec0::/10`.
    ReservedOrDeprecated,
    /// RFC 4193 IPv6 Unique Local Address (`fc00::/7`).
    UniqueLocalV6,
    /// RFC 6052 / RFC 8215 NAT64 prefixes (`64:ff9b::/96`, `64:ff9b:1::/48`).
    Nat64V6,
    /// 6to4 IPv6 prefix (`2002::/16`).
    SixToFourV6,
}

impl IpClassification {
    /// Returns `true` only when the address is a globally routable unicast address.
    pub fn is_globally_routable(self) -> bool {
        matches!(self, Self::GlobalUnicast)
    }
}

/// Classifies any IPv4 or IPv6 address, recursively inspecting IPv4-mapped (`::ffff:0:0/96`)
/// and IPv4-compatible (`::/96`) IPv6 representations so mapped special-use IPv4 cannot bypass checks.
pub fn classify_ip(ip: IpAddr) -> IpClassification {
    match ip {
        IpAddr::V4(v4) => classify_ipv4(v4),
        IpAddr::V6(v6) => classify_ipv6(v6),
    }
}

fn classify_ipv4(v4: Ipv4Addr) -> IpClassification {
    let [a, b, c, _d] = v4.octets();
    let bits = u32::from_be_bytes(v4.octets());

    if a == 0 {
        return IpClassification::Unspecified;
    }
    if a == 10 {
        return IpClassification::PrivateRfc1918;
    }
    if a == 100 && (64..=127).contains(&b) {
        return IpClassification::CarrierGradeNat;
    }
    if a == 127 {
        return IpClassification::Loopback;
    }
    if a == 169 && b == 254 {
        return IpClassification::LinkLocalOrImds;
    }
    if a == 172 && (16..=31).contains(&b) {
        return IpClassification::PrivateRfc1918;
    }
    if a == 192 && b == 0 && c == 0 {
        return IpClassification::IetfProtocolOrSpecialUse;
    }
    if a == 192 && b == 0 && c == 2 {
        return IpClassification::Documentation;
    }
    if a == 192 && b == 88 && c == 99 {
        return IpClassification::IetfProtocolOrSpecialUse;
    }
    if a == 192 && b == 168 {
        return IpClassification::PrivateRfc1918;
    }
    if a == 198 && (b == 18 || b == 19) {
        return IpClassification::Benchmarking;
    }
    if a == 198 && b == 51 && c == 100 {
        return IpClassification::Documentation;
    }
    if a == 203 && b == 0 && c == 113 {
        return IpClassification::Documentation;
    }
    if (224..=239).contains(&a) {
        return IpClassification::Multicast;
    }
    if bits >= 0xF000_0000 {
        return IpClassification::ReservedOrDeprecated;
    }

    IpClassification::GlobalUnicast
}

fn classify_ipv6(v6: Ipv6Addr) -> IpClassification {
    let segs = v6.segments();
    let bits = u128::from_be_bytes(v6.octets());

    if bits == 0 {
        return IpClassification::Unspecified;
    }
    if bits == 1 {
        return IpClassification::Loopback;
    }

    // Check IPv4-mapped (`::ffff:0:0/96`) and deprecated IPv4-compatible (`::/96`) first.
    if let Some(mapped_v4) = v6.to_ipv4_mapped() {
        return classify_ipv4(mapped_v4);
    }
    if segs[0..6] == [0, 0, 0, 0, 0, 0] {
        let embedded = Ipv4Addr::new(
            (segs[6] >> 8) as u8,
            (segs[6] & 0xFF) as u8,
            (segs[7] >> 8) as u8,
            (segs[7] & 0xFF) as u8,
        );
        return classify_ipv4(embedded);
    }

    // NAT64: 64:ff9b::/96 or 64:ff9b:1::/48
    if segs[0] == 0x0064 && segs[1] == 0xff9b && (segs[2] == 0x0001 || segs[2..6] == [0, 0, 0, 0]) {
        return IpClassification::Nat64V6;
    }

    // Discard-only: 100::/64
    if segs[0] == 0x0100 && segs[1] == 0 && segs[2] == 0 && segs[3] == 0 {
        return IpClassification::IetfProtocolOrSpecialUse;
    }

    // Documentation: 2001:db8::/32
    if segs[0] == 0x2001 && segs[1] == 0x0db8 {
        return IpClassification::Documentation;
    }

    // Benchmarking: 2001:2::/48
    if segs[0] == 0x2001 && segs[1] == 0x0002 && segs[2] == 0 {
        return IpClassification::Benchmarking;
    }

    // Teredo & IETF protocol assignments: 2001::/23
    if segs[0] == 0x2001 && (segs[1] & 0xfe00) == 0 {
        return IpClassification::IetfProtocolOrSpecialUse;
    }

    // 6to4: 2002::/16 (always reject for SSRF defense regardless of embedded IP)
    if segs[0] == 0x2002 {
        return IpClassification::SixToFourV6;
    }

    // Unique Local Addresses (ULA): fc00::/7
    if (segs[0] & 0xfe00) == 0xfc00 {
        return IpClassification::UniqueLocalV6;
    }

    // Link-local unicast: fe80::/10
    if (segs[0] & 0xffc0) == 0xfe80 {
        return IpClassification::LinkLocalOrImds;
    }

    // Deprecated site-local: fec0::/10
    if (segs[0] & 0xffc0) == 0xfec0 {
        return IpClassification::ReservedOrDeprecated;
    }

    // Multicast: ff00::/8
    if (segs[0] & 0xff00) == 0xff00 {
        return IpClassification::Multicast;
    }

    IpClassification::GlobalUnicast
}

/// Narrowly scoped private-CIDR exception permitted **only** under `ExecutionProfile::AwsDemo`
/// when explicitly reviewed by operator configuration. Never permits loopback, unspecified,
/// multicast, or link-local/IMDS (`169.254.0.0/16` / `fe80::/10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrivateFixtureCidr {
    network: IpAddr,
    prefix_len: u8,
}

impl PrivateFixtureCidr {
    /// Creates a narrowly scoped private exception CIDR. Rejects overly broad prefixes (`< 16` for v4, `< 64` for v6)
    /// and rejects any network overlapping link-local/IMDS, loopback, unspecified, or multicast.
    pub fn new(addr: IpAddr, prefix_len: u8) -> Result<Self, PolicyViolation> {
        let masked = match addr {
            IpAddr::V4(v4) => {
                if !(16..=32).contains(&prefix_len) {
                    return Err(PolicyViolation::ForbiddenDestinationIp);
                }
                let mask = if prefix_len == 0 {
                    0
                } else {
                    !0u32 << (32 - prefix_len)
                };
                IpAddr::V4(Ipv4Addr::from(u32::from_be_bytes(v4.octets()) & mask))
            }
            IpAddr::V6(v6) => {
                if !(64..=128).contains(&prefix_len) {
                    return Err(PolicyViolation::ForbiddenDestinationIp);
                }
                let mask = !0u128 << (128 - prefix_len);
                IpAddr::V6(Ipv6Addr::from(u128::from_be_bytes(v6.octets()) & mask))
            }
        };

        // Ensure even the base network is strictly private (RFC1918 / ULA / CGNAT) — never IMDS/loopback/multicast.
        match classify_ip(masked) {
            IpClassification::PrivateRfc1918
            | IpClassification::UniqueLocalV6
            | IpClassification::CarrierGradeNat => Ok(Self {
                network: masked,
                prefix_len,
            }),
            _ => Err(PolicyViolation::ForbiddenDestinationIp),
        }
    }

    /// Checks whether `ip` falls inside this exact private fixture CIDR AND is not IMDS/loopback/link-local.
    pub fn contains(&self, ip: IpAddr) -> bool {
        if matches!(
            classify_ip(ip),
            IpClassification::LinkLocalOrImds
                | IpClassification::Loopback
                | IpClassification::Unspecified
                | IpClassification::Multicast
        ) {
            return false;
        }
        match (self.network, ip) {
            (IpAddr::V4(net), IpAddr::V4(cand)) => {
                let mask = !0u32 << (32 - self.prefix_len);
                (u32::from_be_bytes(net.octets()) & mask)
                    == (u32::from_be_bytes(cand.octets()) & mask)
            }
            (IpAddr::V6(net), IpAddr::V6(cand)) => {
                let mask = !0u128 << (128 - self.prefix_len);
                (u128::from_be_bytes(net.octets()) & mask)
                    == (u128::from_be_bytes(cand.octets()) & mask)
            }
            _ => false,
        }
    }
}

/// Destination enforcement policy derived strictly from the active `ExecutionProfile`
/// and approved target origin/port.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DestinationPolicy {
    profile: ExecutionProfile,
    approved_host: String,
    approved_port: u16,
    private_fixture_exception: Option<PrivateFixtureCidr>,
}

impl DestinationPolicy {
    /// Builds a fail-closed destination policy for an approved target host and port.
    pub fn new(
        profile: ExecutionProfile,
        approved_host: impl Into<String>,
        approved_port: u16,
    ) -> Self {
        Self {
            profile,
            approved_host: approved_host.into(),
            approved_port,
            private_fixture_exception: None,
        }
    }

    /// Attaches an explicit narrowly scoped private-CIDR fixture exception (valid only under `AwsDemo`).
    pub fn with_aws_demo_private_exception(
        mut self,
        cidr: PrivateFixtureCidr,
    ) -> Result<Self, PolicyViolation> {
        if self.profile != ExecutionProfile::AwsDemo {
            return Err(PolicyViolation::ForbiddenDestinationIp);
        }
        self.private_fixture_exception = Some(cidr);
        Ok(self)
    }

    /// Returns the execution profile enforced by this destination policy.
    pub fn profile(&self) -> ExecutionProfile {
        self.profile
    }

    /// Returns the exact approved host string.
    pub fn approved_host(&self) -> &str {
        &self.approved_host
    }

    /// Returns the exact approved TCP port.
    pub fn approved_port(&self) -> u16 {
        self.approved_port
    }

    /// Validates whether a single destination `SocketAddr` is permitted by this policy.
    pub fn validate_socket_addr(&self, addr: SocketAddr) -> Result<(), PolicyViolation> {
        if addr.port() != self.approved_port {
            return Err(PolicyViolation::UnapprovedPort);
        }
        self.validate_ip(addr.ip())
    }

    /// Validates whether a resolved or literal IP address is permitted under this policy.
    pub fn validate_ip(&self, ip: IpAddr) -> Result<(), PolicyViolation> {
        let class = classify_ip(ip);
        match self.profile {
            ExecutionProfile::Local => {
                // Local profile permits ONLY loopback (and checks exact IP literal if target uses one).
                if class != IpClassification::Loopback {
                    return Err(PolicyViolation::ForbiddenDestinationIp);
                }
                if let Ok(expected_ip) = self.approved_host.parse::<IpAddr>() {
                    if expected_ip != ip {
                        return Err(PolicyViolation::UnapprovedOrigin);
                    }
                }
                Ok(())
            }
            ExecutionProfile::AwsDemo => {
                if class == IpClassification::Loopback {
                    return Err(PolicyViolation::LocalExceptionInHostedProfile);
                }
                if class.is_globally_routable() {
                    return Ok(());
                }
                if let Some(exception) = &self.private_fixture_exception {
                    if exception.contains(ip) {
                        return Ok(());
                    }
                }
                Err(PolicyViolation::ForbiddenDestinationIp)
            }
            ExecutionProfile::ControlledPilot => {
                if class == IpClassification::Loopback {
                    return Err(PolicyViolation::LocalExceptionInHostedProfile);
                }
                if class.is_globally_routable() {
                    return Ok(());
                }
                Err(PolicyViolation::ForbiddenDestinationIp)
            }
        }
    }

    /// Validates an entire set of DNS-resolved socket addresses fail-closed:
    /// empty sets and mixed permitted + forbidden sets are both rejected.
    pub fn validate_resolved_addrs(
        &self,
        addrs: &[SocketAddr],
    ) -> Result<ValidatedDestination, PolicyViolation> {
        if addrs.is_empty() {
            return Err(PolicyViolation::EmptyDnsResult);
        }

        let mut permitted_count = 0usize;
        let mut first_violation: Option<PolicyViolation> = None;

        for addr in addrs {
            match self.validate_socket_addr(*addr) {
                Ok(()) => permitted_count += 1,
                Err(err) => {
                    if first_violation.is_none() {
                        first_violation = Some(err);
                    }
                }
            }
        }

        if let Some(err) = first_violation {
            if permitted_count > 0 && matches!(err, PolicyViolation::ForbiddenDestinationIp) {
                return Err(PolicyViolation::MixedDnsAnswers);
            }
            return Err(err);
        }

        Ok(ValidatedDestination {
            host: self.approved_host.clone(),
            port: self.approved_port,
            socket_addrs: addrs.to_vec(),
        })
    }
}

/// Proof-carrying validated destination set created only by `DestinationPolicy::validate_resolved_addrs`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ValidatedDestination {
    host: String,
    port: u16,
    socket_addrs: Vec<SocketAddr>,
}

impl ValidatedDestination {
    /// Returns the validated hostname or literal IP.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// Returns the validated port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Returns the validated non-empty list of socket addresses permitted for dialing.
    pub fn socket_addrs(&self) -> &[SocketAddr] {
        &self.socket_addrs
    }
}
