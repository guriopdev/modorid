use std::collections::HashMap;
use std::net::{Ipv6Addr, SocketAddr, SocketAddrV6};

use modorid_transport::{BoxFuture, TransportSecurityMode};

use crate::error::DiscoveryError;
use crate::fallback::{LaneSecurityPolicy, TransportLane};

/// Default QUIC mirroring port on Wi-Fi Direct and LAN carriers.
pub const DEFAULT_MIRROR_PORT: u16 = 27183;

/// Returns `true` iff `ip` lies strictly inside IPv6 link-local range `fe80::/10` (RFC 4291).
pub fn is_link_local_ipv6(ip: &Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xFFC0) == 0xFE80
}

/// Parses and validates a scoped link-local IPv6 peer address (`fe80::/10` with `%scope_id`).
///
/// Supported forms:
/// - `[fe80::1%12]:27183`
/// - `[fe80::1%wlan0]:27183`
/// - `fe80::1%12` (uses `default_port`)
/// - `fe80::1%wlan0` (uses `default_port`)
///
/// Rejects non-link-local addresses, multicast, loopback, unspecified, missing/zero/unknown scope
/// IDs, zero ports, IPv4 addresses, and malformed syntax. Error messages avoid echoing raw input
/// (`T-08`).
pub fn parse_link_local_v6_peer(
    input: &str,
    default_port: u16,
    scope_lookup: impl Fn(&str) -> Option<u32>,
) -> Result<SocketAddrV6, DiscoveryError> {
    let trimmed = input.trim();
    if trimmed.is_empty() {
        return Err(DiscoveryError::InvalidLinkLocalIpv6(
            "address must not be empty".to_owned(),
        ));
    }

    let (addr_with_scope, port) = if let Some(rest) = trimmed.strip_prefix('[') {
        let Some((inside, after_bracket)) = rest.split_once(']') else {
            return Err(DiscoveryError::InvalidLinkLocalIpv6(
                "unclosed IPv6 bracket".to_owned(),
            ));
        };
        let Some(port_str) = after_bracket.strip_prefix(':') else {
            return Err(DiscoveryError::InvalidLinkLocalIpv6(
                "bracketed IPv6 address must include :port".to_owned(),
            ));
        };
        if port_str.is_empty() || !port_str.bytes().all(|b| b.is_ascii_digit()) {
            return Err(DiscoveryError::InvalidLinkLocalIpv6(
                "invalid port syntax".to_owned(),
            ));
        }
        let parsed_port: u16 = port_str.parse().map_err(|_| {
            DiscoveryError::InvalidLinkLocalIpv6("port out of range".to_owned())
        })?;
        if parsed_port == 0 {
            return Err(DiscoveryError::InvalidLinkLocalIpv6(
                "port must be non-zero".to_owned(),
            ));
        }
        (inside, parsed_port)
    } else {
        if trimmed.contains('[') || trimmed.contains(']') {
            return Err(DiscoveryError::InvalidLinkLocalIpv6(
                "malformed IPv6 brackets".to_owned(),
            ));
        }
        if default_port == 0 {
            return Err(DiscoveryError::InvalidLinkLocalIpv6(
                "default port must be non-zero".to_owned(),
            ));
        }
        (trimmed, default_port)
    };

    let Some((ip_str, scope_str)) = addr_with_scope.split_once('%') else {
        return Err(DiscoveryError::InvalidLinkLocalIpv6(
            "missing required %scope_id zone identifier".to_owned(),
        ));
    };
    if scope_str.is_empty() || scope_str.contains('%') {
        return Err(DiscoveryError::InvalidLinkLocalIpv6(
            "invalid %scope_id zone identifier".to_owned(),
        ));
    }

    let ip: Ipv6Addr = ip_str.parse().map_err(|_| {
        DiscoveryError::InvalidLinkLocalIpv6("address is not valid IPv6".to_owned())
    })?;
    if !is_link_local_ipv6(&ip) {
        return Err(DiscoveryError::InvalidLinkLocalIpv6(
            "address is not in link-local fe80::/10".to_owned(),
        ));
    }

    let scope_id = if scope_str.bytes().all(|b| b.is_ascii_digit()) {
        let id: u32 = scope_str.parse().map_err(|_| {
            DiscoveryError::InvalidLinkLocalIpv6("numeric scope_id out of range".to_owned())
        })?;
        if id == 0 {
            return Err(DiscoveryError::InvalidLinkLocalIpv6(
                "scope_id must be non-zero".to_owned(),
            ));
        }
        id
    } else {
        let id = scope_lookup(scope_str).ok_or_else(|| {
            DiscoveryError::InvalidLinkLocalIpv6("unknown interface name in scope_id".to_owned())
        })?;
        if id == 0 {
            return Err(DiscoveryError::InvalidLinkLocalIpv6(
                "resolved interface scope_id must be non-zero".to_owned(),
            ));
        }
        id
    };

    Ok(SocketAddrV6::new(ip, port, 0, scope_id))
}

/// Resolved peer socket paired with its carrier lane and enforced security mode (`CON-04`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerEndpoint {
    pub addr: SocketAddr,
    pub lane: TransportLane,
    pub security_mode: TransportSecurityMode,
}

impl PeerEndpoint {
    /// Creates a peer endpoint after enforcing `CON-04` lane security policy.
    pub fn new(
        addr: SocketAddr,
        lane: TransportLane,
        security_mode: TransportSecurityMode,
    ) -> Result<Self, DiscoveryError> {
        LaneSecurityPolicy::validate(lane, security_mode)?;
        Ok(Self {
            addr,
            lane,
            security_mode,
        })
    }
}

/// Resolves an authenticated `peer_id` into a concrete socket endpoint.
pub trait PeerEndpointResolver: Send + Sync {
    /// Resolves `peer_id` to its transport endpoint while enforcing `CON-04`.
    fn resolve(&self, peer_id: &str) -> BoxFuture<'_, Result<PeerEndpoint, DiscoveryError>>;
}

/// Deterministic static endpoint resolver for tests and explicit local configuration.
#[derive(Debug, Clone, Default)]
pub struct StaticPeerResolver {
    endpoints: HashMap<String, PeerEndpoint>,
}

impl StaticPeerResolver {
    /// Constructs a resolver containing a single validated peer endpoint.
    pub fn single(
        peer_id: impl Into<String>,
        endpoint: PeerEndpoint,
    ) -> Result<Self, DiscoveryError> {
        Self::from_entries([(peer_id.into(), endpoint)])
    }

    /// Constructs a resolver from pre-configured entries, validating every entry against `CON-04`.
    pub fn from_entries(
        entries: impl IntoIterator<Item = (String, PeerEndpoint)>,
    ) -> Result<Self, DiscoveryError> {
        let mut endpoints = HashMap::new();
        for (peer_id, endpoint) in entries {
            LaneSecurityPolicy::validate(endpoint.lane, endpoint.security_mode)?;
            endpoints.insert(peer_id, endpoint);
        }
        Ok(Self { endpoints })
    }
}

impl PeerEndpointResolver for StaticPeerResolver {
    fn resolve(&self, peer_id: &str) -> BoxFuture<'_, Result<PeerEndpoint, DiscoveryError>> {
        let found = self.endpoints.get(peer_id).cloned();
        Box::pin(async move {
            let endpoint = found.ok_or(DiscoveryError::PeerNotFound)?;
            LaneSecurityPolicy::validate(endpoint.lane, endpoint.security_mode)?;
            Ok(endpoint)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn lookup(name: &str) -> Option<u32> {
        match name {
            "wlan0" => Some(7),
            "Wi-Fi Direct Virtual Adapter" => Some(19),
            "zero_if" => Some(0),
            _ => None,
        }
    }

    #[test]
    fn parses_valid_scoped_link_local_ipv6_addresses() {
        let a = parse_link_local_v6_peer("[fe80::1%12]:27183", DEFAULT_MIRROR_PORT, lookup).unwrap();
        assert_eq!(a.ip(), &"fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(a.port(), 27183);
        assert_eq!(a.scope_id(), 12);

        let b =
            parse_link_local_v6_peer("[fe80::1%wlan0]:27183", DEFAULT_MIRROR_PORT, lookup).unwrap();
        assert_eq!(b.ip(), &"fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(b.port(), 27183);
        assert_eq!(b.scope_id(), 7);

        let c = parse_link_local_v6_peer("fe80::1%12", 29000, lookup).unwrap();
        assert_eq!(c.ip(), &"fe80::1".parse::<Ipv6Addr>().unwrap());
        assert_eq!(c.port(), 29000);
        assert_eq!(c.scope_id(), 12);

        let d = parse_link_local_v6_peer("fe80::1%Wi-Fi Direct Virtual Adapter", 27183, lookup)
            .unwrap();
        assert_eq!(d.scope_id(), 19);

        assert!(is_link_local_ipv6(&"fe80::1".parse().unwrap()));
        assert!(is_link_local_ipv6(&"febf::1".parse().unwrap()));
        assert!(!is_link_local_ipv6(&"fec0::1".parse().unwrap()));
        assert!(!is_link_local_ipv6(&"fe7f::1".parse().unwrap()));
    }

    #[test]
    fn rejects_non_link_local_missing_scope_zero_port_and_malformed_inputs() {
        let invalid = [
            "",
            "2001:db8::1",
            "[2001:db8::1%12]:27183",
            "::1",
            "[::1%1]:27183",
            "ff02::1",
            "[ff02::1%1]:27183",
            "[fe80::1]:27183",
            "[fe80::1%0]:27183",
            "[fe80::1%zero_if]:27183",
            "[fe80::1%unknown]:27183",
            "[fe80::1%12]:0",
            "[fe80::1%12]:notaport",
            "[fe80::1%12]",
            "fe80::1%1%2",
            "fe80::1%",
            "[fe80::1%12",
            "192.168.1.5",
            "192.168.1.5:27183",
        ];

        for input in invalid {
            assert!(
                matches!(
                    parse_link_local_v6_peer(input, DEFAULT_MIRROR_PORT, lookup),
                    Err(DiscoveryError::InvalidLinkLocalIpv6(_))
                ),
                "expected rejection for {input:?}"
            );
        }

        assert!(matches!(
            parse_link_local_v6_peer("fe80::1%12", 0, lookup),
            Err(DiscoveryError::InvalidLinkLocalIpv6(_))
        ));
    }

    #[tokio::test]
    async fn static_resolver_enforces_con04() {
        let addr = SocketAddr::V6(
            parse_link_local_v6_peer("[fe80::1%12]:27183", DEFAULT_MIRROR_PORT, lookup).unwrap(),
        );
        assert_eq!(
            PeerEndpoint::new(
                addr,
                TransportLane::WifiDirectP2p,
                TransportSecurityMode::InsecureLanDevOnly,
            )
            .unwrap_err(),
            DiscoveryError::PlaintextFallbackRefused
        );
        assert_eq!(
            StaticPeerResolver::single(
                "peer-one",
                PeerEndpoint {
                    addr,
                    lane: TransportLane::LanFallback,
                    security_mode: TransportSecurityMode::LoopbackOnly,
                },
            )
            .unwrap_err(),
            DiscoveryError::PlaintextFallbackRefused
        );

        let ep = PeerEndpoint::new(
            addr,
            TransportLane::WifiDirectP2p,
            TransportSecurityMode::Tls13Pinned,
        )
        .unwrap();
        let resolver = StaticPeerResolver::single("peer-one", ep.clone()).unwrap();
        assert_eq!(resolver.resolve("peer-one").await.unwrap(), ep);
        assert_eq!(
            resolver.resolve("missing").await.unwrap_err(),
            DiscoveryError::PeerNotFound
        );
    }
}
