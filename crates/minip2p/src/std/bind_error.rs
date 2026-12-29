//! Why an [`EndpointBuilder`](super::EndpointBuilder) could not become an
//! [`Endpoint`](super::Endpoint).
//!
//! A bind error describes a failure before any event is polled, and names
//! what failed: a transport, a capability, or the options themselves. What
//! fails later is a runtime [`Error`](super::Error) or a capability failure
//! event, never one of these.

use minip2p_core::platform::{EntropyError, IoErrorKind};
use minip2p_core::{Multiaddr, MultiaddrError};
#[cfg(feature = "tcp")]
use minip2p_transport::ConnectionNamespace;
use minip2p_transport::{InvalidLimit, TransportError, TransportSetError};

#[cfg(any(feature = "discovery", feature = "mdns"))]
use crate::DiscoveryConfigError;
#[cfg(feature = "pubsub")]
use crate::GossipsubConfigError;
#[cfg(feature = "autonat")]
use crate::NatConfigError;
use crate::SwarmError;
use crate::setup::SetupError;
#[cfg(feature = "mdns")]
use crate::{MdnsConfigError, MdnsError};
#[cfg(feature = "relay-server")]
use crate::{RelayServerAddressError, RelayServerConfigError};
#[cfg(feature = "quic")]
use minip2p_quic::QuicBindError;

/// An IP address family.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub enum IpFamily {
    /// IPv4.
    Ipv4,
    /// IPv6.
    Ipv6,
}

impl core::fmt::Display for IpFamily {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::Ipv4 => "IPv4",
            Self::Ipv6 => "IPv6",
        })
    }
}

/// A mistake in the Endpoint's own options: its listen addresses, the
/// transports they select, and what those transports present.
///
/// The listen setters ([`listen_on`](super::EndpointBuilder::listen_on) and
/// friends) return this as soon as an address is added;
/// [`bind`](super::EndpointBuilder::bind) wraps it in [`BindError::Options`]
/// for mistakes only the whole set of options reveals.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum EndpointOptionsError {
    /// A listen address is not a multiaddr at all.
    #[error("`{addr}` is not a multiaddr: {error}")]
    InvalidListenAddress {
        /// The address as given.
        addr: String,
        /// Why it does not parse.
        error: MultiaddrError,
    },
    /// A listen address is a multiaddr, but not one the Endpoint can listen
    /// on.
    #[error("`{addr}` is not a supported listen address; expected {expected}")]
    UnsupportedListenShape {
        /// The rejected address.
        addr: Multiaddr,
        /// What a listen address must look like instead.
        expected: &'static str,
    },
    /// No listen address selects a transport, so the endpoint could neither
    /// dial nor be reached.
    #[error(
        "an endpoint needs at least one transport to bind; add a listen address with \
         EndpointBuilder::listen_on or listen_default"
    )]
    NoTransport,
    /// A QUIC listen address for a family whose socket is already named: QUIC
    /// binds one socket per family, serving at most one `/quic-v1` and one
    /// `/quic-v1/webtransport` address on the same host and port.
    #[error(
        "QUIC listens on one socket per IP family (one /quic-v1 and one /quic-v1/webtransport \
         address on the same host and port); `{addr}` repeats {family}"
    )]
    DuplicateQuicFamily {
        /// The rejected address.
        addr: Multiaddr,
        /// The family it repeats.
        family: IpFamily,
    },
    /// [`TcpConfig::namespace`](crate::TcpConfig) is not a TCP namespace, so
    /// TCP connection ids would route to the wrong transport.
    #[cfg(feature = "tcp")]
    #[error(
        "a TCP transport must allocate in a TCP namespace, not {namespace}; see TcpConfig::namespace"
    )]
    TcpNamespace {
        /// The configured namespace.
        namespace: ConnectionNamespace,
    },
    /// The selected transports conflict with each other in the transport
    /// set (two claiming one connection namespace, say).
    #[error("the endpoint's transports conflict: {0}")]
    TransportConflict(TransportSetError),
    /// A TCP or circuit limit cannot work: see
    /// [`TcpConfig::validate`](crate::TcpConfig) and
    /// [`CircuitLimits::validate`](crate::CircuitLimits).
    #[error(transparent)]
    InvalidLimit(InvalidLimit),
    /// The endpoint's post-quantum policy
    /// ([`pq_kex_policy`](super::EndpointBuilder::pq_kex_policy),
    /// [`pq_auth_policy`](super::EndpointBuilder::pq_auth_policy)) cannot be
    /// enforced: `PqAuthPolicy::Require` without `PqKexPolicy::Require`, a
    /// `Require` without this crate's `pq` feature, or
    /// `PqAuthPolicy::Require` with an explicit classical identity.
    #[error(
        "endpoint post-quantum policy: {0}; see EndpointBuilder::pq_kex_policy and pq_auth_policy"
    )]
    PqPolicy(minip2p_core::PqPolicyError),
    /// `PqAuthPolicy::Require` with a `/webtransport` listen address:
    /// browsers cannot present a post-quantum certificate.
    #[cfg(feature = "quic")]
    #[error(
        "`{addr}` is a WebTransport listen address, which PqAuthPolicy::Require refuses: \
         browsers cannot prove a post-quantum identity"
    )]
    PqAuthWebTransport {
        /// The rejected address.
        addr: Multiaddr,
    },
    /// Queued inbound streams could exhaust finite shared QUIC receive credit.
    #[cfg(feature = "quic")]
    #[error(
        "QUIC connection_receive_window (limits.quic.connectionReceiveWindow) must be unlimited \
         when protocol_with_inbound_limit (inboundStreamLimits) is set; queued streams can \
         otherwise exhaust connection credit"
    )]
    InboundLimitWithFiniteQuicWindow,
    /// The PEM given to
    /// [`webtransport_certificate_pem`](super::EndpointBuilder::webtransport_certificate_pem)
    /// is unusable: no certificate, no private key, more than one key, or a
    /// malformed section.
    #[cfg(feature = "quic")]
    #[error("WebTransport certificate PEM: {problem}")]
    WebTransportCertificatePem {
        /// What is wrong with it.
        problem: String,
    },
    /// A WebTransport certificate was configured, but no listen address
    /// would serve it.
    #[cfg(feature = "quic")]
    #[error(
        "a WebTransport certificate was configured, but no listen address is \
         `/ip4|ip6/udp/<port>/quic-v1/webtransport`; add one with EndpointBuilder::listen_on"
    )]
    WebTransportCertificateWithoutListener,
    /// A QUIC network interface was configured, but no QUIC listener or
    /// relay-mesh backbone would use it.
    #[cfg(feature = "quic")]
    #[error(
        "a QUIC network interface was configured, but no QUIC listener or relay-mesh backbone \
         is enabled; add a QUIC listen address with EndpointBuilder::listen_on or listen_default"
    )]
    QuicInterfaceWithoutListener,
    /// Relay-server announce addresses were configured without enabling the
    /// relay server.
    #[cfg(feature = "relay-server")]
    #[error(
        "relay-server announce addresses were configured, but the relay server is not \
         enabled; call EndpointBuilder::relay_server or relay_server_config"
    )]
    RelayAnnounceWithoutServer,
    /// A relay mesh was configured without enabling the relay server.
    #[cfg(all(feature = "relay-server", feature = "quic"))]
    #[error(
        "a relay mesh was configured, but the relay server is not enabled; call \
         EndpointBuilder::relay_server or relay_server_config"
    )]
    RelayMeshWithoutServer,
    /// The relay-mesh backbone identity is the endpoint's own: links between
    /// nodes that share one peer id would replace each other.
    #[cfg(all(feature = "relay-server", feature = "quic"))]
    #[error(
        "the relay-mesh backbone identity must differ from the endpoint's identity, which \
         every mesh node shares; give each node a backbone key of its own"
    )]
    RelayMeshPublicIdentity,
    /// `PqAuthPolicy::Require` with a classical relay-mesh backbone
    /// identity, which backbone peers requiring post-quantum
    /// authentication would refuse.
    #[cfg(all(feature = "relay-server", feature = "quic"))]
    #[error(
        "PqAuthPolicy::Require needs a post-quantum (hybrid) relay-mesh backbone identity; \
         generate it with Keypair::generate_hybrid"
    )]
    RelayMeshClassicalIdentity,
    /// A relay-mesh member's address is not one the backbone can dial.
    #[cfg(all(feature = "relay-server", feature = "quic"))]
    #[error(
        "relay-mesh member `{addr}` is not a backbone address; expected \
         `/ip4|ip6/<ip>/udp/<port>/quic-v1/p2p/<backbone peer id>`"
    )]
    RelayMeshMember {
        /// The rejected member.
        addr: minip2p_core::PeerAddr,
    },
}

/// A failure turning [`EndpointBuilder`](super::EndpointBuilder) options into
/// a running [`Endpoint`](super::Endpoint).
///
/// Each variant names what failed and carries that part's own typed error,
/// so a caller can tell a configuration mistake (fix the options) from an
/// environment failure (a port in use, say).
#[derive(Debug, thiserror::Error)]
#[non_exhaustive]
pub enum BindError {
    /// The Endpoint's own options are inconsistent.
    #[error(transparent)]
    Options(#[from] EndpointOptionsError),
    /// The swarm refused the configuration (a reserved protocol id, say).
    #[error("swarm configuration: {0}")]
    Swarm(#[from] SwarmError),
    /// The operating system's entropy source failed while seeding a
    /// capability (Gossipsub, mDNS, NAT jitter).
    #[error("entropy: {0}")]
    Entropy(EntropyError),
    /// The NAT configuration cannot run on this endpoint: no relay or
    /// AutoNAT server, a reservation without a relay, or relays with DCUtR
    /// on an endpoint without QUIC.
    #[cfg(feature = "autonat")]
    #[error("NAT configuration: {0}")]
    NatConfig(NatConfigError),
    /// The signed-beacon or peer-book configuration is invalid.
    #[cfg(any(feature = "discovery", feature = "mdns"))]
    #[error("discovery configuration: {0}")]
    Discovery(DiscoveryConfigError),
    /// The relay server's configuration is invalid.
    #[cfg(feature = "relay-server")]
    #[error("relay-server configuration: {0}")]
    RelayServer(RelayServerConfigError),
    /// A relay-server announce address does not fit this endpoint's
    /// identity, or its `/certhash` does not fit the WebTransport
    /// certificate mode.
    #[cfg(feature = "relay-server")]
    #[error("relay-server announce address: {0}")]
    RelayServerAnnounce(Box<RelayServerAddressError>),
    /// The Gossipsub configuration is invalid.
    #[cfg(feature = "pubsub")]
    #[error("gossipsub configuration: {0}")]
    Gossipsub(GossipsubConfigError),
    /// The mDNS configuration is invalid.
    #[cfg(feature = "mdns")]
    #[error("mDNS configuration: {0}")]
    Mdns(MdnsConfigError),
    /// mDNS could not list the network interfaces, or is unsupported here.
    ///
    /// An interface whose sockets cannot be set up is an
    /// `EndpointEvent::MdnsFailed` instead.
    #[cfg(feature = "mdns")]
    #[error("mDNS sockets: {0}")]
    MdnsSocket(MdnsError),
    /// The QUIC transport could not be built.
    #[cfg(feature = "quic")]
    #[error("QUIC transport: {0}")]
    Quic(QuicBindError),
    /// The relay-mesh backbone's QUIC transport could not be built (its
    /// port in use, say).
    #[cfg(all(feature = "relay-server", feature = "quic"))]
    #[error("relay-mesh backbone QUIC transport: {0}")]
    RelayMesh(QuicBindError),
    /// The public identity could not sign this node's relay-mesh member
    /// proof.
    #[cfg(all(feature = "relay-server", feature = "quic"))]
    #[error("relay-mesh member proof: {0}")]
    Signing(minip2p_identity::SignError),
    /// A transport could not start listening (a TCP listener's port in use,
    /// say).
    #[error("listen: {0}")]
    Listen(TransportError),
    /// The platform refused the readiness poll the endpoint waits on.
    #[error("{operation} failed ({kind}): {detail}")]
    ReadinessPoll {
        /// What the endpoint was doing.
        operation: &'static str,
        /// What kind of failure the platform reported.
        kind: IoErrorKind,
        /// The platform's own description, for diagnostics.
        detail: String,
    },
    /// An internal construction invariant failed: a configuration that was
    /// already validated was rejected. A bug, not a caller mistake.
    #[error("endpoint construction invariant violated: {reason}")]
    Invariant {
        /// Which invariant.
        reason: &'static str,
    },
}

impl From<SetupError> for BindError {
    fn from(error: SetupError) -> Self {
        match error {
            SetupError::Entropy(error) => Self::Entropy(error),
            SetupError::Swarm(error) => Self::Swarm(error),
            #[cfg(feature = "autonat")]
            SetupError::NatConfig(error) => Self::NatConfig(error),
            #[cfg(feature = "pubsub")]
            SetupError::Gossipsub(error) => Self::Gossipsub(error),
            #[cfg(feature = "discovery")]
            SetupError::Topic(_) => Self::Invariant {
                reason: "validated discovery topic was rejected by pubsub",
            },
            #[cfg(any(feature = "discovery", feature = "mdns"))]
            SetupError::Discovery(error) => Self::Discovery(error),
            #[cfg(feature = "mdns")]
            SetupError::Mdns(error) => Self::Mdns(error),
            #[cfg(feature = "relay-server")]
            SetupError::RelayServer(error) => Self::RelayServer(error),
            #[cfg(feature = "relay-server")]
            SetupError::RelayServerAnnounce(error) => Self::RelayServerAnnounce(error),
        }
    }
}

impl BindError {
    pub(crate) fn readiness_poll(operation: &'static str, error: &std::io::Error) -> Self {
        Self::ReadinessPoll {
            operation,
            kind: error.kind().into(),
            detail: error.to_string(),
        }
    }
}
