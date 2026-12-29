//! Synchronous QUIC transport adapter for minip2p, on the quinn-proto engine
//! with rustls (ring) for libp2p TLS.
//!
//! Implements [`Transport`] with a poll-driven, non-blocking UDP socket,
//! driven through quinn-udp for segmentation and receive offload, ECN and
//! packet info where the platform has them. The engine owns no I/O: the
//! adapter feeds it datagrams and a time sample, and sends what it produces.
//! No async runtime required.
//!
//! `has_pending_writes` (what `Endpoint::flush` waits on) counts stream
//! bytes and FINs until the engine takes them, and a FIN until the peer
//! acknowledged it (`Finished`, which covers every byte before it). Bytes on
//! a stream left open are best effort past that: quinn-proto exposes no
//! count of the stream data it still holds for congestion control, pacing or
//! peer credit. To deliver everything, close the write side before flushing.

use std::collections::{BTreeSet, HashMap};
use std::net::{IpAddr, SocketAddr, UdpSocket};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::BytesMut;
use minip2p_core::platform::{Deadline, IoErrorKind, Now};
use minip2p_core::{Multiaddr, PeerAddr, PeerId, Protocol, validate_pq_policy};
use minip2p_identity::Keypair;
use minip2p_transport::mio::{self, Interest, Registry, Waker, event::Event};
use minip2p_transport::{
    Bytes, ConnectionEndpoint, ConnectionId, ConnectionNamespace, PollSource, StreamId, TokenSpace,
    Transport, TransportError, TransportEvent, UnsettledConnections,
};
use quinn_proto::crypto::rustls::{QuicClientConfig, QuicServerConfig};
use quinn_proto::{
    ClientConfig, ConnectionHandle, ConnectionIdGenerator, DatagramEvent, EndpointConfig,
    IdleTimeout, Incoming, InvalidCid, RandomConnectionIdGenerator, ServerConfig, TransportConfig,
    ValidationTokenConfig, VarInt, congestion,
};
use socket2::{Domain, Protocol as SocketProtocol, Socket as RawSocket, Type};

#[cfg(test)]
mod admission_tests;
#[cfg(test)]
mod alpn_tests;
mod close_window;
mod config;
mod connection;
mod diagnostics;
mod error;
mod interface;
#[cfg(feature = "pq")]
mod pq_kx;
#[cfg(feature = "pq")]
mod pq_sig;
#[cfg(test)]
mod recv_batch_tests;
mod rotation;
mod socket;
#[cfg(test)]
mod socket_tests;
#[cfg(test)]
mod stream_send_tests;
#[cfg(test)]
mod stream_tests;
#[cfg(test)]
mod test_peer;
mod tls;
mod webtransport;
#[cfg(test)]
mod webtransport_tests;
#[cfg(test)]
mod write_fairness_tests;

pub use config::{
    CongestionController, QuicLimits, QuicNamespaces, QuicNodeConfig, WebTransportCertificates,
};
#[cfg(feature = "diagnostics")]
pub use diagnostics::{
    ConnectionDiagnostics, DatagramCounters, SocketBuffers, datagram_counters, socket_buffers,
};
pub use error::{QuicBindError, QuicTlsStage, WebTransportCertificateError};
/// The post-quantum policies of [`QuicNodeConfig::pq_kex`] and
/// [`QuicNodeConfig::pq_auth`], and why [`QuicTransport::bind`] may refuse
/// them.
pub use minip2p_core::{PqAuthPolicy, PqKexPolicy, PqPolicyError};
/// The DER types [`WebTransportCertificates::Provided`] takes, including PEM
/// parsing (`pem::PemObject`).
pub use rustls::pki_types;
pub use tls::kx_groups as tls_kx_groups;

use connection::{Cx, QuicConnection};
use diagnostics::{ConnectionCounters, DatagramTally};
use interface::{InterfaceGuard, LinkState};
use rotation::Certificates;
pub use rotation::WebTransportCertificateHandle;
use rustls::pki_types::{CertificateDer, PrivateKeyDer};
use socket::{Received, Socket, Sockets};
use tls::{HostTime, TlsIdentity};

/// How long a Retry token stays valid.
///
/// It must outlive the longest round trip a dial can still succeed with: the
/// Endpoint's connect deadline is 30 s, and on a bloated link the smoothed RTT
/// can pass 10 s (#471). The token is bound to the client's address, so a long
/// lifetime costs little.
const RETRY_TOKEN_LIFETIME: Duration = Duration::from_secs(60);
/// Server name every dial presents; libp2p peers authenticate by certificate,
/// not by name.
const SERVER_NAME: &str = "l";
/// Maximum UDP datagrams drained from the socket per `poll()` call.
///
/// Bounding the drain keeps a packet flood from starving the connection
/// timers (loss recovery, idle timeouts) that only run after the recv loop.
/// A batch that hits the bound reports `Deadline::IMMEDIATE`, so the driver
/// polls again at once: no fresh readiness edge will announce the leftovers.
const MAX_DATAGRAMS_PER_POLL: usize = 128;
/// Largest UDP payload a single datagram can carry.
const RECV_BUFFER_SIZE: usize = 65_535;

/// Parses a QUIC multiaddr into (host protocol, port), validating the /host/udp/port/quic-v1 shape.
fn extract_quic_host_and_port(
    multiaddr: &Multiaddr,
    context: &'static str,
) -> Result<(Protocol, u16), TransportError> {
    if !multiaddr.is_quic_transport() {
        return Err(TransportError::InvalidAddress {
            context,
            reason: "expected /<host>/udp/<port>/quic-v1".into(),
        });
    }

    let protocols = multiaddr.protocols();

    let host = protocols
        .first()
        .ok_or_else(|| TransportError::InvalidAddress {
            context,
            reason: "missing host component".into(),
        })?;

    let port = match protocols.get(1) {
        Some(Protocol::Udp(port)) => *port,
        _ => {
            return Err(TransportError::InvalidAddress {
                context,
                reason: "missing udp port".into(),
            });
        }
    };

    Ok((host.clone(), port))
}

/// The `/<host>/udp/<port>/quic-v1` socket address of a `quic-v1` or a
/// WebTransport address, and whether it was the WebTransport one. Certhashes
/// are ignored: they name a certificate, not a socket.
fn listen_shape(multiaddr: &Multiaddr) -> Option<(Multiaddr, bool)> {
    if multiaddr.is_quic_transport() {
        return Some((multiaddr.clone(), false));
    }
    let base = multiaddr.protocols().get(..3)?;
    multiaddr
        .is_webtransport()
        .then(|| (Multiaddr::from_protocols(base.to_vec()), true))
}

/// The WebTransport listen address of a bound `quic-v1` address, carrying
/// the current certhashes.
fn webtransport_multiaddr(quic: Multiaddr, certhashes: &[minip2p_core::Multihash]) -> Multiaddr {
    let mut addr = quic;
    addr.push(Protocol::WebTransport);
    for hash in certhashes {
        addr.push(Protocol::Certhash(*hash));
    }
    addr
}

/// Like `extract_quic_host_and_port` but only accepts IP hosts (rejects DNS -- DNS is dial-only).
fn extract_listen_socket_addr(
    multiaddr: &Multiaddr,
    context: &'static str,
) -> Result<SocketAddr, TransportError> {
    let (host, port) = extract_quic_host_and_port(multiaddr, context)?;

    let ip = match host {
        Protocol::Ip4(bytes) => IpAddr::from(bytes),
        Protocol::Ip6(bytes) => IpAddr::from(bytes),
        Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) => {
            return Err(TransportError::InvalidAddress {
                context,
                reason: "listen requires /ip4 or /ip6 host (dns names are dial-only)".into(),
            });
        }
        _ => {
            return Err(TransportError::InvalidAddress {
                context,
                reason: "missing host component".into(),
            });
        }
    };

    Ok(SocketAddr::new(ip, port))
}

/// The socket address a QUIC dial or raw UDP send targets.
///
/// Only `/ip4` and `/ip6` hosts are accepted. Name resolution blocks, so it
/// never happens here: the std `Endpoint` resolves `/dns*` candidates off its
/// driver thread, and a direct caller must resolve the name itself first.
fn dial_socket_addr(
    multiaddr: &Multiaddr,
    context: &'static str,
) -> Result<SocketAddr, TransportError> {
    let (host, port) = extract_quic_host_and_port(multiaddr, context)?;

    match host {
        Protocol::Ip4(bytes) => Ok(SocketAddr::new(IpAddr::from(bytes), port)),
        Protocol::Ip6(bytes) => Ok(SocketAddr::new(IpAddr::from(bytes), port)),
        Protocol::Dns(_) | Protocol::Dns4(_) | Protocol::Dns6(_) => {
            Err(TransportError::InvalidAddress {
                context,
                reason: format!(
                    "{multiaddr} names a host; resolve it to /ip4 or /ip6 first \
                     (the QUIC transport does not resolve names)"
                ),
            })
        }
        _ => Err(TransportError::InvalidAddress {
            context,
            reason: "missing host component".into(),
        }),
    }
}

/// Validates that the requested listen address matches the already-bound UDP socket.
fn ensure_listen_matches_bound_socket(
    requested: SocketAddr,
    bound: SocketAddr,
) -> Result<(), TransportError> {
    if requested == bound {
        return Ok(());
    }

    Err(TransportError::InvalidAddress {
        context: "listen address",
        reason: format!(
            "listen address {requested} does not match bound socket {bound}; use the bound local_addr()"
        ),
    })
}

/// Converts a socket address to a /ipX/udp/port/quic-v1 multiaddr.
fn socket_addr_to_multiaddr(addr: SocketAddr) -> Multiaddr {
    match addr {
        SocketAddr::V4(v4) => Multiaddr::from_protocols(vec![
            Protocol::Ip4(v4.ip().octets()),
            Protocol::Udp(v4.port()),
            Protocol::QuicV1,
        ]),
        SocketAddr::V6(v6) => Multiaddr::from_protocols(vec![
            Protocol::Ip6(v6.ip().octets()),
            Protocol::Udp(v6.port()),
            Protocol::QuicV1,
        ]),
    }
}

/// The engine's transport parameters for `limits`, every default the
/// adapter relies on set explicitly.
fn transport_config(limits: &QuicLimits) -> Result<TransportConfig, QuicBindError> {
    let invalid = |field, requirement| QuicBindError::InvalidLimit { field, requirement };
    if limits.max_pending_datagrams == 0 {
        return Err(invalid(
            "max_pending_datagrams",
            "must be greater than zero",
        ));
    }
    if limits.max_pending_bytes_per_stream == 0 {
        return Err(invalid(
            "max_pending_bytes_per_stream",
            "must be greater than zero",
        ));
    }
    if limits.max_pending_connection_bytes <= limits.control_stream_reserve_bytes {
        return Err(invalid(
            "control_stream_reserve_bytes",
            "must be less than max_pending_connection_bytes",
        ));
    }
    if limits.idle_timeout_ms == 0 {
        return Err(invalid("idle_timeout_ms", "must be greater than zero"));
    }
    if limits.webtransport_handshake_timeout_ms == 0 {
        return Err(invalid(
            "webtransport_handshake_timeout_ms",
            "must be greater than zero",
        ));
    }
    for (field, window) in [
        ("stream_receive_window", limits.stream_receive_window),
        (
            "connection_receive_window",
            limits.connection_receive_window,
        ),
        ("send_window", limits.send_window),
    ] {
        if window == 0 {
            return Err(invalid(field, "must be greater than zero"));
        }
    }
    if limits.packet_threshold < 3 {
        return Err(invalid("packet_threshold", "must be at least 3"));
    }
    if !(1.0..=10.0).contains(&limits.time_threshold) {
        return Err(invalid("time_threshold", "must be between 1.0 and 10.0"));
    }
    let too_large = |field| invalid(field, "is too large for QUIC");
    let var_int = |field, value: usize| {
        u64::try_from(value)
            .ok()
            .and_then(|value| VarInt::from_u64(value).ok())
            .ok_or_else(|| too_large(field))
    };
    let max_streams = VarInt::from_u64(limits.max_streams_per_connection)
        .map_err(|_bounds| too_large("max_streams_per_connection"))?;
    let idle_timeout =
        VarInt::from_u64(limits.idle_timeout_ms).map_err(|_bounds| too_large("idle_timeout_ms"))?;
    let stream_window = var_int("stream_receive_window", limits.stream_receive_window)?;
    let connection_window = if limits.connection_receive_window_is_unlimited() {
        VarInt::MAX
    } else {
        var_int(
            "connection_receive_window",
            limits.connection_receive_window,
        )?
    };
    let send_window =
        u64::try_from(limits.send_window).map_err(|_overflow| too_large("send_window"))?;

    let mut config = TransportConfig::default();
    config
        .congestion_controller_factory(congestion_factory(limits.congestion_controller, None))
        .packet_threshold(limits.packet_threshold)
        .time_threshold(limits.time_threshold)
        .stream_receive_window(stream_window)
        .receive_window(connection_window)
        .send_window(send_window)
        .max_concurrent_bidi_streams(max_streams)
        .max_concurrent_uni_streams(VarInt::from_u32(0))
        .datagram_receive_buffer_size(None)
        .crypto_buffer_size(CRYPTO_BUFFER_SIZE)
        .max_idle_timeout(Some(IdleTimeout::from(idle_timeout)))
        .keep_alive_interval(Some(Duration::from_millis(keepalive_interval_ms(
            limits.idle_timeout_ms,
        ))));
    Ok(config)
}

/// `controller`'s factory, applying `initial_window` (when given) to
/// controllers whose quinn default is 12,000 bytes (CUBIC and NewReno) while
/// preserving BBR's larger 240,000-byte default. Whichever it is stops
/// limiting a connection once that closes (see `close_window`).
fn congestion_factory(
    controller: CongestionController,
    initial_window: Option<u64>,
) -> Arc<dyn congestion::ControllerFactory + Send + Sync> {
    let factory: Arc<dyn congestion::ControllerFactory + Send + Sync> = match controller {
        CongestionController::Cubic => {
            let mut config = congestion::CubicConfig::default();
            if let Some(window) = initial_window {
                config.initial_window(window);
            }
            Arc::new(config)
        }
        CongestionController::NewReno => {
            let mut config = congestion::NewRenoConfig::default();
            if let Some(window) = initial_window {
                config.initial_window(window);
            }
            Arc::new(config)
        }
        CongestionController::Bbr => Arc::new(congestion::BbrConfig::default()),
    };
    Arc::new(close_window::CloseWindowFactory::new(factory))
}

/// Initial congestion window of a node whose libp2p handshake flight carries
/// an ML-DSA-65 certificate: thirty 1,200-byte datagrams.
///
/// quinn-proto 0.11 congestion-controls an Initial-space retransmission while
/// its loss probes go only to the Handshake space. When the first datagram of
/// such a node's ~15 KB server flight (the head of a two-packet hybrid
/// ServerHello) is lost, the dialer drops the Handshake packets it cannot yet
/// decrypt; they hold the reduced window, the ServerHello retransmission can
/// never be sent, and the handshake stalls until the idle timeout. Starting
/// at 36,000 bytes leaves room for it after a Cubic (×0.7) or NewReno (×0.5)
/// reduction. Exceeds RFC 9002's suggested ten datagrams, so only hybrid
/// nodes in `pq` builds use it; Ed25519 nodes keep quinn's default.
const ML_DSA_INITIAL_WINDOW: u64 = 30 * 1_200;

/// The initial congestion window override for `keypair`'s node, if any.
fn initial_window(keypair: &Keypair) -> Option<u64> {
    (cfg!(feature = "pq") && keypair.is_pq()).then_some(ML_DSA_INITIAL_WINDOW)
}

/// `config` with the congestion controller `limits` picks, started at the
/// initial window `keypair`'s handshake flights need.
fn with_initial_window(
    mut config: TransportConfig,
    limits: &QuicLimits,
    keypair: &Keypair,
) -> TransportConfig {
    if let Some(window) = initial_window(keypair) {
        config.congestion_controller_factory(congestion_factory(
            limits.congestion_controller,
            Some(window),
        ));
    }
    config
}

/// Out-of-order CRYPTO bytes a connection buffers per encryption level.
///
/// With `pq`, a hybrid node's handshake flight carries an ML-DSA-65
/// certificate and CertificateVerify plus a composite host signature, about
/// 14.5 KB in all, so a lost or reordered head packet can leave nearly the
/// whole flight buffered; 64 KiB keeps that clear of quinn's default 16 KiB
/// and `CRYPTO_BUFFER_EXCEEDED`. Without `pq`, quinn's default.
const CRYPTO_BUFFER_SIZE: usize = if cfg!(feature = "pq") {
    64 * 1024
} else {
    16 * 1024
};

/// Random bytes in each connection id the endpoint issues.
const CID_NONCE_LEN: usize = 6;
/// Keyed-hash bytes after the nonce, so the endpoint drops most short-header
/// packets whose id it never issued (all but about 1 in 65,536) instead of
/// answering them.
const CID_SIGNATURE_LEN: usize = 2;

/// The endpoint's connection ids: a random nonce and its keyed hash, eight
/// bytes like quinn-proto's default.
///
/// That default randomizes only three bytes, and `Endpoint::retry` draws a
/// Retry's source id without checking it against the ids live connections
/// hold, which the endpoint routes by first. With hundreds of connections
/// holding several ids each, a Retry id then matched a live one in about 4%
/// of 512-dial runs; the client's validated Initials went to that unrelated
/// connection, which dropped them, and the handshake stalled (#631). Six
/// random bytes make a match negligible.
struct CidGenerator {
    nonces: RandomConnectionIdGenerator,
    key: std::hash::RandomState,
}

impl CidGenerator {
    fn signature(&self, nonce: &[u8]) -> [u8; CID_SIGNATURE_LEN] {
        let hash = std::hash::BuildHasher::hash_one(&self.key, nonce).to_le_bytes();
        let mut signature = [0; CID_SIGNATURE_LEN];
        signature.copy_from_slice(&hash[..CID_SIGNATURE_LEN]);
        signature
    }
}

impl ConnectionIdGenerator for CidGenerator {
    fn generate_cid(&mut self) -> quinn_proto::ConnectionId {
        let nonce = self.nonces.generate_cid();
        let mut id = [0; CID_NONCE_LEN + CID_SIGNATURE_LEN];
        let (head, tail) = id.split_at_mut(CID_NONCE_LEN);
        head.copy_from_slice(&nonce);
        tail.copy_from_slice(&self.signature(&nonce));
        quinn_proto::ConnectionId::new(&id)
    }

    fn validate(&self, cid: &quinn_proto::ConnectionId) -> Result<(), InvalidCid> {
        match cid.split_at_checked(CID_NONCE_LEN) {
            Some((nonce, signature)) if signature == self.signature(nonce) => Ok(()),
            _ => Err(InvalidCid),
        }
    }

    fn cid_len(&self) -> usize {
        CID_NONCE_LEN + CID_SIGNATURE_LEN
    }

    fn cid_lifetime(&self) -> Option<Duration> {
        None
    }
}

fn cid_generator() -> Box<dyn ConnectionIdGenerator> {
    Box::new(CidGenerator {
        nonces: RandomConnectionIdGenerator::new(CID_NONCE_LEN),
        key: std::hash::RandomState::new(),
    })
}

/// Bytes of received QUIC datagrams a WebTransport-serving connection
/// buffers. Datagrams are not served: each is drained and dropped.
const DATAGRAM_RECEIVE_BUFFER: usize = 16 * 1024;

/// A WebTransport-serving socket's transport parameters: the libp2p ones
/// plus three peer unidirectional streams, which RFC 9114 §6.2 requires for
/// HTTP/3's control and QPACK streams, and the QUIC DATAGRAM parameter,
/// which Firefox requires. The server config is chosen per socket, before
/// ALPN, so libp2p connections there see these too.
fn webtransport_transport_config(limits: &QuicLimits) -> Result<TransportConfig, QuicBindError> {
    let mut config = transport_config(limits)?;
    config
        .max_concurrent_uni_streams(VarInt::from_u32(3))
        .datagram_receive_buffer_size(Some(DATAGRAM_RECEIVE_BUFFER));
    Ok(config)
}

/// QUIC transport over one or two non-blocking UDP sockets -- at most one per
/// IP family -- and one quinn-proto endpoint serving both.
///
/// Bind one family with [`bind`](Self::bind) and one address, both with two
/// addresses (one `/ip4`, one `/ip6`), or both on wildcard addresses with
/// [`dual_stack`](Self::dual_stack). Each transmit leaves from the socket of
/// its destination's family. Connections get ids and queue retained datagrams
/// per socket, and are counted against [`QuicLimits::max_connections`] across
/// the whole transport.
pub struct QuicTransport {
    /// The sockets, IPv4 first, with their per-socket state.
    sockets: Sockets,
    /// Clones of the sockets registered with the host's shared poll, once
    /// attached. Every poll reads every socket until `WouldBlock` (or its
    /// receive bound, which reports itself as due now), so readiness only
    /// has to wake the host.
    registered: Vec<mio::net::UdpSocket>,
    /// Optional Linux interface-pinning guard (SO_BINDTOIFINDEX + per-transmit
    /// RTM_GETROUTE check + RTMGRP_LINK watch).
    interface: Option<InterfaceGuard>,
    /// Listener addresses emitted on the active `Down` `ListenerError`, kept
    /// so the paired `ListenerRecovered` (or a later `Deleted` error) names
    /// the exact same addresses even across a WebTransport certificate
    /// rotation.
    failed_interface_addrs: Vec<Multiaddr>,
    /// Readiness was dispatched since the last poll. Reported as due now, so
    /// a host that skips this transport's poll for a turn (a `TransportSet`
    /// handing over held-back events first) cannot park on an edge that will
    /// not come again.
    dispatched: bool,
    /// The engine's endpoint: routes datagrams to connections by connection
    /// id and answers what no connection owns.
    endpoint: quinn_proto::Endpoint,
    /// Installed on the endpoint by the first `listen`; until then it
    /// accepts nothing.
    server_config: Arc<ServerConfig>,
    /// What WebTransport-serving sockets need; `None` when no socket
    /// serves WebTransport.
    webtransport: Option<WebTransport>,
    transport_config: Arc<TransportConfig>,
    tls: TlsIdentity,
    /// The host's wall-clock time, shared with the TLS verifiers.
    host_time: Arc<HostTime>,
    /// Active connections keyed by connection id.
    connections: HashMap<ConnectionId, QuicConnection>,
    /// Ended connections whose delivered bytes are not settled yet (unsettled
    /// connections). Each still counts against the connection limit
    /// (ADR 0012).
    unsettled: UnsettledConnections,
    /// The engine's handle for each connection.
    handles: HashMap<ConnectionHandle, ConnectionId>,
    /// Events queued between poll() calls.
    pending_events: Vec<TransportEvent>,
    /// Reused by every receive.
    recv_buf: Vec<u8>,
    /// Reused by every receive: the slots one receive call filled.
    recv_slots: Vec<Received>,
    /// Reused by every transmit and stateless reply.
    send_buf: Vec<u8>,
    /// Connections the current poll routed datagrams to, or accepted,
    /// possibly repeated; reused so routing allocates nothing per poll.
    received: Vec<ConnectionId>,
    /// Every connection's cached engine timeout, earliest first, so a poll
    /// finds the due ones and `next_deadline` the next one without visiting
    /// every connection.
    timers: BTreeSet<(Instant, ConnectionId)>,
    /// Connections whose last service left work that no packet or timer
    /// will prompt, such as output the socket pushed back on.
    unfinished: BTreeSet<ConnectionId>,
    /// Reused for the connections one poll services.
    due: Vec<ConnectionId>,
    /// Connection services run, for tests that check idle polls do none.
    #[cfg(test)]
    services: usize,
    /// Retained node configuration.
    node_config: QuicNodeConfig,
    /// The last poll's host sample and the engine instant taken with it, so
    /// `next_deadline` maps engine timeouts onto the host's timeline. `None`
    /// until the first `poll`.
    clock: Option<(Now, Instant)>,
}

/// The state of a transport with WebTransport-serving sockets.
struct WebTransport {
    /// The served certificate (derived and rotating, or provided) and what
    /// WebTransport connections authenticate with.
    certificates: Certificates,
    /// The per-connection override for sockets that serve WebTransport
    /// beside `quic-v1`: ALPN `libp2p` then `h3`. Both overrides take
    /// optional client certificates and [`webtransport_transport_config`].
    dual: Arc<ServerConfig>,
    /// The override for sockets that serve WebTransport alone: ALPN `h3`.
    h3: Arc<ServerConfig>,
}

#[derive(Clone, Copy, Eq, Ord, PartialEq, PartialOrd)]
enum AddressFamily {
    Ipv4,
    Ipv6,
}

impl AddressFamily {
    fn name(self) -> &'static str {
        match self {
            AddressFamily::Ipv4 => "ipv4",
            AddressFamily::Ipv6 => "ipv6",
        }
    }
}

fn family_for_socket_addr(addr: SocketAddr) -> AddressFamily {
    if addr.is_ipv6() {
        AddressFamily::Ipv6
    } else {
        AddressFamily::Ipv4
    }
}

/// Binds an IPv4 UDP socket to `addr`, applying `interface` before `bind`.
fn bind_ipv4_udp(
    addr: SocketAddr,
    interface: Option<&InterfaceGuard>,
) -> Result<UdpSocket, QuicBindError> {
    let socket = RawSocket::new(Domain::IPV4, Type::DGRAM, Some(SocketProtocol::UDP))
        .map_err(|e| QuicBindError::socket(addr, "create", &e))?;
    if let Some(guard) = interface {
        guard.bind_socket(&socket, false)?;
    }
    socket
        .bind(&addr.into())
        .map_err(|e| QuicBindError::socket(addr, "bind", &e))?;
    Ok(socket.into())
}

/// Binds an IPv6-only UDP socket, so an IPv4 wildcard can share its port,
/// applying `interface` before `bind`.
fn bind_ipv6_only_udp(
    addr: SocketAddr,
    interface: Option<&InterfaceGuard>,
) -> Result<UdpSocket, QuicBindError> {
    let socket = RawSocket::new(Domain::IPV6, Type::DGRAM, Some(SocketProtocol::UDP))
        .map_err(|e| QuicBindError::socket(addr, "create", &e))?;
    socket
        .set_only_v6(true)
        .map_err(|e| QuicBindError::socket(addr, "set ipv6-only", &e))?;
    if let Some(guard) = interface {
        guard.bind_socket(&socket, true)?;
    }
    socket
        .bind(&addr.into())
        .map_err(|e| QuicBindError::socket(addr, "bind ipv6-only", &e))?;
    Ok(socket.into())
}

/// The address error for a target whose family has no bound socket.
fn missing_family(context: &'static str, addr: SocketAddr) -> TransportError {
    TransportError::InvalidAddress {
        context,
        reason: format!(
            "{addr} is an {} address, but no {} socket is bound",
            family_for_socket_addr(addr).name(),
            family_for_socket_addr(addr).name()
        ),
    }
}

impl QuicTransport {
    /// Binds one UDP socket per socket address named: at most one IPv4 and
    /// one IPv6. Each address is `/<ip>/udp/<port>/quic-v1`, served to libp2p
    /// peers, or `/<ip>/udp/<port>/quic-v1/webtransport`, served to
    /// WebTransport clients such as browsers; naming both shapes on one
    /// socket address serves both on that socket. Hosts must be numeric;
    /// port 0 picks an ephemeral port. An IPv6 socket is IPv6-only.
    ///
    /// Each connection to a socket serving both picks its protocol by ALPN:
    /// `libp2p` (preferred) still requires a verified libp2p client
    /// certificate, while `h3` takes none and authenticates through
    /// WebTransport's Noise handshake. WebTransport-serving sockets carry two
    /// extra transport parameters: a limit of three peer unidirectional
    /// streams and the QUIC DATAGRAM parameter.
    ///
    /// `h3` clients get the certificate
    /// [`QuicNodeConfig::with_webtransport_certificates`] chose; a provided
    /// one is checked here (see [`QuicBindError::WebTransportCertificate`]).
    ///
    /// [`QuicNodeConfig::pq_kex`] and [`QuicNodeConfig::pq_auth`] are
    /// checked first, before any address is parsed or socket bound, with
    /// [`minip2p_core::validate_pq_policy`] against this crate's own `pq`
    /// feature (whatever other crates enable on `minip2p-identity`): a
    /// `Require` policy without `pq`, [`PqAuthPolicy::Require`] without
    /// [`PqKexPolicy::Require`], or [`PqAuthPolicy::Require`] with a
    /// classical keypair is [`QuicBindError::PqPolicy`]. Then
    /// [`PqAuthPolicy::Require`] with any `/webtransport` address is
    /// [`QuicBindError::InvalidAddress`]: browsers present no post-quantum
    /// identity.
    pub fn bind(node_config: QuicNodeConfig, addrs: &[Multiaddr]) -> Result<Self, QuicBindError> {
        validate_pq_policy(
            node_config.pq_kex,
            node_config.pq_auth,
            node_config.keypair().is_pq(),
            cfg!(feature = "pq"),
        )
        .map_err(QuicBindError::PqPolicy)?;
        if node_config.pq_auth == PqAuthPolicy::Require
            && let Some(addr) = addrs.iter().find(|addr| addr.is_webtransport())
        {
            return Err(QuicBindError::InvalidAddress {
                addr: addr.clone(),
                reason: "PqAuthPolicy::Require cannot serve WebTransport: browsers present no post-quantum identity".into(),
            });
        }
        let mut binds: Vec<(SocketAddr, bool, bool)> = Vec::new();
        for addr in addrs {
            let invalid = |reason: String| QuicBindError::InvalidAddress {
                addr: addr.clone(),
                reason,
            };
            let (base, webtransport) = listen_shape(addr).ok_or_else(|| {
                invalid("expected /<host>/udp/<port>/quic-v1 or …/quic-v1/webtransport".into())
            })?;
            let socket_addr =
                extract_listen_socket_addr(&base, "bind address").map_err(|error| {
                    invalid(match error {
                        TransportError::InvalidAddress { reason, .. } => reason,
                        other => other.to_string(),
                    })
                })?;
            match binds.iter_mut().find(|(bound, ..)| *bound == socket_addr) {
                Some((_, quic_v1, wt)) => {
                    *quic_v1 |= !webtransport;
                    *wt |= webtransport;
                }
                None => binds.push((socket_addr, !webtransport, webtransport)),
            }
        }
        binds.sort_by_key(|(addr, ..)| addr.is_ipv6());
        match binds.as_slice() {
            [_] => {}
            [(first, ..), (second, ..)] if first.is_ipv6() != second.is_ipv6() => {}
            _ => {
                return Err(QuicBindError::AddressFamilies { count: binds.len() });
            }
        }
        let transport_config = with_initial_window(
            transport_config(node_config.limits())?,
            node_config.limits(),
            node_config.keypair(),
        );
        let interface = node_config
            .interface
            .clone()
            .map(InterfaceGuard::open)
            .transpose()?;
        let sockets = binds
            .into_iter()
            .map(|(addr, quic_v1, webtransport)| {
                let udp = if addr.is_ipv6() {
                    bind_ipv6_only_udp(addr, interface.as_ref())?
                } else {
                    bind_ipv4_udp(addr, interface.as_ref())?
                };
                Ok((addr, udp, quic_v1, webtransport))
            })
            .collect::<Result<Vec<_>, _>>()?;
        Self::from_sockets(node_config, transport_config, sockets, interface)
    }

    /// Binds an IPv4 and an IPv6 wildcard socket, each on its own ephemeral
    /// port.
    pub fn dual_stack(node_config: QuicNodeConfig) -> Result<Self, QuicBindError> {
        let wildcards = [
            socket_addr_to_multiaddr(SocketAddr::from(([0, 0, 0, 0], 0))),
            socket_addr_to_multiaddr(SocketAddr::from((std::net::Ipv6Addr::UNSPECIFIED, 0))),
        ];
        Self::bind(node_config, &wildcards)
    }

    fn from_sockets(
        node_config: QuicNodeConfig,
        transport_config: TransportConfig,
        udps: Vec<(SocketAddr, UdpSocket, bool, bool)>,
        interface: Option<InterfaceGuard>,
    ) -> Result<Self, QuicBindError> {
        let transport_config = Arc::new(transport_config);
        let tally = DatagramTally::register(&node_config.peer_id());
        let max_pending_datagrams = node_config.limits().max_pending_datagrams;
        let namespaces = node_config.namespaces();
        let sockets = udps
            .into_iter()
            .map(|(requested, udp, quic_v1, webtransport)| {
                udp.set_nonblocking(true)
                    .map_err(|e| QuicBindError::socket(requested, "set non-blocking", &e))?;
                let local_addr = udp
                    .local_addr()
                    .map_err(|e| QuicBindError::socket(requested, "read local address", &e))?;
                let namespace = if local_addr.is_ipv6() {
                    namespaces.ipv6()
                } else {
                    namespaces.ipv4()
                };
                let mut socket = Socket::new(
                    udp,
                    local_addr,
                    namespace,
                    max_pending_datagrams,
                    tally.clone(),
                )
                .map_err(|e| QuicBindError::socket(local_addr, "configure", &e))?;
                socket.quic_v1 = quic_v1;
                socket.webtransport = webtransport;
                Ok(socket)
            })
            .collect::<Result<Vec<_>, _>>()?;

        let host_time = Arc::new(HostTime::default());
        let tls = TlsIdentity::new(
            node_config.keypair(),
            Arc::clone(&host_time),
            node_config.pq_kex,
            node_config.pq_auth,
        )?;
        let server_tls = tls
            .server_config()
            .map_err(|error| QuicBindError::tls(QuicTlsStage::ServerConfig, error))?;
        let crypto = QuicServerConfig::try_from(server_tls)
            .map_err(|error| QuicBindError::tls(QuicTlsStage::QuicCipherSuites, error))?;
        let mut server_config = ServerConfig::with_crypto(Arc::new(crypto));
        let mut validation_tokens = ValidationTokenConfig::default();
        validation_tokens.sent(0);
        server_config
            .transport_config(Arc::clone(&transport_config))
            .retry_token_lifetime(RETRY_TOKEN_LIFETIME)
            .validation_token_config(validation_tokens);
        let webtransport = if sockets.iter().any(|socket| socket.webtransport) {
            let unix = host_time.now().as_secs();
            let keypair = node_config.keypair();
            let certificates = match &node_config.webtransport_certificates {
                WebTransportCertificates::Derived => Certificates::derived(&tls, keypair, unix)?,
                WebTransportCertificates::Provided { chain, key } => {
                    Certificates::provided(&tls, keypair, chain.clone(), key.clone_key(), unix)?
                }
            };
            let certificate = certificates.certificate();
            let transport = Arc::new(with_initial_window(
                webtransport_transport_config(node_config.limits())?,
                node_config.limits(),
                keypair,
            ));
            let config = |libp2p: bool| -> Result<Arc<ServerConfig>, QuicBindError> {
                let server_tls = tls
                    .webtransport_server_config(Arc::clone(&certificate), libp2p)
                    .map_err(|error| QuicBindError::tls(QuicTlsStage::ServerConfig, error))?;
                let crypto = QuicServerConfig::try_from(server_tls)
                    .map_err(|error| QuicBindError::tls(QuicTlsStage::QuicCipherSuites, error))?;
                let mut config = server_config.clone();
                config.crypto = Arc::new(crypto);
                config.transport = Arc::clone(&transport);
                Ok(Arc::new(config))
            };
            Some(WebTransport {
                dual: config(true)?,
                h3: config(false)?,
                certificates,
            })
        } else {
            None
        };

        let mut endpoint_config = EndpointConfig::default();
        endpoint_config.cid_generator(cid_generator);
        let max_payload =
            usize::try_from(endpoint_config.get_max_udp_payload_size()).unwrap_or(RECV_BUFFER_SIZE);
        let recv_buf_len = sockets
            .iter()
            .map(|socket| socket.recv_buffer_len(max_payload))
            .max()
            .unwrap_or(RECV_BUFFER_SIZE);
        let allow_mtu_discovery = sockets.iter().all(|socket| !socket.may_fragment());
        Ok(Self {
            sockets: Sockets::new(sockets),
            registered: Vec::new(),
            interface,
            failed_interface_addrs: Vec::new(),
            dispatched: false,
            endpoint: quinn_proto::Endpoint::new(
                Arc::new(endpoint_config),
                None,
                allow_mtu_discovery,
                None,
            ),
            server_config: Arc::new(server_config),
            webtransport,
            transport_config,
            tls,
            host_time,
            connections: HashMap::new(),
            unsettled: UnsettledConnections::new(),
            handles: HashMap::new(),
            pending_events: Vec::new(),
            recv_buf: vec![0; recv_buf_len],
            recv_slots: Vec::new(),
            send_buf: Vec::new(),
            received: Vec::new(),
            timers: BTreeSet::new(),
            unfinished: BTreeSet::new(),
            due: Vec::new(),
            #[cfg(test)]
            services: 0,
            node_config,
            clock: None,
        })
    }

    /// The bound socket addresses, IPv4 first.
    pub fn local_socket_addrs(&self) -> Vec<SocketAddr> {
        self.sockets
            .iter()
            .map(|socket| socket.local_addr)
            .collect()
    }

    /// The [`ConnectionNamespace`]s this transport allocates connection ids
    /// in: one per bound family. A host routing several transports needs this
    /// to say which ids are QUIC's -- see `minip2p_transport::TransportSet`.
    pub fn namespaces(&self) -> Vec<ConnectionNamespace> {
        self.sockets
            .iter()
            .map(|socket| socket.ids.namespace())
            .collect()
    }

    /// Returns this node's `PeerId`, derived from the configured keypair.
    pub fn local_peer_id(&self) -> PeerId {
        self.node_config.peer_id()
    }

    /// Replaces the CA-signed WebTransport certificate this transport was
    /// bound with ([`WebTransportCertificates::Provided`]), for example after
    /// a renewal, without dropping a connection.
    ///
    /// The new chain gets bind's checks: the key matches the leaf, and the
    /// leaf has not expired by the host clock. New WebTransport handshakes
    /// present it and Noise lists its leaf's hash, then the previous leaf's
    /// for a handshake that straddled the swap; live connections keep the
    /// certificate they were set up with. The listen addresses carry no
    /// `/certhash`, so they don't change and no `Listening` event follows.
    ///
    /// On any error the current certificate stays in service:
    /// [`WebTransportCertificateError::NotProvided`] if the transport derives
    /// its certificates or has no WebTransport listen address,
    /// [`WebTransportCertificateError::Invalid`] if the new one fails a check.
    pub fn replace_webtransport_certificate(
        &mut self,
        chain: Vec<CertificateDer<'static>>,
        key: PrivateKeyDer<'static>,
    ) -> Result<(), WebTransportCertificateError> {
        self.webtransport_certificate_handle()
            .ok_or(WebTransportCertificateError::NotProvided)?
            .replace(chain, key)
    }

    /// A handle that does what
    /// [`replace_webtransport_certificate`](Self::replace_webtransport_certificate)
    /// does once the transport is out of reach, such as boxed into a
    /// `TransportSet`. `None` unless the transport was bound with
    /// [`WebTransportCertificates::Provided`] and a WebTransport listen
    /// address.
    pub fn webtransport_certificate_handle(&self) -> Option<WebTransportCertificateHandle> {
        self.webtransport
            .as_ref()
            .and_then(|wt| wt.certificates.handle(&self.tls))
    }

    /// A live connection's diagnostic counters (`diagnostics` feature).
    #[cfg(feature = "diagnostics")]
    pub fn connection_diagnostics(&self, id: ConnectionId) -> Option<ConnectionDiagnostics> {
        self.connections.get(&id).map(QuicConnection::diagnostics)
    }

    /// A `PeerAddr` other nodes can dial for each of
    /// [`local_addresses`](Transport::local_addresses).
    pub fn local_peer_addrs(&self) -> Result<Vec<PeerAddr>, TransportError> {
        let peer_id = self.local_peer_id();
        self.local_addresses()
            .into_iter()
            .map(|addr| {
                PeerAddr::new(addr.clone(), peer_id)
                    .map_err(|error| TransportError::LocalPeerAddr { addr, error })
            })
            .collect()
    }

    /// The addresses one socket serves: `quic-v1`, then WebTransport with
    /// the current certhashes (none for a provided certificate).
    fn socket_addresses(&self, socket: &Socket) -> impl Iterator<Item = Multiaddr> + use<> {
        let quic = socket_addr_to_multiaddr(socket.local_addr);
        let webtransport = self
            .webtransport
            .as_ref()
            .filter(|_| socket.webtransport)
            .map(|wt| webtransport_multiaddr(quic.clone(), wt.certificates.advertised()));
        socket
            .quic_v1
            .then_some(quic)
            .into_iter()
            .chain(webtransport)
    }

    /// Addresses reported for interface-level listener errors/recoveries: each
    /// announced listening address of a listening socket, or the bound
    /// `quic-v1` address of a socket that is not listening.
    fn interface_event_addresses(&self) -> Vec<Multiaddr> {
        let mut addrs = Vec::new();
        for socket in self.sockets.iter() {
            if socket.listening {
                let quic = socket_addr_to_multiaddr(socket.local_addr);
                if socket.announced.0 {
                    addrs.push(quic.clone());
                }
                if socket.announced.1
                    && let Some(wt) = self.webtransport.as_ref()
                {
                    addrs.push(webtransport_multiaddr(quic, wt.certificates.advertised()));
                }
            } else {
                addrs.push(socket_addr_to_multiaddr(socket.local_addr));
            }
        }
        addrs
    }

    /// Drains interface link notifications and translates state transitions
    /// into listener events (and immediate silent connection teardown on
    /// permanent interface deletion).
    fn sync_interface_links(&mut self, now: Instant) {
        let (transitions, name) = match self.interface.as_mut() {
            Some(guard) => {
                let transitions = guard.sync_links();
                if transitions.is_empty() {
                    return;
                }
                (transitions, guard.name().to_owned())
            }
            None => return,
        };

        for transition in transitions {
            match transition {
                LinkState::Down => {
                    let addrs = self.interface_event_addresses();
                    self.failed_interface_addrs.clone_from(&addrs);
                    for addr in addrs {
                        self.pending_events.push(TransportEvent::ListenerError {
                            addr,
                            error: Box::new(TransportError::Io {
                                operation: "interface watch",
                                kind: IoErrorKind::NetworkUnreachable,
                                detail: format!("QUIC interface `{name}` is down"),
                            }),
                        });
                    }
                }
                LinkState::Up => {
                    let addrs = if self.failed_interface_addrs.is_empty() {
                        self.interface_event_addresses()
                    } else {
                        std::mem::take(&mut self.failed_interface_addrs)
                    };
                    for addr in addrs {
                        self.pending_events
                            .push(TransportEvent::ListenerRecovered { addr });
                    }
                }
                LinkState::Deleted => {
                    let addrs = if self.failed_interface_addrs.is_empty() {
                        self.interface_event_addresses()
                    } else {
                        std::mem::take(&mut self.failed_interface_addrs)
                    };
                    for addr in addrs {
                        self.pending_events.push(TransportEvent::ListenerError {
                            addr,
                            error: Box::new(TransportError::Io {
                                operation: "interface watch",
                                kind: IoErrorKind::NotFound,
                                detail: format!("QUIC interface `{name}` was deleted"),
                            }),
                        });
                    }
                    for socket in self.sockets.iter_mut() {
                        socket.clear();
                    }
                    let ids: Vec<ConnectionId> = self.connections.keys().copied().collect();
                    let reason = minip2p_transport::ConnectionCloseReason::Error(format!(
                        "QUIC interface `{name}` was deleted"
                    ));
                    for id in ids {
                        if let Some(conn) = self.connections.get_mut(&id) {
                            conn.close_without_sending(now, reason.clone(), &mut self.endpoint);
                        }
                        self.pending_events.retain(|event| {
                            !matches!(
                                event,
                                TransportEvent::StreamWritable { id: event_id, .. } if *event_id == id
                            )
                        });
                        self.remove_connection(id);
                    }
                }
            }
        }
    }

    /// Listens on every bound socket's address; returns them.
    ///
    /// Convenience wrapper around [`listen`](Transport::listen), avoiding
    /// manual `Multiaddr` construction.
    pub fn listen_on_bound_addrs(&mut self) -> Result<Vec<Multiaddr>, TransportError> {
        self.local_addresses()
            .iter()
            .map(|addr| self.listen(addr))
            .collect()
    }

    /// The first bound socket's address, for tests on one socket.
    #[cfg(test)]
    pub(crate) fn local_addr(&self) -> SocketAddr {
        self.local_socket_addrs()[0]
    }

    /// The first bound socket, for tests on one socket.
    #[cfg(test)]
    pub(crate) fn socket(&mut self) -> &mut Socket {
        self.sockets.get_mut(0).expect("a bound socket")
    }

    /// Connection slots held: live connections plus unsettled ones.
    fn slots_held(&self) -> usize {
        self.connections.len() + self.unsettled.len()
    }

    /// A dial's engine config: this node's identity, and a verifier that
    /// rejects any listener not proving `expected`.
    ///
    /// Both steps fail only for a crypto provider without TLS 1.3 or QUIC's
    /// cipher suites, which the listener's config already proved this one has.
    fn client_config(&self, expected: &PeerId) -> Result<ClientConfig, TransportError> {
        let unsupported = || TransportError::Unsupported {
            operation: "a TLS 1.3 QUIC client configuration",
        };
        let tls = self
            .tls
            .client_config(Some(*expected))
            .map_err(|_no_tls13| unsupported())?;
        let crypto = QuicClientConfig::try_from(tls).map_err(|_no_quic_suite| unsupported())?;
        let mut config = ClientConfig::new(Arc::new(crypto));
        config.transport_config(Arc::clone(&self.transport_config));
        Ok(config)
    }

    /// Reads from socket `index` until [`MAX_DATAGRAMS_PER_POLL`] logical
    /// datagrams have arrived, and hands each to the engine. Connections only
    /// queue output here; the sweep sends it.
    ///
    /// What one receive call read (several datagrams where the platform
    /// batches receives, a GRO batch where it coalesces them) is always
    /// handled to the end, so the bound can be overshot by less than one
    /// call's worth.
    fn recv_batch(&mut self, now: Instant, index: usize) -> Result<(), TransportError> {
        let mut slots = std::mem::take(&mut self.recv_slots);
        let mut recv_buf = std::mem::take(&mut self.recv_buf);
        let result = self.recv_into(now, index, &mut recv_buf, &mut slots);
        self.recv_slots = slots;
        self.recv_buf = recv_buf;
        result
    }

    /// [`Self::recv_batch`], reading into `recv_buf`, with `slots` as scratch
    /// for what each receive call filled.
    fn recv_into(
        &mut self,
        now: Instant,
        index: usize,
        recv_buf: &mut [u8],
        slots: &mut Vec<Received>,
    ) -> Result<(), TransportError> {
        let mut datagrams = 0;
        let mut saturated = true;
        while datagrams < MAX_DATAGRAMS_PER_POLL {
            let Some(socket) = self.sockets.get_mut(index) else {
                return Ok(());
            };
            slots.clear();
            let read = match self.registered.get(index) {
                Some(registered) => registered
                    .try_io(|| {
                        socket
                            .recv(recv_buf, slots)?
                            .then_some(())
                            .ok_or_else(|| std::io::ErrorKind::WouldBlock.into())
                    })
                    .map(|()| true)
                    .or_else(|error| {
                        if error.kind() == std::io::ErrorKind::WouldBlock {
                            Ok(false)
                        } else {
                            Err(error)
                        }
                    }),
                None => socket.recv(recv_buf, slots),
            };
            match read {
                Ok(true) => {}
                Ok(false) => {
                    saturated = false;
                    break;
                }
                Err(e) => {
                    socket.saturated = false;
                    return Err(TransportError::io("receiving UDP datagrams", &e));
                }
            }
            let deleted = self
                .interface
                .as_ref()
                .is_some_and(InterfaceGuard::is_deleted);
            for slot in slots.iter() {
                datagrams += slot.datagrams();
                if !deleted {
                    for datagram in slot.datagrams_in(recv_buf) {
                        self.handle_datagram(now, index, slot, datagram);
                    }
                }
            }
        }
        if let Some(socket) = self.sockets.get_mut(index) {
            socket.saturated = saturated;
        }
        Ok(())
    }

    /// Routes one datagram that arrived on socket `index`. The endpoint
    /// routes by connection id, never by source address, and drops what it
    /// cannot parse.
    fn handle_datagram(
        &mut self,
        now: Instant,
        index: usize,
        received: &Received,
        datagram: BytesMut,
    ) {
        let mut buf = std::mem::take(&mut self.send_buf);
        buf.clear();
        match self.endpoint.handle(
            now,
            received.from,
            received.dst_ip,
            received.ecn,
            datagram,
            &mut buf,
        ) {
            Some(DatagramEvent::ConnectionEvent(handle, event)) => {
                if let Some((&id, conn)) = self
                    .handles
                    .get_key_value(&handle)
                    .and_then(|(_, id)| self.connections.get_mut(id).map(|conn| (id, conn)))
                {
                    conn.handle_event(event);
                    if self.received.last() != Some(&id) {
                        self.received.push(id);
                    }
                }
            }
            Some(DatagramEvent::NewConnection(incoming)) => {
                self.admit(now, index, incoming, &mut buf);
            }
            Some(DatagramEvent::Response(transmit)) => {
                if let Some(socket) = self.sockets.get_mut(index).filter(|s| s.listening) {
                    send_stateless(socket, &buf, &transmit, self.interface.as_mut());
                }
            }
            None => {}
        }
        self.send_buf = buf;
    }

    /// Admits a new inbound connection on socket `index`: ignored unless the
    /// socket listens, refused silently at the connection limit (before any
    /// Retry), sent a Retry while its address is unvalidated and validation
    /// is required, accepted otherwise.
    fn admit(&mut self, now: Instant, index: usize, incoming: Incoming, buf: &mut Vec<u8>) {
        let limits = self.node_config.limits().clone();
        let has_slot = self.slots_held() < limits.max_connections;
        let Some(socket) = self
            .sockets
            .get_mut(index)
            .filter(|socket| socket.listening && has_slot)
        else {
            self.endpoint.ignore(incoming);
            return;
        };
        if limits.require_address_validation && !incoming.remote_address_validated() {
            match self.endpoint.retry(incoming, buf) {
                Ok(transmit) => send_stateless(socket, buf, &transmit, self.interface.as_mut()),
                Err(error) => self.endpoint.ignore(error.into_incoming()),
            }
            return;
        }
        let Ok(id) = socket.ids.allocate() else {
            self.endpoint.ignore(incoming);
            return;
        };
        let config = self
            .webtransport
            .as_ref()
            .filter(|_| socket.webtransport)
            .map(|wt| Arc::clone(if socket.quic_v1 { &wt.dual } else { &wt.h3 }));
        let webtransport = self
            .webtransport
            .as_ref()
            .filter(|_| socket.webtransport)
            .map(|wt| wt.certificates.context());
        match self.endpoint.accept(incoming, now, buf, config) {
            Ok((handle, conn)) => {
                let mut counters = ConnectionCounters::default();
                counters.datagram_received();
                let endpoint =
                    ConnectionEndpoint::new(socket_addr_to_multiaddr(conn.remote_address()));
                let conn = QuicConnection::new(
                    id,
                    handle,
                    conn,
                    endpoint.clone(),
                    &limits,
                    counters,
                    webtransport,
                );
                self.connections.insert(id, conn);
                self.handles.insert(handle, id);
                self.received.push(id);
                self.pending_events
                    .push(TransportEvent::IncomingConnection {
                        id,
                        endpoint: Box::new(endpoint),
                    });
            }
            Err(error) => {
                if let Some(transmit) = error.response {
                    send_stateless(socket, buf, &transmit, self.interface.as_mut());
                }
            }
        }
    }

    /// Rotates a derived WebTransport certificate when the host's wall clock
    /// has left its period, announcing each listening WebTransport address
    /// with the new certhashes. A provided certificate never rotates.
    fn rotate(&mut self) {
        let Some(WebTransport { certificates, .. }) = &mut self.webtransport else {
            return;
        };
        let unix = self.host_time.now().as_secs();
        if !certificates.advance(&self.tls, self.node_config.keypair(), unix) {
            return;
        }
        let announced: Vec<Multiaddr> = self
            .sockets
            .iter()
            .filter(|socket| socket.announced.1)
            .flat_map(|socket| self.socket_addresses(socket))
            .filter(Multiaddr::is_webtransport)
            .collect();
        self.pending_events.extend(
            announced
                .into_iter()
                .map(|addr| TransportEvent::Listening { addr }),
        );
    }

    /// Services the connections with work: those this poll routed datagrams
    /// to, those whose timer is due, and those a previous service left
    /// unfinished. Idle connections are not visited.
    fn service_due(&mut self, now: Instant) {
        let mut due = std::mem::take(&mut self.due);
        due.clear();
        due.append(&mut self.received);
        due.extend(self.unfinished.iter().copied());
        due.extend(
            self.timers
                .iter()
                .take_while(|(timeout, _)| *timeout <= now)
                .map(|&(_, id)| id),
        );
        due.sort_unstable();
        due.dedup();
        for &id in &due {
            self.service(id, now);
        }
        self.due = due;
    }

    /// Runs one connection's engine and sends its output, keeps the timer
    /// index current, and retires the connection once it drained. Returns
    /// the first hard socket error its output hit.
    fn service(&mut self, id: ConnectionId, now: Instant) -> Option<std::io::Error> {
        let conn = self.connections.get_mut(&id)?;
        let before = conn.timeout();
        let mut cx = Cx {
            endpoint: &mut self.endpoint,
            sockets: &mut self.sockets,
            interface: self.interface.as_mut(),
            send_buf: &mut self.send_buf,
            events: &mut self.pending_events,
        };
        let failure = conn.service(now, &mut cx);
        let (after, unfinished, drained) =
            (conn.timeout(), conn.is_unfinished(), conn.is_drained());
        #[cfg(test)]
        {
            self.services += 1;
        }
        if before != after {
            if let Some(timeout) = before {
                self.timers.remove(&(timeout, id));
            }
            if let Some(timeout) = after {
                self.timers.insert((timeout, id));
            }
        }
        if unfinished {
            self.unfinished.insert(id);
        } else {
            self.unfinished.remove(&id);
        }
        if drained {
            self.remove_connection(id);
        }
        failure
    }

    /// Replaces the server config, also on the endpoint once listening.
    #[cfg(test)]
    fn update_server_config(&mut self, update: impl FnOnce(&mut ServerConfig)) {
        update(Arc::make_mut(&mut self.server_config));
        if self.sockets.iter().any(|socket| socket.listening) {
            self.endpoint
                .set_server_config(Some(Arc::clone(&self.server_config)));
        }
    }

    /// Forgets a drained connection and reports it closed. One whose streams
    /// still hold delivered, unacknowledged bytes keeps only those counts,
    /// and its connection slot until they settle.
    fn remove_connection(&mut self, id: ConnectionId) {
        let Some(conn) = self.connections.remove(&id) else {
            return;
        };
        self.handles.remove(&conn.handle());
        if let Some(timeout) = conn.timeout() {
            self.timers.remove(&(timeout, id));
        }
        self.unfinished.remove(&id);
        self.received.retain(|&received| received != id);
        self.unsettled.insert(id, conn.unsettled_streams());
        let reason = conn.close_reason();
        self.pending_events
            .push(TransportEvent::Closed { id, reason });
    }

    /// Discards a connection that never got going: closed, with its close
    /// period run out at once, so the engine forgets it without a packet.
    fn abandon(&mut self, id: ConnectionId, now: Instant) {
        if let Some(conn) = self.connections.get_mut(&id) {
            conn.close(now);
            conn.expire();
        }
        self.service(id, now);
        self.pending_events.retain(|event| match event {
            TransportEvent::Error { id: event_id, .. }
            | TransportEvent::Closed { id: event_id, .. } => *event_id != id,
            _ => true,
        });
    }
}

/// Sends a stateless reply the endpoint wrote into `buf`.
fn send_stateless(
    socket: &mut Socket,
    buf: &[u8],
    transmit: &quinn_proto::Transmit,
    guard: Option<&mut InterfaceGuard>,
) {
    if let Some(contents) = buf.get(..transmit.size) {
        socket.send_stateless(transmit, contents, guard);
    }
}

impl Transport for QuicTransport {
    fn dial(&mut self, addr: &PeerAddr) -> Result<ConnectionId, TransportError> {
        let now = Instant::now();
        self.sync_interface_links(now);
        if addr.transport().is_webtransport() {
            return Err(TransportError::Unsupported {
                operation: "native WebTransport dialing; dial the peer's /quic-v1 address",
            });
        }
        let peer_socket = dial_socket_addr(addr.transport(), "dial target")?;
        let max_connections = self.node_config.limits().max_connections;
        let slots_held = self.slots_held();
        let socket = self
            .sockets
            .for_addr(peer_socket)
            .ok_or_else(|| missing_family("dial target", peer_socket))?;
        if slots_held >= max_connections {
            return Err(TransportError::ResourceExhausted {
                resource: "QUIC connections",
            });
        }
        let id = socket.ids.allocate()?;
        let config = self.client_config(addr.peer_id())?;
        let (handle, conn) = self
            .endpoint
            .connect(now, config, peer_socket, SERVER_NAME)
            .map_err(|e| TransportError::DialFailed {
                id,
                reason: format!("QUIC connect error: {e}"),
            })?;
        let conn = QuicConnection::new(
            id,
            handle,
            conn,
            ConnectionEndpoint::from_peer_addr(addr),
            self.node_config.limits(),
            ConnectionCounters::default(),
            None,
        );
        self.connections.insert(id, conn);
        self.handles.insert(handle, id);

        if let Some(error) = self.service(id, now) {
            self.abandon(id, now);
            return Err(TransportError::DialFailed {
                id,
                reason: format!("udp send error: {error}"),
            });
        }
        Ok(id)
    }

    /// Listens on a bound socket, as `/…/quic-v1` or `/…/quic-v1/webtransport`
    /// (certhashes, if given, are ignored), and returns the address: a
    /// WebTransport one with the current certhashes, or none when the
    /// certificate is provided. The shape must be one
    /// the socket was bound with.
    fn listen(&mut self, addr: &Multiaddr) -> Result<Multiaddr, TransportError> {
        let (base, webtransport) =
            listen_shape(addr).ok_or_else(|| TransportError::InvalidAddress {
                context: "listen address",
                reason: "expected /<host>/udp/<port>/quic-v1 or …/quic-v1/webtransport".into(),
            })?;
        let requested = extract_listen_socket_addr(&base, "listen address")?;
        let index = self
            .sockets
            .iter()
            .position(|socket| socket.local_addr.is_ipv6() == requested.is_ipv6())
            .ok_or_else(|| missing_family("listen address", requested))?;
        let socket = self
            .sockets
            .get(index)
            .ok_or_else(|| missing_family("listen address", requested))?;
        ensure_listen_matches_bound_socket(requested, socket.local_addr)?;
        let served = if webtransport {
            socket.webtransport
        } else {
            socket.quic_v1
        };
        if !served {
            return Err(TransportError::InvalidAddress {
                context: "listen address",
                reason: format!(
                    "{addr}: the socket at {} was not bound for this shape; \
                     bind it with a {} address",
                    socket.local_addr,
                    if webtransport {
                        "/quic-v1/webtransport"
                    } else {
                        "/quic-v1"
                    }
                ),
            });
        }
        let listen_addr = self
            .socket_addresses(socket)
            .find(|served| served.is_webtransport() == webtransport)
            .ok_or_else(|| missing_family("listen address", requested))?;
        let Some(socket) = self.sockets.get_mut(index) else {
            return Err(missing_family("listen address", requested));
        };
        socket.listening = true;
        let announced = if webtransport {
            &mut socket.announced.1
        } else {
            &mut socket.announced.0
        };
        if std::mem::replace(announced, true) {
            return Ok(listen_addr);
        }
        self.endpoint
            .set_server_config(Some(Arc::clone(&self.server_config)));
        self.pending_events.push(TransportEvent::Listening {
            addr: listen_addr.clone(),
        });
        Ok(listen_addr)
    }

    fn open_stream(&mut self, id: ConnectionId) -> Result<StreamId, TransportError> {
        let now = Instant::now();
        self.sync_interface_links(now);
        let conn = self
            .connections
            .get_mut(&id)
            .ok_or(TransportError::ConnectionNotFound { id })?;

        let stream_id = conn.open_stream()?;
        self.service(id, now);
        Ok(stream_id)
    }

    fn send_stream(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
        data: Bytes,
    ) -> Result<(), TransportError> {
        let now = Instant::now();
        self.sync_interface_links(now);
        let conn = self
            .connections
            .get_mut(&id)
            .ok_or(TransportError::ConnectionNotFound { id })?;

        let result = conn.send_stream(stream_id, data, &mut self.pending_events);
        self.service(id, now);
        result
    }

    fn send_slice(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        let now = Instant::now();
        self.sync_interface_links(now);
        let conn = self
            .connections
            .get_mut(&id)
            .ok_or(TransportError::ConnectionNotFound { id })?;

        let result = conn.send_slice(stream_id, data, &mut self.pending_events);
        self.service(id, now);
        result
    }

    fn close_stream_write(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
    ) -> Result<(), TransportError> {
        let now = Instant::now();
        self.sync_interface_links(now);
        let conn = self
            .connections
            .get_mut(&id)
            .ok_or(TransportError::ConnectionNotFound { id })?;

        let result = conn.close_stream_write(stream_id);
        self.pending_events
            .retain(|event| *event != TransportEvent::StreamWritable { id, stream_id });
        self.service(id, now);
        result
    }

    fn reset_stream(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
    ) -> Result<(), TransportError> {
        let now = Instant::now();
        self.sync_interface_links(now);
        let Some(conn) = self.connections.get_mut(&id) else {
            if self.unsettled.abandon(id, stream_id) {
                return Ok(());
            }
            return Err(TransportError::ConnectionNotFound { id });
        };

        let result = conn.reset_stream(stream_id, &mut self.pending_events);
        self.pending_events
            .retain(|event| *event != TransportEvent::StreamWritable { id, stream_id });
        self.service(id, now);
        result
    }

    fn ack_stream(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
        bytes: usize,
    ) -> Result<(), TransportError> {
        let now = Instant::now();
        self.sync_interface_links(now);
        let Some(conn) = self.connections.get_mut(&id) else {
            self.unsettled.ack(id, stream_id, bytes)?;
            return Ok(());
        };
        let result = conn.ack_stream(stream_id, bytes, &mut self.pending_events);
        self.service(id, now);
        result
    }

    fn set_control_stream(&mut self, id: ConnectionId, stream_id: StreamId, control: bool) {
        if let Some(conn) = self.connections.get_mut(&id) {
            conn.set_control_stream(stream_id, control, &mut self.pending_events);
        }
    }

    fn close(&mut self, id: ConnectionId) -> Result<(), TransportError> {
        let now = Instant::now();
        self.sync_interface_links(now);
        let conn = self
            .connections
            .get_mut(&id)
            .ok_or(TransportError::ConnectionNotFound { id })?;

        conn.close(now);
        self.pending_events.retain(
            |event| !matches!(event, TransportEvent::StreamWritable { id: event_id, .. } if *event_id == id),
        );
        self.service(id, now);
        Ok(())
    }

    /// Every bound socket's addresses, in the shapes it was bound with:
    /// `quic-v1`, and WebTransport with the current certhashes (none for a
    /// provided certificate).
    fn local_addresses(&self) -> Vec<Multiaddr> {
        self.sockets
            .iter()
            .flat_map(|socket| self.socket_addresses(socket))
            .collect()
    }

    /// Sockets are bound once, at construction; only a derived WebTransport
    /// certificate's rotation moves the set.
    fn local_addresses_revision(&self) -> Option<u64> {
        Some(
            self.webtransport
                .as_ref()
                .map_or(0, |wt| wt.certificates.revision()),
        )
    }

    fn active_inbound_connection_sources(&self) -> Vec<Multiaddr> {
        self.connections
            .values()
            .filter(|conn| conn.is_server())
            .map(|conn| conn.endpoint().transport().clone())
            .collect()
    }

    /// Sends one raw UDP datagram to an `/ip4|ip6/<addr>/udp/<port>/quic-v1`
    /// target, for NAT hole punching (e.g. DCUtR): it leaves from the socket
    /// later QUIC packets will arrive on. `/dns*` hosts are rejected, so
    /// resolve names first.
    fn send_datagram(&mut self, target: &Multiaddr, payload: &[u8]) -> Result<(), TransportError> {
        self.sync_interface_links(Instant::now());
        let addr = dial_socket_addr(target, "raw udp target")?;
        let socket = self
            .sockets
            .for_addr(addr)
            .ok_or_else(|| missing_family("raw udp target", addr))?;
        socket
            .send_raw_datagram(addr, payload, self.interface.as_mut())
            .map_err(|e| TransportError::io("sending a raw UDP datagram", &e))?;
        Ok(())
    }

    fn poll(&mut self, now: Now) -> Result<Vec<TransportEvent>, TransportError> {
        let instant = Instant::now();
        self.clock = Some((now, instant));
        self.host_time.set(now.unix_seconds);
        self.dispatched = false;
        self.sync_interface_links(instant);
        self.rotate();
        for socket in self.sockets.iter_mut() {
            socket.flush(self.interface.as_mut());
        }
        let mut received = Ok(());
        for index in 0..self.sockets.len() {
            let batch = self.recv_batch(instant, index);
            if received.is_ok() {
                received = batch;
            }
        }
        self.service_due(instant);
        received?;
        Ok(std::mem::take(&mut self.pending_events))
    }

    /// Datagrams waiting on socket writability, or, on a connection that
    /// is not closing, stream bytes or FINs not yet handed to the engine,
    /// output a service left unfinished, or a FIN its peer has not
    /// acknowledged yet (see [`Transport::has_pending_writes`]). Bytes on a
    /// stream left open count only until the engine takes them; the engine
    /// may still hold them for congestion control, so close the write side
    /// to wait for delivery.
    fn has_pending_writes(&self) -> bool {
        self.sockets.iter().any(Socket::has_pending)
            || self
                .connections
                .values()
                .any(QuicConnection::has_pending_writes)
    }

    fn next_deadline(&self) -> Option<Deadline> {
        if self.dispatched
            || !self.pending_events.is_empty()
            || self.sockets.iter().any(|socket| socket.saturated)
        {
            return Some(Deadline::IMMEDIATE);
        }

        if self.sockets.iter().any(Socket::has_pending) || !self.unfinished.is_empty() {
            return Some(
                self.clock
                    .map_or(Deadline::IMMEDIATE, |(now, _)| now.deadline_after(1)),
            );
        }

        let (now, instant) = self.clock?;
        let timer = self.timers.first().map(|&(timeout, _)| {
            deadline_for_timeout(now, timeout.saturating_duration_since(instant))
        });
        let rotation = self
            .webtransport
            .as_ref()
            .and_then(|wt| wt.certificates.deadline(now));
        Deadline::earliest_opt(timer, rotation)
    }
}

/// Quiet connections send an ack-eliciting packet at half the idle timeout,
/// matching rust-libp2p / quic-go's "keep-alive at idle/2" rule.
fn keepalive_interval_ms(idle_timeout_ms: u64) -> u64 {
    idle_timeout_ms.max(2) / 2
}

/// Converts the delay until an engine timeout into a deadline on the host's
/// timeline.
///
/// The delay is measured from the `Instant` sampled with the poll's `Now`, so
/// it maps onto the host's timeline exactly, give or take the sub-millisecond
/// gap between the two samples.
///
/// [`Deadline`] has millisecond granularity while engine timeouts routinely
/// land under a millisecond on loopback. Truncating those to zero would report
/// "already due", which drives the swarm's budget loop to a zero-length sleep
/// and spins the thread until wall time catches up. Any non-zero delay is
/// therefore rounded *up* to the next millisecond; the sub-millisecond delay
/// that adds sits well inside the driver's own 1ms idle cadence.
fn deadline_for_timeout(now: Now, timeout: Duration) -> Deadline {
    if timeout.is_zero() {
        return now.as_deadline();
    }
    let millis = u64::try_from(timeout.as_nanos().div_ceil(1_000_000)).unwrap_or(u64::MAX);
    now.deadline_after(millis.max(1))
}

impl Drop for QuicTransport {
    fn drop(&mut self) {
        self.sync_interface_links(Instant::now());
        for socket in self.sockets.iter_mut() {
            socket.flush(self.interface.as_mut());
        }
        let ids: Vec<ConnectionId> = self.connections.keys().copied().collect();
        for id in ids {
            match self.close(id) {
                Ok(()) | Err(_) => {}
            }
            if let Some(conn) = self.connections.get_mut(&id) {
                conn.cut_wt_closing(Instant::now());
                self.service(id, Instant::now());
            }
        }
        for socket in self.sockets.iter_mut() {
            socket.flush(self.interface.as_mut());
            socket.clear();
        }
    }
}

/// Registers a clone of every socket, one token each, and receives through
/// it (plus the pinned interface's link-watch socket when configured).
/// Dispatch only records that something arrived: every poll reads every
/// socket until `WouldBlock`, and until that poll runs `next_deadline` reports
/// due now, as does a receive batch cut off by its bound, so an edge is never
/// needed twice.
impl PollSource for QuicTransport {
    fn attach(
        &mut self,
        registry: Registry,
        tokens: TokenSpace,
        _waker: Arc<Waker>,
    ) -> std::io::Result<()> {
        let mut registered = Vec::with_capacity(self.sockets.len());
        let result = self
            .sockets
            .iter()
            .enumerate()
            .try_for_each(|(index, socket)| {
                let token = tokens
                    .token(index)
                    .ok_or_else(|| std::io::Error::other("no token left for a QUIC socket"))?;
                let mut clone = mio::net::UdpSocket::from_std(socket.try_clone_udp()?);
                registry.register(&mut clone, token, Interest::READABLE)?;
                registered.push(clone);
                Ok(())
            })
            .and_then(|()| {
                if let Some(guard) = &self.interface {
                    let token = tokens.token(self.sockets.len()).ok_or_else(|| {
                        std::io::Error::other("no token left for the QUIC interface watch")
                    })?;
                    guard.register_watch(&registry, token)?;
                }
                Ok(())
            });
        if let Err(error) = result {
            for mut clone in registered {
                drop(registry.deregister(&mut clone));
            }
            return Err(error);
        }
        self.registered = registered;
        Ok(())
    }

    fn dispatch(&mut self, _event: &Event) {
        self.dispatched = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::test_peer::loopback;
    use minip2p_identity::Ed25519Keypair;

    fn quic_addr(addr: &str) -> Multiaddr {
        socket_addr_to_multiaddr(addr.parse().expect("socket addr"))
    }

    fn target(addr: &str) -> PeerAddr {
        PeerAddr::new(quic_addr(addr), Ed25519Keypair::generate().peer_id()).expect("peer addr")
    }

    fn socket(transport: &mut QuicTransport, ipv6: bool) -> &mut Socket {
        let addr = if ipv6 { "[::1]:1" } else { "127.0.0.1:1" };
        transport
            .sockets
            .for_addr(addr.parse().expect("addr"))
            .expect("a socket of that family")
    }

    #[test]
    fn connection_ids_do_not_repeat_across_many_connections() {
        let mut generator = cid_generator();
        let ids: std::collections::HashSet<_> =
            (0..100_000).map(|_| generator.generate_cid()).collect();
        assert!(ids.len() >= 99_999, "{} repeated ids", 100_000 - ids.len());
        assert!(ids.iter().all(|id| generator.validate(id).is_ok()));
        let forged = (0..=u8::MAX)
            .filter(|&byte| {
                generator
                    .validate(&quinn_proto::ConnectionId::new(&[byte; 8]))
                    .is_ok()
            })
            .count();
        assert!(forged < 4, "{forged} of 256 forged ids passed validation");
    }

    #[test]
    fn the_bound_address_is_exposed_as_a_transport_multiaddr() {
        let transport = loopback(QuicNodeConfig::generate());
        let bound = transport.local_addr();
        assert_ne!(bound.port(), 0, "the OS must resolve the ephemeral port");
        assert_eq!(
            Transport::local_addresses(&transport),
            vec![Multiaddr::from_protocols(vec![
                Protocol::Ip4([127, 0, 0, 1]),
                Protocol::Udp(bound.port()),
                Protocol::QuicV1,
            ])]
        );
    }

    #[test]
    fn one_socket_per_family_binds_and_anything_else_is_refused() {
        let ipv4 = quic_addr("127.0.0.1:0");
        let ipv6 = quic_addr("[::1]:0");
        for (addrs, namespaces) in [
            (vec![ipv4.clone()], vec![ConnectionNamespace::QUIC_IPV4]),
            (vec![ipv6.clone()], vec![ConnectionNamespace::QUIC_IPV6]),
            (
                vec![ipv6.clone(), ipv4.clone()],
                vec![
                    ConnectionNamespace::QUIC_IPV4,
                    ConnectionNamespace::QUIC_IPV6,
                ],
            ),
        ] {
            let transport = QuicTransport::bind(QuicNodeConfig::generate(), &addrs)
                .unwrap_or_else(|e| panic!("{addrs:?}: {e}"));
            assert_eq!(transport.namespaces(), namespaces, "{addrs:?}");
            assert_eq!(transport.local_addresses().len(), addrs.len());
        }

        let named: Multiaddr = "/dns4/localhost/udp/0/quic-v1".parse().expect("dns addr");
        for addrs in [
            vec![],
            vec![ipv4.clone(), quic_addr("127.0.0.2:0")],
            vec![ipv4.clone(), ipv6.clone(), quic_addr("127.0.0.2:0")],
            vec![named],
        ] {
            assert!(
                matches!(
                    QuicTransport::bind(QuicNodeConfig::generate(), &addrs),
                    Err(QuicBindError::AddressFamilies { .. }
                        | QuicBindError::InvalidAddress { .. })
                ),
                "{addrs:?} must be refused"
            );
        }
    }

    #[test]
    fn best_effort_datagram_queue_drops_overflow_without_error() {
        let limits = QuicLimits {
            max_pending_datagrams: 2,
            ..QuicLimits::default()
        };
        let mut transport = loopback(QuicNodeConfig::generate().with_limits(limits));
        let destination = transport.local_addr();
        let socket = socket(&mut transport, false);
        for payload in [&[1u8][..], &[2u8][..], &[3u8][..]] {
            socket.retain_datagram(payload, destination);
        }
        assert_eq!(
            socket.retained(),
            2,
            "queue must cap at the limit and silently drop the overflow"
        );
    }

    #[test]
    fn zero_limits_are_rejected_at_construction() {
        for limits in [
            QuicLimits {
                idle_timeout_ms: 0,
                ..QuicLimits::default()
            },
            QuicLimits {
                max_pending_datagrams: 0,
                ..QuicLimits::default()
            },
        ] {
            let result = QuicTransport::bind(
                QuicNodeConfig::generate().with_limits(limits),
                &[quic_addr("127.0.0.1:0")],
            );
            assert!(matches!(result, Err(QuicBindError::InvalidLimit { .. })));
        }
    }

    /// Every value that would silently disable a limit is refused, each
    /// naming its own field, while the defaults are accepted.
    #[test]
    fn each_limit_disabling_value_is_rejected_by_its_field() {
        let defaults = QuicLimits::default();
        transport_config(&defaults).expect("default limits are valid");
        let rejected_field = |limits: QuicLimits| match transport_config(&limits) {
            Err(QuicBindError::InvalidLimit { field, .. }) => Some(field),
            _ => None,
        };
        let cases = [
            (
                "max_pending_datagrams",
                QuicLimits {
                    max_pending_datagrams: 0,
                    ..QuicLimits::default()
                },
            ),
            (
                "max_pending_bytes_per_stream",
                QuicLimits {
                    max_pending_bytes_per_stream: 0,
                    ..QuicLimits::default()
                },
            ),
            (
                "control_stream_reserve_bytes",
                QuicLimits {
                    control_stream_reserve_bytes: defaults.max_pending_connection_bytes,
                    ..QuicLimits::default()
                },
            ),
            (
                "control_stream_reserve_bytes",
                QuicLimits {
                    max_pending_connection_bytes: 0,
                    ..QuicLimits::default()
                },
            ),
            (
                "idle_timeout_ms",
                QuicLimits {
                    idle_timeout_ms: 0,
                    ..QuicLimits::default()
                },
            ),
            (
                "webtransport_handshake_timeout_ms",
                QuicLimits {
                    webtransport_handshake_timeout_ms: 0,
                    ..QuicLimits::default()
                },
            ),
            (
                "stream_receive_window",
                QuicLimits {
                    stream_receive_window: 0,
                    ..QuicLimits::default()
                },
            ),
            (
                "connection_receive_window",
                QuicLimits {
                    connection_receive_window: 0,
                    ..QuicLimits::default()
                },
            ),
            (
                "send_window",
                QuicLimits {
                    send_window: 0,
                    ..QuicLimits::default()
                },
            ),
            (
                "packet_threshold",
                QuicLimits {
                    packet_threshold: 2,
                    ..QuicLimits::default()
                },
            ),
            (
                "time_threshold",
                QuicLimits {
                    time_threshold: 0.99,
                    ..QuicLimits::default()
                },
            ),
            (
                "time_threshold",
                QuicLimits {
                    time_threshold: 10.01,
                    ..QuicLimits::default()
                },
            ),
            (
                "time_threshold",
                QuicLimits {
                    time_threshold: f32::NAN,
                    ..QuicLimits::default()
                },
            ),
            (
                "time_threshold",
                QuicLimits {
                    time_threshold: f32::INFINITY,
                    ..QuicLimits::default()
                },
            ),
        ];
        for (field, limits) in cases {
            assert_eq!(rejected_field(limits), Some(field), "{field}");
        }
    }

    /// Minimum and maximum allowed limit boundaries are themselves accepted.
    #[test]
    fn limit_boundaries_are_accepted() {
        let defaults = QuicLimits::default();
        for limits in [
            QuicLimits {
                packet_threshold: 3,
                time_threshold: 1.0,
                ..QuicLimits::default()
            },
            QuicLimits {
                time_threshold: 10.0,
                ..QuicLimits::default()
            },
            QuicLimits {
                control_stream_reserve_bytes: defaults.max_pending_connection_bytes - 1,
                max_pending_bytes_per_stream: 1,
                max_pending_datagrams: 1,
                idle_timeout_ms: 1,
                webtransport_handshake_timeout_ms: 1,
                stream_receive_window: 1,
                connection_receive_window: 1,
                send_window: 1,
                ..QuicLimits::default()
            },
        ] {
            transport_config(&limits).expect("boundary limits are valid");
        }
    }

    #[test]
    fn poll_drains_a_bounded_number_of_datagrams_per_call() {
        let mut transport = loopback(QuicNodeConfig::generate());
        let destination = transport.local_addr();

        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender");
        for _ in 0..MAX_DATAGRAMS_PER_POLL + 8 {
            sender.send_to(&[0u8; 8], destination).expect("send");
        }

        let udp = socket(&mut transport, false).clone_udp();
        let start = std::time::Instant::now();
        while !socket::has_queued_input(&udp) {
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "datagrams never arrived"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
        std::thread::sleep(Duration::from_millis(50));

        transport.poll(Now::from_millis(0)).expect("poll");
        assert!(
            socket::has_queued_input(&udp),
            "one poll must leave datagrams beyond the per-poll bound in the kernel buffer"
        );
        assert_eq!(
            transport.next_deadline(),
            Some(Deadline::IMMEDIATE),
            "a saturated batch has the driver poll again at once"
        );

        let start = std::time::Instant::now();
        while socket::has_queued_input(&udp) {
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "overflow never drained"
            );
            transport.poll(Now::from_millis(0)).expect("poll");
        }
    }

    #[test]
    fn poisoned_queued_datagram_is_dropped_without_failing_the_poll() {
        let mut transport = loopback(QuicNodeConfig::generate());
        let addr = transport.local_addresses().remove(0);
        transport
            .pending_events
            .push(TransportEvent::Listening { addr: addr.clone() });

        let good_destination = transport.local_addr();
        let socket = socket(&mut transport, false);
        socket.retain_datagram(&[0u8; 4], "[::1]:9".parse().expect("socket addr"));
        socket.retain_datagram(&[0u8; 4], good_destination);

        let events = transport.poll(Now::from_millis(0)).expect("poll");
        assert!(
            events
                .iter()
                .any(|event| matches!(event, TransportEvent::Listening { addr: a } if *a == addr)),
            "events queued before the poisoned datagram must still be delivered"
        );
        assert!(
            !transport.sockets.iter().any(Socket::has_pending),
            "the poisoned datagram must be dropped and the one behind it sent"
        );
    }

    #[test]
    fn sub_millisecond_timeouts_never_report_as_already_due() {
        let now = Now::from_millis(10_000);

        for timeout in [
            Duration::from_nanos(1),
            Duration::from_micros(1),
            Duration::from_micros(300),
            Duration::from_micros(999),
            Duration::from_millis(1),
        ] {
            let deadline = deadline_for_timeout(now, timeout);
            assert_eq!(
                deadline.millis_until(now),
                1,
                "{timeout:?} must round up to a whole millisecond"
            );
        }

        assert_eq!(
            deadline_for_timeout(now, Duration::from_micros(1_500)).millis_until(now),
            2
        );
        assert_eq!(
            deadline_for_timeout(now, Duration::from_millis(5)).millis_until(now),
            5
        );

        assert_eq!(
            deadline_for_timeout(now, Duration::ZERO).millis_until(now),
            0
        );
        assert!(deadline_for_timeout(now, Duration::ZERO).is_expired_at(now));
    }

    #[test]
    fn queued_datagrams_are_reported_before_the_first_poll() {
        let mut transport = loopback(QuicNodeConfig::generate());
        assert_eq!(transport.next_deadline(), None, "idle and never polled");

        let destination = transport.local_addr();
        socket(&mut transport, false).retain_datagram(&[0u8; 4], destination);

        let deadline = transport.next_deadline().expect("queued work must be due");
        assert!(
            deadline.is_expired_at(Now::from_millis(0)),
            "with no retained sample the deadline must be due on any timeline"
        );
    }

    #[test]
    fn next_deadline_is_near_while_outbound_work_is_queued() {
        let mut transport = loopback(QuicNodeConfig::generate());
        assert_eq!(transport.next_deadline(), None);

        let now = Now::from_millis(10_000);
        transport.poll(now).expect("poll");
        assert_eq!(
            transport.next_deadline(),
            None,
            "an idle transport arms no timer"
        );

        let destination = transport.local_addr();
        socket(&mut transport, false).retain_datagram(&[0u8; 4], destination);
        assert_eq!(
            transport.next_deadline(),
            Some(now.deadline_after(1)),
            "queued datagrams must keep the driver polling"
        );
    }

    #[test]
    fn explicit_dual_stack_wildcards_can_share_one_port() {
        let reservation = UdpSocket::bind("0.0.0.0:0").expect("reserve port");
        let port = reservation.local_addr().expect("reserved addr").port();
        drop(reservation);
        let transport = QuicTransport::bind(
            QuicNodeConfig::generate(),
            &[
                quic_addr(&format!("0.0.0.0:{port}")),
                quic_addr(&format!("[::]:{port}")),
            ],
        )
        .expect("same-port wildcard pair");
        assert_eq!(transport.local_addresses().len(), 2);
    }

    /// Sends one datagram to `transport`'s socket of `family` from loopback
    /// and returns once the kernel has queued it.
    fn deliver(transport: &mut QuicTransport, ipv6: bool) {
        let socket = socket(transport, ipv6);
        let port = socket.local_addr.port();
        let sender = UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).expect("sender");
        sender
            .send_to(&[1u8; 4], loopback_addr(ipv6, port))
            .expect("send datagram");
        let start = std::time::Instant::now();
        while !socket.has_queued_input() {
            assert!(
                start.elapsed() < Duration::from_secs(1),
                "datagram never arrived"
            );
            std::thread::sleep(Duration::from_millis(1));
        }
    }

    fn loopback_addr(ipv6: bool, port: u16) -> SocketAddr {
        if ipv6 {
            SocketAddr::from((std::net::Ipv6Addr::LOCALHOST, port))
        } else {
            SocketAddr::from(([127, 0, 0, 1], port))
        }
    }

    #[test]
    fn an_attached_dual_stack_transport_wakes_a_shared_poll_for_either_family() {
        for ipv6 in [false, true] {
            let mut latencies = Vec::new();
            for delay_ms in [3, 13, 23] {
                let mut transport =
                    QuicTransport::dual_stack(QuicNodeConfig::generate()).expect("bind");
                let mut poll = minip2p_transport::SharedPoll::new().expect("poll");
                poll.attach(&mut transport).expect("attach");
                let target = loopback_addr(ipv6, socket(&mut transport, ipv6).local_addr.port());
                let sender = std::thread::spawn(move || {
                    let sender = UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" })
                        .expect("sender");
                    std::thread::sleep(Duration::from_millis(delay_ms));
                    let sent = std::time::Instant::now();
                    sender.send_to(&[7u8; 4], target).expect("send datagram");
                    sent
                });

                let events = poll
                    .harvest(&mut transport, Duration::from_secs(5))
                    .expect("harvest");
                let woke = std::time::Instant::now();
                let sent = sender.join().expect("sender thread");

                assert!(events > 0, "ipv6 {ipv6}: woke without readiness");
                latencies.push(woke.saturating_duration_since(sent));
                assert!(socket(&mut transport, ipv6).has_queued_input());
            }
            let best = latencies.iter().min().expect("three trials");
            assert!(
                *best < Duration::from_millis(5),
                "ipv6 {ipv6}: woke after {latencies:?}"
            );
        }
    }

    /// Each datagram after a full drain raises a fresh edge (on Windows that
    /// needs the drain's `WouldBlock` to reach mio), and readiness that has
    /// been dispatched but not polled yet keeps the transport due.
    #[test]
    fn every_arrival_after_a_drain_wakes_the_poll_and_stays_due_until_polled() {
        let mut transport = loopback(QuicNodeConfig::generate());
        let mut poll = minip2p_transport::SharedPoll::new().expect("poll");
        poll.attach(&mut transport).expect("attach");
        let sender = UdpSocket::bind("127.0.0.1:0").expect("sender");
        let now = Now::from_millis(0);
        for round in 0..3 {
            sender
                .send_to(&[round; 4], transport.local_addr())
                .expect("send");
            let events = poll
                .harvest(&mut transport, Duration::from_secs(5))
                .expect("harvest");
            assert!(events > 0, "round {round}: no wakeup after the drain");
            assert_eq!(
                transport.next_deadline(),
                Some(Deadline::IMMEDIATE),
                "round {round}: dispatched readiness is due until polled"
            );
            transport.poll(now).expect("poll drains");
            assert!(
                transport
                    .next_deadline()
                    .is_none_or(|deadline| !deadline.is_expired_at(now)),
                "round {round}: nothing left owed once polled"
            );
        }
    }

    #[test]
    fn an_unattached_transport_reads_every_socket_when_polled() {
        let mut transport = QuicTransport::dual_stack(QuicNodeConfig::generate()).expect("bind");
        for ipv6 in [false, true] {
            deliver(&mut transport, ipv6);
        }
        transport.poll(Now::from_millis(0)).expect("poll");
        for ipv6 in [false, true] {
            assert!(
                !socket(&mut transport, ipv6).has_queued_input(),
                "ipv6 {ipv6}: left unread"
            );
        }
    }

    #[test]
    fn dns_hosts_are_refused_with_a_resolve_first_error() {
        let named = PeerAddr::new(
            "/dns4/localhost/udp/9/quic-v1".parse().expect("dns addr"),
            Ed25519Keypair::generate().peer_id(),
        )
        .expect("peer addr");
        let assert_resolve_first = |result: Result<(), TransportError>| {
            assert!(
                matches!(&result, Err(TransportError::InvalidAddress { reason, .. })
                    if reason.contains("resolve it to /ip4 or /ip6 first")),
                "got {result:?}"
            );
        };

        let mut transport = QuicTransport::dual_stack(QuicNodeConfig::generate()).expect("bind");
        assert_resolve_first(transport.dial(&named).map(drop));
        assert_resolve_first(transport.send_datagram(named.transport(), b"x"));
    }

    #[test]
    fn configured_namespaces_stamp_each_family_s_connection_ids() {
        let config = QuicNodeConfig::generate().with_namespaces(QuicNamespaces::MESH);
        let mut transport = QuicTransport::dual_stack(config).expect("bind");
        assert_eq!(
            transport.namespaces(),
            vec![
                ConnectionNamespace::MESH_IPV4,
                ConnectionNamespace::MESH_IPV6
            ]
        );
        for (addr, namespace) in [
            ("127.0.0.1:9", ConnectionNamespace::MESH_IPV4),
            ("[::1]:9", ConnectionNamespace::MESH_IPV6),
        ] {
            let id = transport.dial(&target(addr)).expect("dial");
            assert_eq!(id.namespace(), namespace, "{addr}");
        }

        assert_eq!(
            QuicNamespaces::new(
                ConnectionNamespace::MESH_IPV4,
                ConnectionNamespace::MESH_IPV4
            ),
            None
        );
    }

    #[test]
    fn dual_stack_dials_and_datagrams_leave_from_the_matching_family() {
        let mut transport = QuicTransport::dual_stack(QuicNodeConfig::generate()).expect("bind");
        for (ipv6, namespace) in [
            (false, ConnectionNamespace::QUIC_IPV4),
            (true, ConnectionNamespace::QUIC_IPV6),
        ] {
            let receiver =
                UdpSocket::bind(if ipv6 { "[::1]:0" } else { "127.0.0.1:0" }).expect("receiver");
            let target_addr = receiver.local_addr().expect("receiver addr");
            let id = transport
                .dial(&target(&target_addr.to_string()))
                .expect("dial");
            assert_eq!(id.namespace(), namespace);
            transport
                .send_datagram(&quic_addr(&target_addr.to_string()), b"punch")
                .expect("datagram");

            let port = socket(&mut transport, ipv6).local_addr.port();
            let mut buf = [0u8; 2048];
            receiver
                .set_read_timeout(Some(Duration::from_secs(2)))
                .expect("timeout");
            for _ in 0..2 {
                let (_, from) = receiver.recv_from(&mut buf).expect("a datagram");
                assert_eq!(from.port(), port, "ipv6 {ipv6}");
            }
        }
    }

    #[test]
    fn a_single_family_transport_names_the_missing_family() {
        let mut transport = loopback(QuicNodeConfig::generate());
        for result in [
            transport.dial(&target("[::1]:9")).map(drop),
            transport.send_datagram(&quic_addr("[::1]:9"), b"x"),
            transport.listen(&quic_addr("[::1]:9")).map(drop),
        ] {
            assert!(
                matches!(&result, Err(TransportError::InvalidAddress { reason, .. })
                    if reason.contains("no ipv6 socket")),
                "got {result:?}"
            );
        }
    }

    #[test]
    fn the_connection_limit_holds_across_sockets() {
        let limits = QuicLimits {
            max_connections: 2,
            ..QuicLimits::default()
        };
        let mut transport =
            QuicTransport::dual_stack(QuicNodeConfig::generate().with_limits(limits))
                .expect("bind");
        transport.dial(&target("127.0.0.1:9")).expect("ipv4");
        transport.dial(&target("[::1]:9")).expect("ipv6");
        for family in ["127.0.0.1:9", "[::1]:9"] {
            assert_eq!(
                transport.dial(&target(family)),
                Err(TransportError::ResourceExhausted {
                    resource: "QUIC connections"
                }),
                "{family}: both sockets share the limit"
            );
        }
    }

    #[test]
    fn ids_from_another_transport_are_unknown() {
        let mut transport = QuicTransport::dual_stack(QuicNodeConfig::generate()).expect("bind");
        let foreign =
            ConnectionId::namespaced(ConnectionNamespace::TCP_IPV4, 1).expect("id in range");
        assert_eq!(
            transport.open_stream(foreign),
            Err(TransportError::ConnectionNotFound { id: foreign })
        );
        assert_eq!(
            transport.close(foreign),
            Err(TransportError::ConnectionNotFound { id: foreign })
        );
    }

    /// The controller and thresholds reach each connection's engine: the
    /// built transport config carries both thresholds, and an accepted
    /// connection runs the chosen controller.
    #[test]
    fn congestion_tuning_reaches_the_engine() {
        use crate::test_peer::{accept, listening_server};
        for controller in [
            CongestionController::Cubic,
            CongestionController::NewReno,
            CongestionController::Bbr,
        ] {
            let limits = QuicLimits {
                congestion_controller: controller,
                packet_threshold: 10,
                time_threshold: 2.0,
                ..QuicLimits::default()
            };
            let config = format!("{:?}", transport_config(&limits).expect("valid limits"));
            assert!(
                config.contains("packet_threshold: 10") && config.contains("time_threshold: 2.0"),
                "{config}"
            );

            let mut server = listening_server(limits);
            let (_peer, id) = accept(&mut server, &mut [], |_| {});
            let running = server
                .connections
                .get_mut(&id)
                .expect("connection")
                .engine()
                .congestion_state()
                .clone_box()
                .into_any()
                .downcast::<close_window::CloseWindow>()
                .expect("every controller is wrapped")
                .into_inner()
                .into_any();
            let running = if running.is::<congestion::Cubic>() {
                CongestionController::Cubic
            } else if running.is::<congestion::NewReno>() {
                CongestionController::NewReno
            } else if running.is::<congestion::Bbr>() {
                CongestionController::Bbr
            } else {
                panic!("an unknown controller runs")
            };
            assert_eq!(running, controller);
        }
    }

    /// A quiet connection sends an ack-eliciting packet at least every
    /// keepalive interval (plus slack) for longer than the idle timeout, so
    /// neither side idles out. The raw peer sends nothing ack-eliciting
    /// itself, so the PING frames it receives are the server's keepalives,
    /// and the cadence holds whatever PTO the handshake measured.
    #[test]
    fn quiet_connection_sends_keepalives_past_the_idle_timeout() {
        use crate::test_peer::{accept, now, server_with_idle_timeout};
        use std::time::Instant;

        const IDLE_MS: u64 = 1_000;
        let interval = Duration::from_millis(IDLE_MS / 2);
        let max_gap = interval + interval / 2;
        let window = Duration::from_millis(2 * IDLE_MS);

        let mut server = server_with_idle_timeout(IDLE_MS);
        let (mut peer, id) = accept(&mut server, &mut [], |config| {
            config.keep_alive_interval(None);
        });

        let start = Instant::now();
        let mut arrivals = vec![start];
        let mut pings = peer.conn().stats().frame_rx.ping;
        let mut closed = false;
        while start.elapsed() < window {
            std::thread::sleep(Duration::from_millis(2));
            closed |= server.poll(now()).expect("poll").iter().any(
                |event| matches!(event, TransportEvent::Closed { id: closed, .. } if *closed == id),
            );
            peer.pump();
            let seen = peer.conn().stats().frame_rx.ping;
            if seen > pings {
                pings = seen;
                arrivals.push(Instant::now());
            }
        }
        arrivals.push(Instant::now());

        assert!(!closed, "the server must not idle out");
        assert!(!peer.is_closed(), "the peer must not idle out");
        let longest = arrivals
            .windows(2)
            .map(|pair| pair[1] - pair[0])
            .max()
            .expect("at least two instants");
        assert!(
            longest <= max_gap,
            "the server went quiet for {longest:?}, longer than {max_gap:?}"
        );
    }

    #[test]
    fn invalid_and_missing_interfaces_fail_closed_at_bind() {
        let addr = quic_addr("127.0.0.1:0");

        for bad in ["", "eth0\0bad"] {
            let config = QuicNodeConfig::generate().with_interface(bad);
            assert_eq!(config.interface(), Some(bad));
            let err = QuicTransport::bind(config, std::slice::from_ref(&addr))
                .err()
                .expect("invalid interface name must fail");
            assert!(
                matches!(
                    err,
                    QuicBindError::Interface {
                        operation: "validate",
                        kind: IoErrorKind::InvalidInput,
                        ..
                    }
                ),
                "got {err:?}"
            );
        }

        let missing = "minip2p-no-if0";
        let config = QuicNodeConfig::generate().with_interface(missing);
        let err = QuicTransport::bind(config, std::slice::from_ref(&addr))
            .err()
            .expect("missing interface must fail");
        #[cfg(target_os = "linux")]
        assert_eq!(
            err,
            QuicBindError::InterfaceNotFound {
                interface: missing.to_owned()
            }
        );
        #[cfg(not(target_os = "linux"))]
        assert!(matches!(
            err,
            QuicBindError::InterfaceUnsupported { interface, .. } if interface == missing
        ));
    }
}
