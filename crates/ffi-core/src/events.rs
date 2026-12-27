//! Binding-agnostic event model and upstream event conversion.

#[cfg(feature = "pubsub")]
use minip2p::GossipsubEvent;
use minip2p::{
    ConnectFailure, ConnectOutcome, ConnectionCloseReason as UpstreamConnectionCloseReason,
    EndpointEvent, IdentifyMessage, Multiaddr, Path, PingFailure as UpstreamPingFailure,
    SwarmErrorKind,
};
#[cfg(feature = "driver")]
use minip2p::{DiscoveryEvent, DiscoverySource as UpstreamDiscoverySource};
#[cfg(any(feature = "driver", feature = "relay"))]
use minip2p::{NatEvent, ReachabilityState};

/// Foreign-friendly snapshot of a peer's Identify message.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "camelCase")
)]
pub struct IdentifyInfo {
    /// Protobuf-encoded libp2p public key, when supplied.
    #[cfg_attr(
        feature = "serde",
        serde(
            skip_serializing_if = "Option::is_none",
            serialize_with = "crate::js_shape::optional_bytes"
        )
    )]
    pub public_key: Option<Vec<u8>>,
    /// Listen addresses advertised by the peer.
    pub listen_addrs: Vec<String>,
    /// Protocol ids advertised by the peer.
    pub protocols: Vec<String>,
    /// Address the peer observed for this endpoint, when supplied.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub observed_addr: Option<String>,
    /// Remote libp2p protocol version, when supplied.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub protocol_version: Option<String>,
    /// Remote agent version, when supplied.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub agent_version: Option<String>,
}

/// Full identity allocated for an outbound application stream.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "camelCase")
)]
pub struct OpenStreamResult {
    /// Transport connection carrying the stream.
    pub conn_id: u64,
    /// Opaque stream id.
    pub stream_id: u64,
}

impl From<minip2p::StreamKey> for OpenStreamResult {
    fn from(stream: minip2p::StreamKey) -> Self {
        Self {
            conn_id: stream.conn_id().as_u64(),
            stream_id: stream.stream_id().as_u64(),
        }
    }
}

/// State snapshot of a peer's established connection; see
/// `minip2p::ConnectionInfo`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "camelCase")
)]
pub struct ConnectionInfo {
    /// The peer on the other end.
    pub peer_id: String,
    /// Endpoint-local transport connection id.
    pub conn_id: u64,
    /// Remote transport address the transport reported; a circuit reports
    /// `/p2p/<relay>/p2p-circuit`.
    pub remote_addr: String,
    /// How the connection was made.
    pub path: PathKind,
    /// Protocols this connection advertised through Identify, once it is
    /// ready (`PeerReady` for this `conn_id`); `None` until then, distinct
    /// from an empty list. Readiness, connection and protocols come from one
    /// snapshot, so a ready wait can trust them together.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub ready_protocols: Option<Vec<String>>,
}

/// Coarse local reachability state.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum Reachability {
    /// Not enough evidence is available.
    Unknown,
    /// The endpoint is directly reachable.
    Public,
    /// The endpoint needs traversal or relay assistance.
    Private,
}

/// How an established connection was made; see `minip2p::Path`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(tag = "tag", content = "inner", rename_all_fields = "camelCase")
)]
pub enum PathKind {
    /// A direct connection we dialed or accepted.
    Direct,
    /// A direct connection made by a DCUtR hole punch.
    Punched,
    /// Traffic is carried through a relay.
    Relayed {
        /// Relay carrying the circuit.
        relay_peer_id: String,
    },
}

/// Why one connection ended; see `minip2p::ConnectionCloseReason`.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(tag = "tag", content = "inner", rename_all_fields = "camelCase")
)]
pub enum ConnectionCloseReason {
    /// We closed it.
    Local,
    /// The peer closed it with `code`: its QUIC CONNECTION_CLOSE code, or
    /// its Yamux `GoAway` code on TCP and relay circuits.
    Remote {
        /// The peer's close code.
        code: u64,
    },
    /// The peer went silent (an idle, keepalive or handshake timeout).
    TimedOut,
    /// The peer stopped reading (a TCP send stall).
    Stalled,
    /// Anything else that ended it.
    Error {
        /// Human-readable description.
        message: String,
    },
}

impl From<UpstreamConnectionCloseReason> for ConnectionCloseReason {
    fn from(reason: UpstreamConnectionCloseReason) -> Self {
        match reason {
            UpstreamConnectionCloseReason::Local => Self::Local,
            UpstreamConnectionCloseReason::Remote { code } => Self::Remote { code },
            UpstreamConnectionCloseReason::TimedOut => Self::TimedOut,
            UpstreamConnectionCloseReason::Stalled => Self::Stalled,
            UpstreamConnectionCloseReason::Error(message) => Self::Error { message },
            other => Self::Error {
                message: other.to_string(),
            },
        }
    }
}

/// Why a ping attempt failed; see `minip2p::PingFailure`.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum PingFailure {
    /// The ping deadline (`pingMs`, from the ping call) ran out before the
    /// echo: opening the stream, negotiating it, or the echo itself.
    TimedOut,
    /// The transport refused to open the ping stream.
    OpenFailed,
    /// The peer refused the ping protocol, or broke its negotiation.
    Rejected,
    /// The ping stream closed, was reset, or carried a bad echo first.
    StreamClosed,
}

impl From<UpstreamPingFailure> for PingFailure {
    fn from(cause: UpstreamPingFailure) -> Self {
        match cause {
            UpstreamPingFailure::TimedOut => Self::TimedOut,
            UpstreamPingFailure::OpenFailed => Self::OpenFailed,
            UpstreamPingFailure::Rejected => Self::Rejected,
            UpstreamPingFailure::StreamClosed => Self::StreamClosed,
        }
    }
}

/// Source that contributed a discovery observation.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum DiscoverySource {
    /// Public-key-authenticated signed beacon.
    SignedBeacon,
    /// Unauthenticated local-link mDNS observation.
    Mdns,
}

/// Category of a non-fatal endpoint runtime error.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum EndpointErrorKind {
    /// Underlying transport operation failed.
    Transport,
    /// Multistream negotiation failed.
    Multistream,
    /// Identify protocol failed.
    Identify,
    /// Ping protocol failed.
    Ping,
    /// Identify stream setup was rejected.
    IdentifyStreamRejected,
    /// Outbound stream opening failed.
    OpenStreamFailed,
    /// The remote does not support a requested protocol.
    UnsupportedProtocol,
    /// The swarm driver contract failed.
    Driver,
}

/// Category of a failed NAT connection attempt.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum NatErrorKind {
    /// No usable direct or relayed path exists.
    NoPathAvailable,
    /// The connection attempt timed out.
    Timeout,
    /// A transport dial failed.
    DialFailed,
    /// A traversal protocol exchange failed.
    Protocol,
    /// A relay refused the circuit.
    RelayRefused,
}

/// Category of an mDNS failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum MdnsFailureKind {
    /// The platform cannot provide mDNS sockets.
    Unsupported,
    /// An interface has no usable address.
    NoInterfaceAddress,
    /// A send named an interface that has gone away.
    UnknownInterface,
    /// A goodbye could not be sent before shutdown gave up on a full send
    /// buffer.
    Congested,
    /// A datagram is larger than the carrier can ever send.
    Oversized,
    /// The interface id space is exhausted.
    InterfaceIdsExhausted,
    /// Platform I/O failed.
    Io,
}

/// Why a connection's first Identify exchange failed; see
/// [`P2pEvent::IdentifyFailed`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum IdentifyFailure {
    /// The exchange did not finish within the Identify deadline of the
    /// connection establishing.
    TimedOut,
    /// The transport refused to open the Identify stream.
    OpenFailed,
    /// The peer refused Identify during protocol negotiation.
    Rejected,
    /// The stream was reset, or closed during negotiation, before the
    /// peer's reply arrived.
    ClosedEarly,
    /// The peer's negotiation or Identify reply was malformed.
    Malformed,
}

impl From<minip2p::IdentifyFailure> for IdentifyFailure {
    fn from(cause: minip2p::IdentifyFailure) -> Self {
        use minip2p::IdentifyFailure as Upstream;
        match cause {
            Upstream::TimedOut => Self::TimedOut,
            Upstream::OpenFailed => Self::OpenFailed,
            Upstream::Rejected => Self::Rejected,
            Upstream::ClosedEarly => Self::ClosedEarly,
            Upstream::Malformed => Self::Malformed,
        }
    }
}

/// Category of a fatal background-driver failure.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum DriverFailureKind {
    /// The transport driver failed.
    Transport,
    /// The swarm driver failed.
    Swarm,
    /// An internal driver invariant failed.
    Invariant,
    /// The background pump panicked.
    Panic,
}

/// How the driver's closing drain ended; see [`P2pEvent::EndpointClosed`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(feature = "serde", derive(serde::Serialize))]
pub enum CloseOutcome {
    /// Every tracked connection finished its teardown in time.
    Drained,
    /// The stop deadline passed with connections still tracked.
    DeadlineExpired,
    /// Driving the transports failed and ended the drain early, or the
    /// driver panicked and dropped the endpoint without a drain.
    Failed,
}

#[cfg(feature = "driver")]
impl From<minip2p::CloseOutcome> for CloseOutcome {
    fn from(outcome: minip2p::CloseOutcome) -> Self {
        match outcome {
            minip2p::CloseOutcome::Drained => Self::Drained,
            minip2p::CloseOutcome::DeadlineExpired => Self::DeadlineExpired,
            minip2p::CloseOutcome::Failed => Self::Failed,
        }
    }
}

/// A connection still tracked when the closing drain ended.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Record))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(rename_all = "camelCase")
)]
pub struct UnfinishedConnection {
    /// Endpoint-local transport connection id.
    pub conn_id: u64,
    /// Remote peer; `None` for an inbound handshake that had not identified
    /// one yet.
    #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
    pub peer_id: Option<String>,
}

/// Event delivered by the native endpoint driver.
#[derive(Clone, Debug, Eq, PartialEq)]
#[cfg_attr(feature = "uniffi", derive(uniffi::Enum))]
#[cfg_attr(
    feature = "serde",
    derive(serde::Serialize),
    serde(tag = "tag", content = "inner", rename_all_fields = "camelCase")
)]
pub enum P2pEvent {
    /// Native event carry overflow discarded source events.
    EventsDropped {
        /// Events discarded since the previous diagnostic.
        dropped: u64,
        /// Events discarded since this driver started.
        total_dropped: u64,
        /// Every Connect ID whose terminal event (PathEstablished /
        /// ConnectFailed / ConnectCancelled) was among the dropped events
        /// since the previous diagnostic. Foreign waits on exactly these IDs
        /// must settle with a delivery-loss error and recover through State
        /// getters; every other attempt's terminal is still delivered.
        terminal_connect_ids: Vec<u64>,
    },
    /// The background driver terminated after a fatal failure.
    DriverFailed {
        /// Machine-readable failure category.
        kind: DriverFailureKind,
        /// Human-readable diagnostic detail.
        detail: String,
    },
    /// The driver finished shutting down: its last event, after
    /// [`P2pEndpoint::stop`](crate::P2pEndpoint::stop) or a
    /// [`P2pEvent::DriverFailed`], when a failed driver tears down at once.
    EndpointClosed {
        /// How the closing drain ended.
        outcome: CloseOutcome,
        /// Connections still tracked when it ended. Empty means no tracked
        /// teardown remains, not that peers acknowledged it.
        unfinished: Vec<UnfinishedConnection>,
    },
    /// A peer went from disconnected to connected over a verified connection.
    ConnectionEstablished {
        /// Remote peer.
        peer_id: String,
        /// Endpoint-local transport connection id.
        conn_id: u64,
    },
    /// The peer's last connection closed; the peer is now disconnected.
    ConnectionClosed {
        /// Remote peer.
        peer_id: String,
        /// Endpoint-local transport connection id.
        conn_id: u64,
        /// Why it closed. A failure that ended it is reported here, not as
        /// a separate `EndpointError`.
        reason: ConnectionCloseReason,
    },
    /// A newer connection took the peer's single connection slot from
    /// `old_conn_id`.
    /// The peer stays connected; every stream on `old_conn_id` ended with
    /// it, and a fresh `PeerReady` follows for `new_conn_id`.
    ConnectionReplaced {
        /// Remote peer.
        peer_id: String,
        /// The replaced connection id.
        old_conn_id: u64,
        /// The connection id now carrying the peer.
        new_conn_id: u64,
    },
    /// A peer's connection completed Identify and is ready for application
    /// protocols. Fires once per connection; one whose `conn_id` is no longer
    /// the peer's current connection is stale.
    PeerReady {
        /// Remote peer.
        peer_id: String,
        /// The connection that became ready.
        conn_id: u64,
        /// Protocols advertised by the peer.
        protocols: Vec<String>,
    },
    /// A peer supplied a new Identify snapshot.
    IdentifyReceived {
        /// Remote peer.
        peer_id: String,
        /// The connection the snapshot arrived on.
        conn_id: u64,
        /// Decoded Identify information.
        info: IdentifyInfo,
    },
    /// A ping round-trip measurement completed.
    PingRttMeasured {
        /// Remote peer.
        peer_id: String,
        /// The connection the ping was measured on.
        conn_id: u64,
        /// Round-trip duration in milliseconds.
        rtt_ms: u64,
    },
    /// A ping attempt ended without an echo. Every accepted ping ends in one
    /// `PingRttMeasured` or `PingFailed`, unless its connection closes first.
    PingFailed {
        /// Remote peer.
        peer_id: String,
        /// The connection the ping was sent on.
        conn_id: u64,
        /// Why it failed.
        cause: PingFailure,
    },
    /// A custom application stream completed protocol negotiation.
    StreamReady {
        /// Remote peer.
        peer_id: String,
        /// Transport connection carrying the stream.
        conn_id: u64,
        /// Opaque stream id.
        stream_id: u64,
        /// Negotiated application protocol.
        protocol_id: String,
        /// Whether this endpoint initiated the stream.
        initiated_locally: bool,
    },
    /// Bytes arrived on a custom application stream.
    StreamData {
        /// Remote peer.
        peer_id: String,
        /// Transport connection carrying the stream.
        conn_id: u64,
        /// Opaque stream id.
        stream_id: u64,
        /// Received bytes.
        #[cfg_attr(feature = "serde", serde(serialize_with = "crate::js_shape::bytes"))]
        data: Vec<u8>,
    },
    /// A write that `send_stream` reported as pending has been fully
    /// accepted; the stream takes the next write.
    StreamWriteAccepted {
        /// Remote peer.
        peer_id: String,
        /// Transport connection carrying the stream.
        conn_id: u64,
        /// Opaque stream id.
        stream_id: u64,
    },
    /// The remote asked this side to stop sending on a stream. Writes now
    /// fail, and a pending write's held bytes were dropped; reads continue.
    StreamWriteStopped {
        /// Remote peer.
        peer_id: String,
        /// Transport connection carrying the stream.
        conn_id: u64,
        /// Opaque stream id.
        stream_id: u64,
        /// Application error code the remote supplied.
        error_code: u64,
    },
    /// The remote peer half-closed its stream write side.
    StreamRemoteWriteClosed {
        /// Remote peer.
        peer_id: String,
        /// Transport connection carrying the stream.
        conn_id: u64,
        /// Opaque stream id.
        stream_id: u64,
    },
    /// A custom application stream fully closed.
    StreamClosed {
        /// Remote peer.
        peer_id: String,
        /// Transport connection that carried the stream.
        conn_id: u64,
        /// Opaque stream id.
        stream_id: u64,
    },
    /// A non-fatal endpoint error occurred.
    EndpointError {
        /// Machine-readable category.
        kind: EndpointErrorKind,
        /// Remote peer, when known.
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        peer_id: Option<String>,
        /// Transport connection, when known.
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        conn_id: Option<u64>,
        /// Transport stream, when known.
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        stream_id: Option<u64>,
        /// Human-readable diagnostic detail.
        detail: String,
    },
    /// The local reachability verdict changed.
    ReachabilityChanged {
        /// Previous verdict.
        previous: Reachability,
        /// Current verdict.
        current: Reachability,
        /// AutoNAT-confirmed public addresses.
        confirmed_addrs: Vec<String>,
    },
    /// The listen set changed without a `listen` call, as when a
    /// WebTransport listener's certificate rotates: `addrs` is the whole new
    /// set, with `/p2p/<local>`, for the app to republish. External and
    /// public address changes never fire it.
    ListenAddressesChanged {
        /// Every listen address.
        addrs: Vec<String>,
    },
    /// AutoNAT confirmed a changed public address set.
    PublicAddressesChanged {
        /// Current public addresses.
        addrs: Vec<String>,
    },
    /// A relay reservation was acquired or renewed.
    RelayReserved {
        /// Relay holding the reservation.
        relay_peer_id: String,
        /// Absolute relay-reported expiry, when present.
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        expires_unix_secs: Option<u64>,
    },
    /// A relay reservation was lost.
    RelayReservationLost {
        /// Relay that held the reservation.
        relay_peer_id: String,
    },
    /// The first usable path for an attempt became available.
    PathEstablished {
        /// Endpoint-local connection-attempt id.
        connect_id: u64,
        /// Remote peer.
        peer_id: String,
        /// Transport connection the attempt settled on.
        conn_id: u64,
        /// Established path.
        path: PathKind,
    },
    /// An inbound relay circuit became a usable path.
    InboundPathEstablished {
        /// Remote peer.
        peer_id: String,
        /// Established relayed path.
        path: PathKind,
        /// Circuit connection carrying the path.
        conn_id: u64,
    },
    /// A better path replaced an earlier path.
    PathUpgraded {
        /// Endpoint-local connection-attempt id.
        connect_id: u64,
        /// Remote peer.
        peer_id: String,
        /// Previous path.
        from: PathKind,
        /// Replacement path.
        to: PathKind,
        /// Connection that carried the previous path.
        old_conn_id: u64,
        /// Connection carrying the replacement path.
        new_conn_id: u64,
    },
    /// One DCUtR hole-punch round failed; the relay holder may start the
    /// next one.
    HolePunchFailed {
        /// Endpoint-local connection-attempt id.
        connect_id: u64,
        /// One-based DCUtR round.
        attempt: u32,
        /// Human-readable failure detail.
        reason: String,
    },
    /// A connection attempt ended without a usable path.
    ConnectFailed {
        /// Endpoint-local connection-attempt id.
        connect_id: u64,
        /// Remote peer.
        peer_id: String,
        /// Machine-readable failure category.
        kind: NatErrorKind,
        /// Human-readable failure detail.
        detail: String,
    },
    /// A Connection attempt was cancelled by `cancel_connect` before it
    /// settled. Terminal for that Connect ID.
    ConnectCancelled {
        /// Endpoint-local connection-attempt id.
        connect_id: u64,
        /// Remote peer.
        peer_id: String,
    },
    /// An inbound circuit upgraded to a direct connection.
    InboundDirectUpgrade {
        /// Remote peer.
        peer_id: String,
        /// Circuit connection that carried the relayed path.
        old_conn_id: u64,
        /// Direct connection now carrying the peer.
        new_conn_id: u64,
    },
    /// An accepted pubsub message arrived.
    ///
    /// When unsigned messages are enabled, `signed` can be `false`; hosts
    /// must treat both `from_peer_id` and `data` as unauthenticated unless
    /// `signed` is `true`.
    Message {
        /// Publisher identity.
        from_peer_id: String,
        /// Topics carried by the message.
        topics: Vec<String>,
        /// Application payload.
        #[cfg_attr(feature = "serde", serde(serialize_with = "crate::js_shape::bytes"))]
        data: Vec<u8>,
        /// Opaque publisher sequence number.
        #[cfg_attr(feature = "serde", serde(serialize_with = "crate::js_shape::bytes"))]
        seqno: Vec<u8>,
        /// Whether the message carried a verified signature.
        signed: bool,
    },
    /// A peer announced a subscription.
    PeerSubscribed {
        /// Remote peer.
        peer_id: String,
        /// Subscribed topic.
        topic: String,
    },
    /// A peer's subscription ended: withdrawn, or its connection closed or was replaced.
    PeerUnsubscribed {
        /// Remote peer.
        peer_id: String,
        /// Unsubscribed topic.
        topic: String,
    },
    /// Gossipsub outbound work was discarded.
    GossipsubOutboundFailure {
        /// Destination peer.
        peer_id: String,
        /// Human-readable failure detail.
        reason: String,
    },
    /// A peer violated the gossipsub protocol.
    GossipsubProtocolViolation {
        /// Offending peer.
        peer_id: String,
        /// Human-readable violation detail.
        reason: String,
    },
    /// Discovery introduced a peer.
    PeerDiscovered {
        /// Discovered peer.
        peer_id: String,
        /// Current merged address snapshot.
        addrs: Vec<String>,
        /// Observation source.
        source: DiscoverySource,
    },
    /// Discovery updated a peer.
    PeerUpdated {
        /// Updated peer.
        peer_id: String,
        /// Current merged address snapshot.
        addrs: Vec<String>,
        /// Observation source.
        source: DiscoverySource,
    },
    /// A discovered peer expired or was evicted.
    PeerExpired {
        /// Removed peer.
        peer_id: String,
    },
    /// An automatic discovery dial failed.
    DiscoveryDialFailed {
        /// Peer that could not be reached.
        peer_id: String,
        /// Human-readable failure detail.
        reason: String,
    },
    /// mDNS hit a hard failure. mDNS keeps running and retries, and a
    /// failure on one network interface leaves the others working. Reported
    /// when each failure starts or changes, and followed by `MdnsRecovered`
    /// once nothing is failing. A goodbye that failed during shutdown is
    /// final.
    MdnsFailed {
        /// What kind of failure.
        kind: MdnsFailureKind,
        /// Human-readable failure detail.
        detail: String,
    },
    /// mDNS recovered from every `MdnsFailed`: no interface is failing.
    MdnsRecovered,
    /// A discovery source supplied an invalid claim.
    DiscoveryProtocolViolation {
        /// Claimed peer, when identifiable.
        #[cfg_attr(feature = "serde", serde(skip_serializing_if = "Option::is_none"))]
        peer_id: Option<String>,
        /// Observation source.
        source: DiscoverySource,
        /// Human-readable violation detail.
        reason: String,
        /// Additional violations folded into this event.
        suppressed: u32,
    },
    /// The first Identify exchange on `conn_id` failed, so the connection
    /// never becomes ready. The Endpoint closes it, so its
    /// `ConnectionClosed` follows; redial to try again. A ready connection
    /// never fails this way.
    IdentifyFailed {
        /// Remote peer.
        peer_id: String,
        /// The connection whose first Identify failed.
        conn_id: u64,
        /// Why it failed.
        cause: IdentifyFailure,
    },
    /// A listener could not take an inbound connection (out of file
    /// descriptors, say). The listener stays open and keeps retrying;
    /// reported once per change in failure state, and followed by
    /// `ListenerRecovered` once a connection is accepted again.
    ListenerError {
        /// The listener's bound address.
        addr: String,
        /// Human-readable failure detail.
        detail: String,
    },
    /// A listener accepted a connection again after its last
    /// `ListenerError`.
    ListenerRecovered {
        /// The listener's bound address.
        addr: String,
    },
    /// The transport failed to send a hole-punch datagram during an inbound
    /// DCUtR round; reported at most once per round. The round continues.
    InboundHolePunchSendFailed {
        /// Peer the circuit's hole punch targets.
        peer_id: String,
        /// One-based DCUtR round.
        attempt: u32,
        /// Punch target of the first datagram that failed.
        target: String,
        /// Human-readable failure detail.
        reason: String,
    },
}

/// Edge-triggered notification implemented by a binding shell.
pub trait EventDoorbell: Send + Sync {
    /// Reports that the event carry changed from empty to non-empty.
    fn on_events_ready(&self);
}

pub(crate) fn convert_swarm(event: EndpointEvent) -> Option<P2pEvent> {
    Some(match event {
        EndpointEvent::ConnectionEstablished { peer_id, conn_id } => {
            P2pEvent::ConnectionEstablished {
                peer_id: peer_id.to_base58(),
                conn_id: conn_id.as_u64(),
            }
        }
        EndpointEvent::ConnectionClosed {
            peer_id,
            conn_id,
            reason,
        } => P2pEvent::ConnectionClosed {
            peer_id: peer_id.to_base58(),
            conn_id: conn_id.as_u64(),
            reason: reason.into(),
        },
        EndpointEvent::ConnectionReplaced {
            peer_id, old, new, ..
        } => P2pEvent::ConnectionReplaced {
            peer_id: peer_id.to_base58(),
            old_conn_id: old.as_u64(),
            new_conn_id: new.as_u64(),
        },
        EndpointEvent::IdentifyReceived {
            peer_id,
            conn_id,
            info,
        } => P2pEvent::IdentifyReceived {
            peer_id: peer_id.to_base58(),
            conn_id: conn_id.as_u64(),
            info: convert_identify(&info),
        },
        EndpointEvent::PeerReady {
            peer_id,
            conn_id,
            protocols,
        } => P2pEvent::PeerReady {
            peer_id: peer_id.to_base58(),
            conn_id: conn_id.as_u64(),
            protocols,
        },
        EndpointEvent::PingRttMeasured {
            peer_id,
            conn_id,
            rtt_ms,
        } => P2pEvent::PingRttMeasured {
            peer_id: peer_id.to_base58(),
            conn_id: conn_id.as_u64(),
            rtt_ms,
        },
        EndpointEvent::IdentifyFailed {
            peer_id,
            conn_id,
            cause,
        } => P2pEvent::IdentifyFailed {
            peer_id: peer_id.to_base58(),
            conn_id: conn_id.as_u64(),
            cause: cause.into(),
        },
        EndpointEvent::PingFailed {
            peer_id,
            conn_id,
            cause,
        } => P2pEvent::PingFailed {
            peer_id: peer_id.to_base58(),
            conn_id: conn_id.as_u64(),
            cause: cause.into(),
        },
        EndpointEvent::StreamReady {
            peer_id,
            stream,
            protocol_id,
            initiated_locally,
            ..
        } => P2pEvent::StreamReady {
            peer_id: peer_id.to_base58(),
            conn_id: stream.conn_id().as_u64(),
            stream_id: stream.stream_id().as_u64(),
            protocol_id,
            initiated_locally,
        },
        EndpointEvent::StreamData {
            peer_id,
            stream,
            data,
        } => P2pEvent::StreamData {
            peer_id: peer_id.to_base58(),
            conn_id: stream.conn_id().as_u64(),
            stream_id: stream.stream_id().as_u64(),
            data: Vec::from(data),
        },
        EndpointEvent::StreamWriteStopped {
            peer_id,
            stream,
            error_code,
        } => P2pEvent::StreamWriteStopped {
            peer_id: peer_id.to_base58(),
            conn_id: stream.conn_id().as_u64(),
            stream_id: stream.stream_id().as_u64(),
            error_code,
        },
        EndpointEvent::StreamRemoteWriteClosed { peer_id, stream } => {
            P2pEvent::StreamRemoteWriteClosed {
                peer_id: peer_id.to_base58(),
                conn_id: stream.conn_id().as_u64(),
                stream_id: stream.stream_id().as_u64(),
            }
        }
        EndpointEvent::StreamClosed { peer_id, stream } => P2pEvent::StreamClosed {
            peer_id: peer_id.to_base58(),
            conn_id: stream.conn_id().as_u64(),
            stream_id: stream.stream_id().as_u64(),
        },
        EndpointEvent::Error(error) => P2pEvent::EndpointError {
            kind: convert_swarm_error_kind(error.kind),
            peer_id: error.peer_id.map(|peer| peer.to_base58()),
            conn_id: error.conn_id.map(|id| id.as_u64()),
            stream_id: error.stream_id.map(|id| id.as_u64()),
            detail: error.detail,
        },
        EndpointEvent::ListenAddressesChanged { addrs } => P2pEvent::ListenAddressesChanged {
            addrs: addrs.iter().map(ToString::to_string).collect(),
        },
        EndpointEvent::StreamWriteAccepted { peer_id, stream } => P2pEvent::StreamWriteAccepted {
            peer_id: peer_id.to_base58(),
            conn_id: stream.conn_id().as_u64(),
            stream_id: stream.stream_id().as_u64(),
        },
        EndpointEvent::ListenerError { addr, error } => P2pEvent::ListenerError {
            addr: addr.to_string(),
            detail: error.to_string(),
        },
        EndpointEvent::ListenerRecovered { addr } => P2pEvent::ListenerRecovered {
            addr: addr.to_string(),
        },
        _ => return None,
    })
}

/// The `EndpointEvent` variants [`convert_endpoint_event`] maps to `None`,
/// so no binding ever sees them:
///
/// - `StreamWritable`: bindings write whole messages through
///   [`send_whole`](crate::send_whole) and never hold a partial tail to
///   resend, so a stream becoming writable again carries nothing for them.
/// - `StreamWriteAborted`: a pending write's held bytes are dropped exactly
///   when the stream or its connection ends, which bindings already learn
///   from `StreamWriteStopped`, `StreamClosed`, or the connection closing.
/// - `DialFailed`: it reports only capability-owned dials (relay or AutoNAT
///   servers); every dial a binding starts settles as a `ConnectSettled`.
/// - `RelayServer`: bindings do not expose the relay service; hosts that run
///   one use the Rust API.
///
/// `scripts/check-invariants.ts` keeps this list in step with the enum, so a
/// new `EndpointEvent` variant must be converted or listed here.
pub const DROPPED_ENDPOINT_EVENTS: &[&str] = &[
    "DialFailed",
    "RelayServer",
    "StreamWritable",
    "StreamWriteAborted",
];

/// Converts one Endpoint event, live or from a closed endpoint's drain:
/// every event carries what its foreign event needs.
pub fn convert_endpoint_event(event: EndpointEvent) -> Option<P2pEvent> {
    match event {
        EndpointEvent::ConnectSettled {
            connect_id,
            peer_id,
            outcome,
        } => convert_settled(connect_id, &peer_id, outcome),
        #[cfg(feature = "pubsub")]
        EndpointEvent::Gossipsub(event) => Some(convert_gossipsub(event)),
        #[cfg(any(feature = "driver", feature = "relay"))]
        EndpointEvent::Nat(event) => convert_nat(event),
        #[cfg(feature = "driver")]
        EndpointEvent::Discovery(event) => Some(convert_discovery(event)),
        #[cfg(feature = "driver")]
        EndpointEvent::MdnsFailed { error } => Some(convert_mdns_failure(&error)),
        #[cfg(feature = "driver")]
        EndpointEvent::MdnsRecovered => Some(P2pEvent::MdnsRecovered),
        other => convert_swarm(other),
    }
}

#[cfg(feature = "driver")]
fn convert_mdns_failure(error: &minip2p::MdnsError) -> P2pEvent {
    use minip2p::MdnsError;

    let kind = match error {
        MdnsError::Unsupported => MdnsFailureKind::Unsupported,
        MdnsError::NoInterfaceAddress { .. } | MdnsError::SelectedAddressUnavailable { .. } => {
            MdnsFailureKind::NoInterfaceAddress
        }
        MdnsError::UnknownInterface { .. } => MdnsFailureKind::UnknownInterface,
        MdnsError::Congested { .. } => MdnsFailureKind::Congested,
        MdnsError::Oversized { .. } => MdnsFailureKind::Oversized,
        MdnsError::InterfaceIdsExhausted => MdnsFailureKind::InterfaceIdsExhausted,
        MdnsError::Io { .. } => MdnsFailureKind::Io,
    };
    P2pEvent::MdnsFailed {
        kind,
        detail: error.to_string(),
    }
}

pub(crate) fn convert_settled(
    connect_id: minip2p::ConnectId,
    peer_id: &minip2p::PeerId,
    outcome: ConnectOutcome,
) -> Option<P2pEvent> {
    match outcome {
        ConnectOutcome::Connected { conn_id, path } => Some(P2pEvent::PathEstablished {
            connect_id: connect_id.as_u64(),
            peer_id: peer_id.to_base58(),
            conn_id: conn_id.as_u64(),
            path: convert_path(path),
        }),
        ConnectOutcome::Failed(failure) => Some(P2pEvent::ConnectFailed {
            connect_id: connect_id.as_u64(),
            peer_id: peer_id.to_base58(),
            kind: convert_connect_failure_kind(&failure),
            detail: failure.to_string(),
        }),
        ConnectOutcome::Cancelled => Some(P2pEvent::ConnectCancelled {
            connect_id: connect_id.as_u64(),
            peer_id: peer_id.to_base58(),
        }),
        other => Some(P2pEvent::ConnectFailed {
            connect_id: connect_id.as_u64(),
            peer_id: peer_id.to_base58(),
            kind: NatErrorKind::Protocol,
            detail: format!("{other:?}"),
        }),
    }
}

/// Converts an Identify message to its foreign snapshot.
pub fn convert_identify(info: &IdentifyMessage) -> IdentifyInfo {
    IdentifyInfo {
        public_key: info.public_key.clone(),
        listen_addrs: info
            .listen_addrs
            .iter()
            .filter_map(|address| Multiaddr::from_bytes(address).ok())
            .map(|address| address.to_string())
            .collect(),
        protocols: info.protocols.clone(),
        observed_addr: info
            .observed_addr
            .as_deref()
            .and_then(|address| Multiaddr::from_bytes(address).ok())
            .map(|address| address.to_string()),
        protocol_version: info.protocol_version.clone(),
        agent_version: info.agent_version.clone(),
    }
}

#[cfg(any(feature = "driver", feature = "relay"))]
pub(crate) fn convert_nat(event: NatEvent) -> Option<P2pEvent> {
    Some(match event {
        NatEvent::ReachabilityChanged {
            old,
            new,
            confirmed_addrs,
        } => P2pEvent::ReachabilityChanged {
            previous: convert_reachability(old),
            current: convert_reachability(new),
            confirmed_addrs: display_addrs(confirmed_addrs),
        },
        NatEvent::PublicAddressesChanged { addrs } => P2pEvent::PublicAddressesChanged {
            addrs: display_addrs(addrs),
        },
        NatEvent::RelayReserved {
            relay,
            expires_unix_secs,
            ..
        } => P2pEvent::RelayReserved {
            relay_peer_id: relay.to_base58(),
            expires_unix_secs,
        },
        NatEvent::RelayReservationLost { relay } => P2pEvent::RelayReservationLost {
            relay_peer_id: relay.to_base58(),
        },
        NatEvent::PathEstablished { .. }
        | NatEvent::ConnectFailed { .. }
        | NatEvent::FellBackToRelay { .. }
        | NatEvent::RelayStarted { .. }
        | NatEvent::RelayFailed { .. } => return None,
        NatEvent::InboundPathEstablished {
            peer,
            path,
            conn_id,
        } => P2pEvent::InboundPathEstablished {
            peer_id: peer.to_base58(),
            path: convert_path(path),
            conn_id: conn_id.as_u64(),
        },
        NatEvent::PathUpgraded {
            connect_id,
            peer,
            from,
            to,
            old_conn_id,
            new_conn_id,
        } => P2pEvent::PathUpgraded {
            connect_id: connect_id.as_u64(),
            peer_id: peer.to_base58(),
            from: convert_path(from),
            to: convert_path(to),
            old_conn_id: old_conn_id.as_u64(),
            new_conn_id: new_conn_id.as_u64(),
        },
        NatEvent::HolePunchFailed {
            connect_id,
            attempt,
            reason,
        } => P2pEvent::HolePunchFailed {
            connect_id: connect_id.as_u64(),
            attempt,
            reason,
        },
        NatEvent::InboundDirectUpgrade {
            peer,
            old_conn_id,
            new_conn_id,
        } => P2pEvent::InboundDirectUpgrade {
            peer_id: peer.to_base58(),
            old_conn_id: old_conn_id.as_u64(),
            new_conn_id: new_conn_id.as_u64(),
        },
        NatEvent::InboundHolePunchSendFailed {
            peer,
            attempt,
            target,
            reason,
        } => P2pEvent::InboundHolePunchSendFailed {
            peer_id: peer.to_base58(),
            attempt,
            target: target.to_string(),
            reason,
        },
        _ => return None,
    })
}

#[cfg(feature = "pubsub")]
pub(crate) fn convert_gossipsub(event: GossipsubEvent) -> P2pEvent {
    match event {
        GossipsubEvent::Message {
            from,
            topics,
            data,
            seqno,
            signed,
        } => P2pEvent::Message {
            from_peer_id: from.to_base58(),
            topics,
            data,
            seqno,
            signed,
        },
        GossipsubEvent::PeerSubscribed { peer, topic } => P2pEvent::PeerSubscribed {
            peer_id: peer.to_base58(),
            topic,
        },
        GossipsubEvent::PeerUnsubscribed { peer, topic } => P2pEvent::PeerUnsubscribed {
            peer_id: peer.to_base58(),
            topic,
        },
        GossipsubEvent::OutboundFailure { peer, reason } => P2pEvent::GossipsubOutboundFailure {
            peer_id: peer.to_base58(),
            reason,
        },
        GossipsubEvent::ProtocolViolation { peer, reason } => {
            P2pEvent::GossipsubProtocolViolation {
                peer_id: peer.to_base58(),
                reason,
            }
        }
    }
}

#[cfg(feature = "driver")]
pub(crate) fn convert_discovery(event: DiscoveryEvent) -> P2pEvent {
    match event {
        DiscoveryEvent::PeerDiscovered {
            peer,
            addrs,
            source,
        } => P2pEvent::PeerDiscovered {
            peer_id: peer.to_base58(),
            addrs: display_addrs(addrs),
            source: convert_discovery_source(source),
        },
        DiscoveryEvent::PeerUpdated {
            peer,
            addrs,
            source,
        } => P2pEvent::PeerUpdated {
            peer_id: peer.to_base58(),
            addrs: display_addrs(addrs),
            source: convert_discovery_source(source),
        },
        DiscoveryEvent::PeerExpired { peer } => P2pEvent::PeerExpired {
            peer_id: peer.to_base58(),
        },
        DiscoveryEvent::DialFailed { peer, reason } => P2pEvent::DiscoveryDialFailed {
            peer_id: peer.to_base58(),
            reason,
        },
        DiscoveryEvent::ProtocolViolation {
            peer,
            source,
            reason,
            suppressed,
        } => P2pEvent::DiscoveryProtocolViolation {
            peer_id: peer.map(|peer| peer.to_base58()),
            source: convert_discovery_source(source),
            reason,
            suppressed,
        },
    }
}

/// Converts a reachability verdict to its foreign kind.
#[cfg(any(feature = "driver", feature = "relay"))]
pub fn convert_reachability(state: ReachabilityState) -> Reachability {
    match state {
        ReachabilityState::Unknown => Reachability::Unknown,
        ReachabilityState::Public => Reachability::Public,
        ReachabilityState::Private => Reachability::Private,
    }
}

/// Converts a Connection path to its foreign kind.
pub fn convert_path(path: Path) -> PathKind {
    match path {
        Path::Direct => PathKind::Direct,
        Path::Punched => PathKind::Punched,
        Path::Relayed { relay } => PathKind::Relayed {
            relay_peer_id: relay.to_base58(),
        },
        _ => PathKind::Direct,
    }
}

#[cfg(feature = "driver")]
fn convert_discovery_source(source: UpstreamDiscoverySource) -> DiscoverySource {
    match source {
        UpstreamDiscoverySource::SignedBeacon => DiscoverySource::SignedBeacon,
        UpstreamDiscoverySource::Mdns => DiscoverySource::Mdns,
    }
}

fn convert_swarm_error_kind(kind: SwarmErrorKind) -> EndpointErrorKind {
    match kind {
        SwarmErrorKind::Transport => EndpointErrorKind::Transport,
        SwarmErrorKind::Multistream => EndpointErrorKind::Multistream,
        SwarmErrorKind::Identify => EndpointErrorKind::Identify,
        SwarmErrorKind::Ping => EndpointErrorKind::Ping,
        SwarmErrorKind::IdentifyStreamRejected => EndpointErrorKind::IdentifyStreamRejected,
        SwarmErrorKind::OpenStreamFailed => EndpointErrorKind::OpenStreamFailed,
        SwarmErrorKind::UnsupportedProtocol => EndpointErrorKind::UnsupportedProtocol,
        _ => EndpointErrorKind::Driver,
    }
}

fn convert_connect_failure_kind(failure: &ConnectFailure) -> NatErrorKind {
    match failure {
        ConnectFailure::NoUsableRoute { .. } => NatErrorKind::NoPathAvailable,
        ConnectFailure::Timeout { .. } => NatErrorKind::Timeout,
        ConnectFailure::AllRoutesFailed { .. } => NatErrorKind::DialFailed,
        _ => NatErrorKind::Protocol,
    }
}

#[cfg(any(feature = "driver", feature = "relay"))]
fn display_addrs(addrs: Vec<minip2p::Multiaddr>) -> Vec<String> {
    addrs
        .into_iter()
        .map(|address| address.to_string())
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[cfg(feature = "driver")]
    use minip2p::NatError;
    use minip2p::{ConnectionId, Ed25519Keypair, PeerId, StreamId};
    use std::str::FromStr;

    fn peer(seed: u8) -> PeerId {
        Ed25519Keypair::from_secret_key_bytes([seed; 32]).peer_id()
    }

    #[test]
    fn swarm_connection_conversion_preserves_ids() {
        let remote = peer(3);

        assert_eq!(
            convert_swarm(EndpointEvent::ConnectionEstablished {
                peer_id: remote,
                conn_id: ConnectionId::new(17),
            }),
            Some(P2pEvent::ConnectionEstablished {
                peer_id: remote.to_base58(),
                conn_id: 17,
            })
        );
        assert_eq!(
            convert_swarm(EndpointEvent::ConnectionReplaced {
                peer_id: remote,
                old: ConnectionId::new(17),
                new: ConnectionId::new(18),
                old_path: Path::Direct,
                new_path: Path::Direct,
            }),
            Some(P2pEvent::ConnectionReplaced {
                peer_id: remote.to_base58(),
                old_conn_id: 17,
                new_conn_id: 18,
            })
        );
        assert_eq!(
            convert_swarm(EndpointEvent::PeerReady {
                peer_id: remote,
                conn_id: ConnectionId::new(18),
                protocols: vec!["/example/1".into()],
            }),
            Some(P2pEvent::PeerReady {
                peer_id: remote.to_base58(),
                conn_id: 18,
                protocols: vec!["/example/1".into()],
            })
        );
        assert_eq!(
            convert_swarm(EndpointEvent::PingRttMeasured {
                peer_id: remote,
                conn_id: ConnectionId::new(18),
                rtt_ms: 7,
            }),
            Some(P2pEvent::PingRttMeasured {
                peer_id: remote.to_base58(),
                conn_id: 18,
                rtt_ms: 7,
            })
        );
        assert_eq!(
            convert_swarm(EndpointEvent::PingFailed {
                peer_id: remote,
                conn_id: ConnectionId::new(18),
                cause: UpstreamPingFailure::Rejected,
            }),
            Some(P2pEvent::PingFailed {
                peer_id: remote.to_base58(),
                conn_id: 18,
                cause: PingFailure::Rejected,
            })
        );
    }

    #[test]
    fn identify_failed_carries_its_typed_cause() {
        use minip2p::IdentifyFailure as Upstream;

        let remote = peer(3);
        for (upstream, cause) in [
            (Upstream::TimedOut, IdentifyFailure::TimedOut),
            (Upstream::OpenFailed, IdentifyFailure::OpenFailed),
            (Upstream::Rejected, IdentifyFailure::Rejected),
            (Upstream::ClosedEarly, IdentifyFailure::ClosedEarly),
            (Upstream::Malformed, IdentifyFailure::Malformed),
        ] {
            assert_eq!(
                convert_endpoint_event(EndpointEvent::IdentifyFailed {
                    peer_id: remote,
                    conn_id: ConnectionId::new(18),
                    cause: upstream,
                }),
                Some(P2pEvent::IdentifyFailed {
                    peer_id: remote.to_base58(),
                    conn_id: 18,
                    cause,
                })
            );
        }
    }

    #[test]
    fn identify_and_stream_events_are_exported() {
        let remote = peer(4);
        let address =
            minip2p::Multiaddr::from_str("/ip4/127.0.0.1/udp/7/quic-v1").expect("address");
        assert_eq!(
            convert_swarm(EndpointEvent::IdentifyReceived {
                peer_id: remote,
                conn_id: ConnectionId::new(8),
                info: minip2p::IdentifyMessage {
                    listen_addrs: vec![address.to_bytes()],
                    protocols: vec!["/example/1".into()],
                    ..minip2p::IdentifyMessage::default()
                },
            }),
            Some(P2pEvent::IdentifyReceived {
                peer_id: remote.to_base58(),
                conn_id: 8,
                info: IdentifyInfo {
                    public_key: None,
                    listen_addrs: vec![address.to_string()],
                    protocols: vec!["/example/1".into()],
                    observed_addr: None,
                    protocol_version: None,
                    agent_version: None,
                },
            })
        );
        assert_eq!(
            convert_swarm(EndpointEvent::StreamData {
                peer_id: remote,
                stream: minip2p::StreamKey::new(ConnectionId::new(8), StreamId::new(12)),
                data: minip2p::Bytes::from(vec![1, 2, 3]),
            }),
            Some(P2pEvent::StreamData {
                peer_id: remote.to_base58(),
                conn_id: 8,
                stream_id: 12,
                data: vec![1, 2, 3],
            })
        );
    }

    #[test]
    fn endpoint_error_conversion_preserves_stream_identity() {
        let remote = peer(9);
        assert_eq!(
            convert_swarm(EndpointEvent::Error(minip2p::SwarmRuntimeError {
                kind: SwarmErrorKind::UnsupportedProtocol,
                peer_id: Some(remote),
                conn_id: Some(ConnectionId::new(23)),
                stream_id: Some(StreamId::new(42)),
                detail: "unsupported protocol".into(),
            })),
            Some(P2pEvent::EndpointError {
                kind: EndpointErrorKind::UnsupportedProtocol,
                peer_id: Some(remote.to_base58()),
                conn_id: Some(23),
                stream_id: Some(42),
                detail: "unsupported protocol".into(),
            })
        );
    }

    #[cfg(feature = "pubsub")]
    #[test]
    fn pubsub_message_conversion_preserves_binary_fields() {
        let remote = peer(5);
        let event = convert_gossipsub(GossipsubEvent::Message {
            from: remote,
            topics: vec!["room".into()],
            data: vec![1, 2],
            seqno: vec![3, 4],
            signed: true,
        });

        assert_eq!(
            event,
            P2pEvent::Message {
                from_peer_id: remote.to_base58(),
                topics: vec!["room".into()],
                data: vec![1, 2],
                seqno: vec![3, 4],
                signed: true,
            }
        );
    }

    #[cfg(feature = "driver")]
    #[test]
    fn discovery_conversion_preserves_source_and_addresses() {
        let remote = peer(6);
        let address =
            minip2p::Multiaddr::from_str("/ip4/127.0.0.1/udp/7/quic-v1").expect("address");

        assert_eq!(
            convert_discovery(DiscoveryEvent::PeerDiscovered {
                peer: remote,
                addrs: vec![address.clone()],
                source: UpstreamDiscoverySource::SignedBeacon,
            }),
            P2pEvent::PeerDiscovered {
                peer_id: remote.to_base58(),
                addrs: vec![address.to_string()],
                source: DiscoverySource::SignedBeacon,
            }
        );
    }

    #[cfg(feature = "driver")]
    #[test]
    fn nat_error_categories_are_exhaustively_converted() {
        fn convert_nat_error_kind(error: &NatError) -> NatErrorKind {
            match error {
                NatError::NoPathAvailable => NatErrorKind::NoPathAvailable,
                NatError::Timeout { .. } => NatErrorKind::Timeout,
                NatError::DialFailed(_) => NatErrorKind::DialFailed,
                NatError::Protocol(_) => NatErrorKind::Protocol,
                NatError::RelayRefused(_) => NatErrorKind::RelayRefused,
                NatError::ResourceExhausted { .. } => NatErrorKind::NoPathAvailable,
            }
        }
        for (error, expected) in [
            (NatError::NoPathAvailable, NatErrorKind::NoPathAvailable),
            (
                NatError::Timeout {
                    stage: minip2p::RelayStage::HopStatus,
                    relay: None,
                    elapsed_ms: 12_000,
                    budget_ms: 12_000,
                },
                NatErrorKind::Timeout,
            ),
            (
                NatError::DialFailed("dial".into()),
                NatErrorKind::DialFailed,
            ),
            (
                NatError::Protocol("protocol".into()),
                NatErrorKind::Protocol,
            ),
            (
                NatError::RelayRefused("relay".into()),
                NatErrorKind::RelayRefused,
            ),
            (
                NatError::ResourceExhausted {
                    resource: "circuits",
                },
                NatErrorKind::NoPathAvailable,
            ),
        ] {
            assert_eq!(convert_nat_error_kind(&error), expected);
        }
    }

    /// The settled path travels with the terminal, so a close drain's
    /// `ConnectSettled` converts without the endpoint and keeps it.
    #[test]
    fn a_detached_connect_settled_reports_its_settled_path() {
        let remote = peer(12);
        let relay = peer(14);
        assert_eq!(
            convert_endpoint_event(EndpointEvent::ConnectSettled {
                connect_id: minip2p::ConnectId::from_u64(3),
                peer_id: remote,
                outcome: ConnectOutcome::Connected {
                    conn_id: ConnectionId::new(9),
                    path: Path::Relayed { relay },
                },
            }),
            Some(P2pEvent::PathEstablished {
                connect_id: 3,
                peer_id: remote.to_base58(),
                conn_id: 9,
                path: PathKind::Relayed {
                    relay_peer_id: relay.to_base58(),
                },
            })
        );
    }

    #[test]
    fn convert_settled_maps_failed_and_cancelled() {
        let remote = peer(12);
        let connect_id = minip2p::ConnectId::from_u64(3);
        let failure = ConnectFailure::NoUsableRoute {
            candidates: Vec::new(),
            relays: Vec::new(),
        };
        assert_eq!(
            convert_settled(connect_id, &remote, ConnectOutcome::Failed(failure.clone()),),
            Some(P2pEvent::ConnectFailed {
                connect_id: 3,
                peer_id: remote.to_base58(),
                kind: NatErrorKind::NoPathAvailable,
                detail: failure.to_string(),
            })
        );
        let failure = ConnectFailure::AllRoutesFailed {
            candidates: Vec::new(),
            relays: vec![minip2p::RelayFailure {
                relay: None,
                reason: "refused".into(),
            }],
        };
        assert!(matches!(
            convert_settled(connect_id, &remote, ConnectOutcome::Failed(failure)),
            Some(P2pEvent::ConnectFailed {
                kind: NatErrorKind::DialFailed,
                ..
            })
        ));
        assert_eq!(
            convert_settled(connect_id, &remote, ConnectOutcome::Cancelled),
            Some(P2pEvent::ConnectCancelled {
                connect_id: 3,
                peer_id: remote.to_base58(),
            })
        );
    }

    #[cfg(feature = "driver")]
    #[test]
    fn convert_nat_skips_attempt_terminals() {
        let remote = peer(13);
        assert_eq!(
            convert_nat(NatEvent::PathEstablished {
                connect_id: minip2p::ConnectId::from_u64(1),
                peer: remote,
                path: Path::Direct,
            }),
            None
        );
        assert_eq!(
            convert_nat(NatEvent::ConnectFailed {
                connect_id: minip2p::ConnectId::from_u64(1),
                peer: remote,
                error: NatError::NoPathAvailable,
            }),
            None
        );
        assert_eq!(
            convert_nat(NatEvent::FellBackToRelay {
                connect_id: minip2p::ConnectId::from_u64(1),
                peer: remote,
                reason: minip2p::UpgradeStop::PunchFailed { rounds: 3 },
            }),
            None
        );
    }

    #[cfg(feature = "driver")]
    #[test]
    fn inbound_path_conversion_preserves_relay_provenance() {
        let remote = peer(10);
        let relay = peer(11);

        assert_eq!(
            convert_nat(NatEvent::InboundPathEstablished {
                peer: remote,
                path: Path::Relayed { relay },
                conn_id: ConnectionId::new(4),
            }),
            Some(P2pEvent::InboundPathEstablished {
                peer_id: remote.to_base58(),
                path: PathKind::Relayed {
                    relay_peer_id: relay.to_base58(),
                },
                conn_id: 4,
            })
        );
    }

    #[cfg(feature = "driver")]
    #[test]
    fn inbound_hole_punch_send_failure_converts_its_round_and_target() {
        let remote = peer(15);
        let target: Multiaddr = "/ip4/203.0.113.7/udp/4001/quic-v1".parse().unwrap();
        assert_eq!(
            convert_nat(NatEvent::InboundHolePunchSendFailed {
                peer: remote,
                attempt: 2,
                target: target.clone(),
                reason: "network unreachable".into(),
            }),
            Some(P2pEvent::InboundHolePunchSendFailed {
                peer_id: remote.to_base58(),
                attempt: 2,
                target: target.to_string(),
                reason: "network unreachable".into(),
            })
        );
    }

    #[cfg(feature = "driver")]
    #[test]
    fn upgrade_conversions_carry_both_connection_ids() {
        let remote = peer(14);
        assert_eq!(
            convert_nat(NatEvent::InboundDirectUpgrade {
                peer: remote,
                old_conn_id: ConnectionId::new(4),
                new_conn_id: ConnectionId::new(5),
            }),
            Some(P2pEvent::InboundDirectUpgrade {
                peer_id: remote.to_base58(),
                old_conn_id: 4,
                new_conn_id: 5,
            })
        );
        assert_eq!(
            convert_nat(NatEvent::PathUpgraded {
                connect_id: minip2p::ConnectId::from_u64(2),
                peer: remote,
                from: Path::Relayed { relay: peer(15) },
                to: Path::Punched,
                old_conn_id: ConnectionId::new(4),
                new_conn_id: ConnectionId::new(5),
            }),
            Some(P2pEvent::PathUpgraded {
                connect_id: 2,
                peer_id: remote.to_base58(),
                from: PathKind::Relayed {
                    relay_peer_id: peer(15).to_base58(),
                },
                to: PathKind::Punched,
                old_conn_id: 4,
                new_conn_id: 5,
            })
        );
    }

    #[test]
    fn listener_failures_and_recoveries_name_the_listener() {
        let addr = Multiaddr::from_str("/ip4/0.0.0.0/tcp/4001").expect("address");
        assert_eq!(
            convert_endpoint_event(EndpointEvent::ListenerError {
                addr: addr.clone(),
                error: minip2p::TransportError::ResourceExhausted {
                    resource: "readiness tokens",
                },
            }),
            Some(P2pEvent::ListenerError {
                addr: addr.to_string(),
                detail: "resource exhausted: readiness tokens".into(),
            })
        );
        assert_eq!(
            convert_endpoint_event(EndpointEvent::ListenerRecovered { addr: addr.clone() }),
            Some(P2pEvent::ListenerRecovered {
                addr: addr.to_string(),
            })
        );
    }

    #[cfg(feature = "driver")]
    #[test]
    fn mdns_failures_carry_their_kind() {
        let error = minip2p::MdnsError::io(
            minip2p::MdnsIoOperation::Send,
            minip2p::IoErrorKind::NetworkUnreachable,
            None,
            "no route",
        );
        assert!(matches!(
            convert_mdns_failure(&error),
            P2pEvent::MdnsFailed {
                kind: MdnsFailureKind::Io,
                ..
            }
        ));
    }

    #[cfg(feature = "driver")]
    #[test]
    fn discovery_terminal_and_failure_events_preserve_fields() {
        let remote = peer(8);
        assert_eq!(
            convert_discovery(DiscoveryEvent::PeerExpired { peer: remote }),
            P2pEvent::PeerExpired {
                peer_id: remote.to_base58()
            }
        );
        assert_eq!(
            convert_discovery(DiscoveryEvent::DialFailed {
                peer: remote,
                reason: "offline".into(),
            }),
            P2pEvent::DiscoveryDialFailed {
                peer_id: remote.to_base58(),
                reason: "offline".into(),
            }
        );
        assert_eq!(
            convert_discovery(DiscoveryEvent::ProtocolViolation {
                peer: Some(remote),
                source: UpstreamDiscoverySource::Mdns,
                reason: "bad claim".into(),
                suppressed: 3,
            }),
            P2pEvent::DiscoveryProtocolViolation {
                peer_id: Some(remote.to_base58()),
                source: DiscoverySource::Mdns,
                reason: "bad claim".into(),
                suppressed: 3,
            }
        );
    }
}
