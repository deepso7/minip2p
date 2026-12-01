//! Event and error types exposed by the swarm.

use alloc::string::String;
use alloc::vec::Vec;

use minip2p_core::{Bytes, Multiaddr, Path, PeerAddr, PeerId};
use minip2p_identify::IdentifyMessage;
use minip2p_transport::{ConnectionCloseReason, ConnectionId, StreamId, TransportError};

/// Events emitted by the swarm to the application.
#[derive(Clone, Debug)]
pub enum SwarmEvent {
    /// A peer went from disconnected to connected: its first connection was
    /// established and its identity verified.
    ///
    /// `outbound` is whether `conn_id` came from one of our dials, fixed
    /// when the event is queued: by the time a buffered event is read, the
    /// connection may already be gone and
    /// [`SwarmCore::is_outbound`](crate::SwarmCore::is_outbound) `None`.
    ConnectionEstablished {
        peer_id: PeerId,
        conn_id: ConnectionId,
        outbound: bool,
    },
    /// The peer's last connection closed, for `reason`; the peer is now
    /// disconnected. Its streams that got no prior
    /// [`StreamClosed`](Self::StreamClosed) ended with it; they get no
    /// per-stream event of their own.
    ///
    /// A failure that ended the connection is its `reason`, never also a
    /// [`SwarmEvent::Error`]. A connection that is replaced never reports
    /// this; see [`ConnectionReplaced`](Self::ConnectionReplaced). A
    /// connection that never established reports
    /// [`DialFailed`](Self::DialFailed) if it was our pending dial, and
    /// otherwise, unless it closed
    /// [`Local`](ConnectionCloseReason::Local)ly, a
    /// [`SwarmErrorKind::Transport`] error naming the reason.
    ConnectionClosed {
        peer_id: PeerId,
        conn_id: ConnectionId,
        reason: ConnectionCloseReason,
    },
    /// A newer connection took the peer's single connection slot from `old`.
    ///
    /// The peer stays connected throughout: this takes the place of both a
    /// `ConnectionClosed` for `old` and a `ConnectionEstablished` for `new`.
    /// Everything that belonged to `old` ends with it, without per-stream
    /// terminal events: its streams, pending opens, readiness and Identify
    /// info. The swarm re-identifies the peer on `new`, so a fresh
    /// [`PeerReady`](Self::PeerReady) follows for `new`; until then the peer
    /// is connected but not ready. A ping pending or in flight on `old` is
    /// re-sent on `new`. The event is delivered before the transport is asked
    /// to close `old`.
    ///
    /// The newest connection wins, except in a simultaneous dial: a direct
    /// connection in the opposite direction to a direct `old` that registered
    /// within the simultaneous-dial window (default
    /// [`SIMULTANEOUS_DIAL_WINDOW_MS`](crate::SIMULTANEOUS_DIAL_WINDOW_MS),
    /// set with [`SwarmBuilder::simultaneous_dial_window_ms`](crate::SwarmBuilder::simultaneous_dial_window_ms))
    /// replaces it only if the lower peer id dialed it. Otherwise it is
    /// closed unannounced (our own losing dial completes as
    /// [`SwarmEvent::DialFailed`]), so both peers keep the same connection.
    ///
    /// `old_path` and `new_path` say how each connection was made, as far as
    /// the swarm can tell: [`Path::Relayed`] for a circuit, otherwise
    /// [`Path::Direct`] (a host that tracks hole punches refines that to
    /// [`Path::Punched`]). A relayed `old` with a direct `new` is a planned
    /// upgrade off the relay, not a lost link.
    ///
    /// `new_outbound` is whether `new` came from one of our dials, fixed like
    /// [`ConnectionEstablished`](Self::ConnectionEstablished)'s `outbound`.
    ConnectionReplaced {
        peer_id: PeerId,
        old: ConnectionId,
        new: ConnectionId,
        old_path: Path,
        new_path: Path,
        new_outbound: bool,
    },
    /// Identify information received from a remote peer on `conn_id`.
    ///
    /// `conn_id` is fixed when the event is queued; after a
    /// [`ConnectionReplaced`](Self::ConnectionReplaced) it still names the
    /// connection the message arrived on.
    IdentifyReceived {
        peer_id: PeerId,
        conn_id: ConnectionId,
        info: IdentifyMessage,
    },
    /// A peer is ready for application-level operations on `conn_id`.
    ///
    /// This fires after the swarm has a stable peer id for the connection and
    /// has processed the first Identify message on it. At this point callers
    /// can safely use protocol-specific APIs without racing peer-id migration
    /// or unknown protocol support. Readiness belongs to a connection: it
    /// fires once per connection, so after a
    /// [`ConnectionReplaced`](Self::ConnectionReplaced) it fires again for
    /// the new connection. A `PeerReady` whose `conn_id` is no longer the
    /// peer's current connection is stale.
    PeerReady {
        peer_id: PeerId,
        conn_id: ConnectionId,
        protocols: Vec<String>,
    },
    /// The first Identify exchange on `conn_id` failed, so the connection
    /// can never become ready: no [`PeerReady`](Self::PeerReady) follows for
    /// it. The swarm closes the connection; when that close is what ends it,
    /// its [`ConnectionClosed`](Self::ConnectionClosed) names Identify as the
    /// reason, while a close the peer or transport got in first keeps its own.
    /// Redial to try again.
    ///
    /// Only a connection that is not yet ready fails this way: Identify
    /// trouble on a ready connection never ends it.
    IdentifyFailed {
        peer_id: PeerId,
        conn_id: ConnectionId,
        cause: IdentifyFailure,
    },
    /// A ping RTT measurement completed on `conn_id`.
    PingRttMeasured {
        peer_id: PeerId,
        conn_id: ConnectionId,
        rtt_ms: u64,
    },
    /// A ping attempt on `conn_id` ended without a matching echo, for
    /// `cause`.
    ///
    /// Every accepted [`ping`](crate::SwarmCore::ping) ends in exactly one
    /// [`PingRttMeasured`](Self::PingRttMeasured) or `PingFailed`, unless
    /// the connection closes first, which ends it with
    /// [`ConnectionClosed`](Self::ConnectionClosed). The failure does not
    /// close the connection, and the next ping opens a fresh stream if this
    /// one was lost. The exception is a replacement: a ping already overdue
    /// when its connection is replaced fails on the old connection, which is
    /// retired, and the next ping goes to the new one.
    PingFailed {
        peer_id: PeerId,
        conn_id: ConnectionId,
        cause: PingFailure,
    },
    /// A user-registered protocol was successfully negotiated on a stream.
    /// `initiated_locally` is `true` when we opened the stream and `false`
    /// when the remote peer did.
    StreamReady {
        peer_id: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
        protocol_id: String,
        initiated_locally: bool,
    },
    /// Raw data arrived on a negotiated user stream.
    StreamData {
        peer_id: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: Bytes,
    },
    /// A user stream whose write came back Full can accept writes again.
    ///
    /// One-shot per Full: it never fires after the stream's write side
    /// ended (`StreamWriteStopped`, a reset, `StreamClosed`, or the
    /// connection closing), which instead tell the holder of the unsent tail
    /// to drop it.
    StreamWritable {
        peer_id: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    /// The remote closed its write side on a user stream.
    StreamRemoteWriteClosed {
        peer_id: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    /// The remote asked us to stop sending on a user stream.
    ///
    /// Writes to the stream now fail and any queued bytes were dropped; the
    /// read side stays open until `StreamClosed`. Only QUIC emits this.
    StreamWriteStopped {
        peer_id: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
        error_code: u64,
    },
    /// A user stream was fully closed.
    StreamClosed {
        peer_id: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    /// A non-fatal runtime error occurred.
    Error(SwarmRuntimeError),
    /// An outbound dial's connection closed before it was established.
    ///
    /// Raw [`crate::SwarmCore::dial`] callers see this for a refused or
    /// aborted-too-late handshake. Connection-attempt engines consume the
    /// events they own and never surface them as application diagnostics of
    /// their own; [`crate::SwarmCore::abort_dial`] forgets the dial first
    /// so no `DialFailed` follows.
    DialFailed {
        conn_id: ConnectionId,
        addr: PeerAddr,
        reason: String,
    },
    /// The transport changed a listen address on its own, as a WebTransport
    /// listener does when its certificate rotates: `addrs` is the whole new
    /// listen set ([`crate::SwarmCore::listened_addrs`] with `/p2p/<local>`),
    /// for the application to republish. Listening through the swarm's
    /// `listen*` methods and external-address changes never fire it.
    ListenAddressesChanged { addrs: Vec<PeerAddr> },
    /// The listener on `addr` could not take an inbound connection (out of
    /// file descriptors, say), for `error`.
    ///
    /// A capability failure event: the listener stays open and the
    /// transport keeps retrying. Reported once per change in failure state;
    /// [`ListenerRecovered`](Self::ListenerRecovered) follows once a
    /// connection is accepted again.
    ListenerError {
        addr: Multiaddr,
        error: TransportError,
    },
    /// The listener on `addr` accepted a connection again after its last
    /// [`ListenerError`](Self::ListenerError).
    ListenerRecovered { addr: Multiaddr },
}

impl SwarmEvent {
    /// The peer this event names; `None` for [`DialFailed`](Self::DialFailed),
    /// [`ListenAddressesChanged`](Self::ListenAddressesChanged), listener
    /// failures and recoveries, and errors without a peer.
    pub fn peer_id(&self) -> Option<&PeerId> {
        match self {
            Self::ConnectionEstablished { peer_id, .. }
            | Self::ConnectionClosed { peer_id, .. }
            | Self::ConnectionReplaced { peer_id, .. }
            | Self::IdentifyReceived { peer_id, .. }
            | Self::PeerReady { peer_id, .. }
            | Self::IdentifyFailed { peer_id, .. }
            | Self::PingRttMeasured { peer_id, .. }
            | Self::PingFailed { peer_id, .. }
            | Self::StreamReady { peer_id, .. }
            | Self::StreamData { peer_id, .. }
            | Self::StreamWritable { peer_id, .. }
            | Self::StreamRemoteWriteClosed { peer_id, .. }
            | Self::StreamWriteStopped { peer_id, .. }
            | Self::StreamClosed { peer_id, .. } => Some(peer_id),
            Self::Error(error) => error.peer_id.as_ref(),
            Self::DialFailed { .. }
            | Self::ListenAddressesChanged { .. }
            | Self::ListenerError { .. }
            | Self::ListenerRecovered { .. } => None,
        }
    }

    /// Returns `true` if this is a stream-scoped event
    /// ([`StreamReady`](Self::StreamReady), [`StreamData`](Self::StreamData),
    /// [`StreamWritable`](Self::StreamWritable),
    /// [`StreamRemoteWriteClosed`](Self::StreamRemoteWriteClosed),
    /// [`StreamWriteStopped`](Self::StreamWriteStopped), or
    /// [`StreamClosed`](Self::StreamClosed)) for the given peer, connection,
    /// and stream id.
    ///
    /// Useful for filtering queued events that belong to a stream being torn
    /// down. Stream ids are per connection, so the connection must match too.
    pub fn matches_stream(
        &self,
        peer_id: &PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
    ) -> bool {
        matches!(
            self,
            Self::StreamReady { peer_id: peer, conn_id: conn, stream_id: stream, .. }
                | Self::StreamData { peer_id: peer, conn_id: conn, stream_id: stream, .. }
                | Self::StreamWritable { peer_id: peer, conn_id: conn, stream_id: stream }
                | Self::StreamRemoteWriteClosed { peer_id: peer, conn_id: conn, stream_id: stream, .. }
                | Self::StreamWriteStopped { peer_id: peer, conn_id: conn, stream_id: stream, .. }
                | Self::StreamClosed { peer_id: peer, conn_id: conn, stream_id: stream, .. }
                if peer == peer_id && *conn == conn_id && *stream == stream_id
        )
    }
}

/// Why a connection's first Identify exchange failed; see
/// [`SwarmEvent::IdentifyFailed`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum IdentifyFailure {
    /// The exchange did not finish within the Identify deadline
    /// ([`SwarmTimeouts::identify_ms`](crate::SwarmTimeouts::identify_ms)) of
    /// the connection establishing: the peer never agreed to Identify, or never replied.
    TimedOut,
    /// The transport refused to open the Identify stream.
    OpenFailed,
    /// The peer refused Identify during protocol negotiation.
    Rejected,
    /// The stream was reset, or closed during negotiation, before the
    /// peer's reply arrived.
    ClosedEarly,
    /// The peer's negotiation or Identify reply was malformed, including a
    /// reply its half-close cut short or left empty.
    Malformed,
}

impl core::fmt::Display for IdentifyFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TimedOut => "identify timed out",
            Self::OpenFailed => "identify stream failed to open",
            Self::Rejected => "identify rejected by the peer",
            Self::ClosedEarly => "identify stream closed before the reply",
            Self::Malformed => "identify reply malformed",
        })
    }
}

/// Why a ping attempt failed; see [`SwarmEvent::PingFailed`].
#[derive(Clone, Copy, Debug, Eq, PartialEq, Hash)]
pub enum PingFailure {
    /// The attempt did not finish within the ping deadline
    /// ([`SwarmTimeouts::ping_ms`](crate::SwarmTimeouts::ping_ms)) of the
    /// `ping` call: opening the stream, negotiating it, or the echo ran out.
    TimedOut,
    /// The transport refused to open the ping stream.
    OpenFailed,
    /// The peer refused `/ipfs/ping/1.0.0` during protocol negotiation, or
    /// broke the negotiation.
    Rejected,
    /// The ping stream closed, was reset, or carried a bad echo before a
    /// matching echo arrived.
    StreamClosed,
}

impl core::fmt::Display for PingFailure {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::TimedOut => "ping timed out",
            Self::OpenFailed => "ping stream failed to open",
            Self::Rejected => "ping rejected by the peer",
            Self::StreamClosed => "ping stream closed or carried a bad echo",
        })
    }
}

/// Structured runtime error emitted through [`SwarmEvent::Error`].
///
/// This keeps the swarm testable without string matching while still
/// carrying a human-readable detail for logs and CLIs.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SwarmRuntimeError {
    /// Broad subsystem that produced the error.
    pub kind: SwarmErrorKind,
    /// Remote peer involved, if known at the swarm layer.
    pub peer_id: Option<PeerId>,
    /// Transport connection involved, if known.
    pub conn_id: Option<ConnectionId>,
    /// Transport stream involved, if known.
    ///
    /// Outbound open and multistream negotiation failures populate this so
    /// callers can correlate an asynchronous error with the exact open.
    pub stream_id: Option<StreamId>,
    /// Human-readable context for logs and diagnostics.
    pub detail: String,
}

/// Machine-testable runtime error category.
#[derive(Clone, Debug, Eq, PartialEq)]
#[non_exhaustive]
pub enum SwarmErrorKind {
    /// Underlying transport operation failed, or the transport reported an
    /// error its connection survived. One that ended the connection is the
    /// reason on its close instead, except for a connection that failed
    /// before it established and was not our pending dial (an inbound
    /// handshake, say): with no `ConnectionClosed` or `DialFailed` to carry
    /// its reason, it is reported here, with `conn_id` set.
    Transport,
    /// Multistream-select negotiation failed.
    Multistream,
    /// Identify protocol failed.
    Identify,
    /// Ping protocol failed.
    Ping,
    /// Identify stream setup was rejected.
    IdentifyStreamRejected,
    /// Outbound stream opening failed.
    OpenStreamFailed,
    /// The remote peer did not support the requested protocol.
    UnsupportedProtocol,
}

/// Errors returned by the swarm for application-driven operations.
///
/// Transport-originated errors are surfaced as [`SwarmEvent::Error`]; this
/// type covers the cases where an API call is rejected synchronously.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
#[non_exhaustive]
pub enum SwarmError {
    /// The peer is not currently connected.
    #[error("peer {peer_id} is not connected")]
    NotConnected { peer_id: PeerId },
    /// A user protocol id was used before registering it.
    #[error("user protocol '{protocol_id}' is not registered")]
    ProtocolNotRegistered { protocol_id: String },
    /// A built-in protocol id was registered as a user protocol.
    ///
    /// Inbound routing gives built-in handlers precedence over user
    /// protocols, so a user registration under a reserved id could never
    /// receive traffic. See [`crate::RESERVED_PROTOCOL_IDS`].
    #[error("protocol '{protocol_id}' is reserved for the swarm's built-in handlers")]
    ReservedProtocol { protocol_id: String },
    /// A [`crate::SwarmTimeouts`] deadline was zero, which would expire
    /// everything it bounds at once.
    #[error("the `{field}` deadline is 0 ms; set it above zero, or omit it to keep its default")]
    ZeroTimeout {
        /// The [`crate::SwarmTimeouts`] field, such as `"identify_ms"`.
        field: &'static str,
    },
    /// The peer has completed Identify and did not advertise the requested protocol.
    #[error("peer {peer_id} does not support user protocol '{protocol_id}'")]
    RemoteDoesNotSupport {
        peer_id: PeerId,
        protocol_id: String,
    },
    /// A caller tried to use a user stream that is not currently negotiated
    /// on the requested connection, or that connection is no longer the
    /// peer's (it closed or was replaced).
    #[error("user stream {stream_id} on connection {conn_id} for peer {peer_id} is not active")]
    StreamNotFound {
        /// Peer the caller expected the stream to belong to.
        peer_id: PeerId,
        /// Connection the caller expected the stream to live on.
        conn_id: ConnectionId,
        /// Stream id supplied by the caller.
        stream_id: StreamId,
    },
    /// The stream is still negotiating: its id came from `open_stream`, and
    /// only `abandon_stream` takes it before [`SwarmEvent::StreamReady`].
    /// Neither gone nor retryable on a Writable: wait for its `StreamReady`
    /// (or the error that ends the open).
    #[error("user stream {stream_id} on connection {conn_id} is still negotiating")]
    StreamNotReady {
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    /// The ping state machine rejected the request (e.g. a ping is already
    /// in flight on the target peer).
    #[error("ping error: {reason}")]
    PingError { reason: String },
    /// The stream's write side was closed while the swarm still held bytes
    /// for it; the FIN goes out after them and no further write is taken.
    #[error("user stream {stream_id} on connection {conn_id} is closing its write side")]
    WriteClosed {
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    /// The stream cannot accept the write yet: the swarm is holding earlier
    /// bytes for it (its own negotiation bytes, or the unsent tail of one of
    /// its own writes the transport answered Full). Retryable; `unsent` is the
    /// whole payload, and [`SwarmEvent::StreamWritable`] follows once the held
    /// bytes have been resent -- unless a write-side close is queued behind
    /// them or the write side ends first, in which case no Writable comes.
    #[error("user stream {stream_id} on connection {conn_id} is full; {} bytes unsent", unsent.len())]
    Full {
        conn_id: ConnectionId,
        stream_id: StreamId,
        unsent: Bytes,
    },
}
