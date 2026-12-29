//! Single Endpoint event stream type (ADR 0007).
//!
//! Connection, Identify, ping, stream, Connection-attempt, and enabled
//! capability (NAT, Gossipsub, Discovery, mDNS, relay-server) transitions all
//! leave through [`EndpointEvent`].

use minip2p_core::{Bytes, Multiaddr, Path, PeerAddr, PeerId};
use minip2p_swarm::{IdentifyFailure, IdentifyMessage, PingFailure, SwarmEvent, SwarmRuntimeError};
use minip2p_transport::{ConnectionCloseReason, ConnectionId, StreamKey, TransportError};

use crate::ProtocolId;
use crate::connect::{ConnectId, ConnectOutcome};
use crate::protocols::ProtocolTable;

/// Ordered application event from the Endpoint's single public stream.
///
/// Connection, Identify, ping, stream, dial, Connection-attempt, and
/// enabled capability transitions leave through this enum.
///
/// Each event is emitted once. The order is fixed when the Endpoint queues
/// the event, and `poll` and `wait` preserve that queue order.
///
/// # Per-batch order
///
/// Both endpoint types (std and portable, smoltcp and mDNS compositions
/// included) produce events in drive batches: one bounded batch of swarm
/// events, one capability pass, then Connection-attempt terminals. Within a
/// batch the order is:
///
/// 1. the batch's swarm events (connection, Identify, ping, and stream
///    events), in swarm order, each followed by the write-queue events it
///    caused ([`Self::StreamWriteAccepted`] after the Writable that drained
///    a queue, which itself is not delivered; [`Self::StreamWriteAborted`]
///    after the event that ended a stream with queued bytes);
/// 2. capability events: relay-server, NAT, Gossipsub, Discovery, mDNS;
/// 3. Connection-attempt terminals ([`Self::ConnectSettled`]).
///
/// Std `wait` runs one batch and hands its events out one per call; std and
/// portable `poll` return the whole batch. Events a command produces
/// immediately (a `connect` that settles at once, say) are queued in the
/// same capability-then-terminal order. A `ConnectSettled` therefore follows
/// the `ConnectionEstablished` it reports, but other lifecycle events of the
/// same batch -- a [`Self::PeerReady`], [`Self::ConnectionReplaced`], or
/// [`Self::ConnectionClosed`] -- may come before it as well. No order is
/// promised between concurrently racing Transport candidates. A stale
/// [`Self::PeerReady`] is still delivered in order, and stream events keep
/// their per-stream order.
///
/// Payloads move by value across the Endpoint boundary; callers own each
/// delivered event. Swarm variants keep the same names and fields as
/// [`SwarmEvent`] (except connection direction, which stays on
/// [`SwarmEvent`]), so existing `Event::PeerReady { .. }` patterns compile
/// unchanged. The enum is non-exhaustive because enabling a capability
/// feature adds variants.
#[derive(Clone, Debug)]
#[non_exhaustive]
pub enum EndpointEvent {
    /// A peer went from disconnected to connected: its first connection was
    /// established and its identity verified.
    ConnectionEstablished {
        peer_id: PeerId,
        conn_id: ConnectionId,
    },
    /// The peer's last connection closed, for `reason`; the peer is now
    /// disconnected. A failure that ended the connection is its `reason`,
    /// never also an [`Self::Error`].
    ConnectionClosed {
        peer_id: PeerId,
        conn_id: ConnectionId,
        reason: ConnectionCloseReason,
    },
    /// A newer connection took the peer's single connection slot from `old`.
    ///
    /// The peer stays connected: this takes the place of a
    /// `ConnectionClosed` for `old` and a `ConnectionEstablished` for `new`.
    /// Every stream and pending open on `old` ends with it, without
    /// per-stream terminal events. Readiness belongs to a connection, so a
    /// fresh [`Self::PeerReady`] follows for `new` once it is identified.
    ///
    /// `old_path` and `new_path` are each connection's [`Path`]: a relayed
    /// `old` replaced by a direct or punched `new` is the planned upgrade off
    /// the relay, not a lost link.
    ConnectionReplaced {
        peer_id: PeerId,
        old: ConnectionId,
        new: ConnectionId,
        old_path: Path,
        new_path: Path,
    },
    /// Identify information received from a remote peer on `conn_id`, the
    /// connection it arrived on (fixed when the event was queued).
    IdentifyReceived {
        peer_id: PeerId,
        conn_id: ConnectionId,
        info: IdentifyMessage,
    },
    /// A peer is ready for application-level operations on `conn_id`.
    ///
    /// Fires once per connection. A `PeerReady` whose `conn_id` is no longer
    /// the peer's current connection (see [`Self::ConnectionReplaced`]) is
    /// stale.
    PeerReady {
        peer_id: PeerId,
        conn_id: ConnectionId,
        protocols: alloc::vec::Vec<alloc::string::String>,
    },
    /// The first Identify exchange on `conn_id` failed for `cause`, so it
    /// never becomes ready: the endpoint closes it, and its
    /// [`Self::ConnectionClosed`] names Identify. Redial to try again.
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
    /// A ping attempt on `conn_id` ended without an echo, for `cause`.
    /// Every accepted `ping` ends in one [`Self::PingRttMeasured`] or
    /// `PingFailed`, unless the connection closes first
    /// ([`Self::ConnectionClosed`] then ends it). The connection stays open.
    PingFailed {
        peer_id: PeerId,
        conn_id: ConnectionId,
        cause: PingFailure,
    },
    /// A user-registered protocol was successfully negotiated on a stream.
    ///
    /// `protocol` is the endpoint's handle for it (ADR 0031): compare it
    /// with one from [`Endpoint::protocol_id`](crate::Endpoint::protocol_id)
    /// to dispatch without a string comparison. `protocol_id` is the same
    /// protocol's string id, kept so the event stays self-describing after
    /// the endpoint is gone (a close report's events, say).
    StreamReady {
        peer_id: PeerId,
        stream: StreamKey,
        protocol: ProtocolId,
        protocol_id: alloc::string::String,
        initiated_locally: bool,
    },
    /// Raw data arrived on a negotiated user stream.
    StreamData {
        peer_id: PeerId,
        stream: StreamKey,
        data: Bytes,
    },
    /// A user stream whose `try_send_stream` returned
    /// [`SendOutcome::Full`](crate::SendOutcome::Full) can accept writes
    /// again: resend the unsent tail now.
    ///
    /// Fires once per Full, and never after the stream's write side ended
    /// ([`Self::StreamWriteStopped`], a reset, [`Self::StreamClosed`], or the
    /// connection closing); those mean the tail should be dropped. A stream
    /// whose bytes the endpoint's write queue holds (from
    /// [`send_stream`](crate::Endpoint::send_stream)) reports
    /// [`Self::StreamWriteAccepted`] once the queue has drained, followed by
    /// this event if a `try_send_stream` on it returned Full meanwhile and
    /// no deferred FIN closed its write side.
    StreamWritable { peer_id: PeerId, stream: StreamKey },
    /// Every byte [`send_stream`](crate::Endpoint::send_stream) queued for
    /// the stream has now been accepted, and a deferred
    /// [`close_stream_write`](crate::Endpoint::close_stream_write) FIN has
    /// been sent behind them.
    ///
    /// Accepted means accepted locally, never delivered. Each time the
    /// stream's queue fills it ends in exactly one `StreamWriteAccepted` or
    /// [`Self::StreamWriteAborted`] (none after
    /// [`abandon_stream`](crate::Endpoint::abandon_stream)). A stream whose
    /// writes were all accepted at once never queued anything and reports
    /// neither.
    StreamWriteAccepted { peer_id: PeerId, stream: StreamKey },
    /// The bytes the write queue held for the stream were dropped unsent:
    /// the stream or its connection ended (queued right after the event that
    /// ended it, or at the end of its batch when a resend failed first), the
    /// stream was reset, or the endpoint closed (in its
    /// [`CloseReport`](crate::CloseReport)). `unsent` is how many bytes were
    /// dropped.
    StreamWriteAborted {
        peer_id: PeerId,
        stream: StreamKey,
        unsent: usize,
    },
    /// The remote closed its write side on a user stream.
    StreamRemoteWriteClosed { peer_id: PeerId, stream: StreamKey },
    /// The remote asked us to stop sending on a user stream.
    ///
    /// Writes to the stream now fail and any queued bytes were dropped; the
    /// read side stays open until `StreamClosed`. Only QUIC emits this.
    StreamWriteStopped {
        peer_id: PeerId,
        stream: StreamKey,
        error_code: u64,
    },
    /// A user stream was fully closed.
    StreamClosed { peer_id: PeerId, stream: StreamKey },
    /// A non-fatal runtime error occurred.
    Error(SwarmRuntimeError),
    /// A dial no Connection attempt owns (one a capability made, such as a
    /// relay or AutoNAT server dial) closed before it was established.
    ///
    /// Attempt-owned dials never surface here; they become
    /// [`Self::ConnectSettled`] diagnostics.
    DialFailed {
        conn_id: ConnectionId,
        addr: PeerAddr,
        reason: alloc::string::String,
    },
    /// The listen set changed without a `listen` call, as when a
    /// WebTransport listener's certificate rotates: `addrs` is the whole new
    /// set, in the shape `listen_all` returns (with `/p2p/<local>`),
    /// for the application to republish. External-address changes never
    /// fire it.
    ListenAddressesChanged { addrs: alloc::vec::Vec<PeerAddr> },
    /// The listener on `addr` hit a runtime error, for `error`.
    ///
    /// A capability failure event, reported once per change in failure state,
    /// leaving unrelated transports and capabilities unaffected:
    ///
    /// - **Transient failures** (such as a TCP listener out of file
    ///   descriptors, which retries every `ACCEPT_FAILURE_RETRY`, 100 ms, or a
    ///   pinned QUIC interface brought admin-down, reported with
    ///   [`IoErrorKind::NetworkUnreachable`](minip2p_core::platform::IoErrorKind::NetworkUnreachable)):
    ///   the listener stays open and [`Self::ListenerRecovered`] follows once
    ///   it recovers.
    /// - **Permanent failures** (such as a pinned QUIC interface deleted from
    ///   the host, reported with
    ///   [`IoErrorKind::NotFound`](minip2p_core::platform::IoErrorKind::NotFound)):
    ///   the transport closes its active connections and stays failed closed
    ///   even if another interface takes the same name;
    ///   [`Self::ListenerRecovered`] never follows — close and reopen the
    ///   endpoint instead.
    ListenerError {
        addr: Multiaddr,
        error: TransportError,
    },
    /// The listener on `addr` recovered after a transient
    /// [`Self::ListenerError`] (such as accepting a TCP connection again, or a
    /// pinned QUIC interface returning admin-up). Permanent failures (such as
    /// a deleted QUIC interface) never emit this.
    ListenerRecovered { addr: Multiaddr },
    /// The one terminal event of a Connection attempt.
    ///
    /// On success, [`Self::ConnectionEstablished`] for the peer is delivered
    /// before this event. The connection may already have closed or been
    /// replaced within the same batch; check the current connection before
    /// using the reported `conn_id`.
    ConnectSettled {
        connect_id: ConnectId,
        peer_id: PeerId,
        outcome: ConnectOutcome,
    },
    /// NAT traversal output: path transitions, reachability, and relay
    /// reservations.
    ///
    /// Attempt terminals travel only as [`Self::ConnectSettled`]:
    /// `NatEvent::ConnectFailed` and `NatEvent::FellBackToRelay` are consumed
    /// by the Connection-attempt engine and never appear here. A path
    /// transition such as `NatEvent::PathUpgraded` can still follow its
    /// attempt's `ConnectSettled` when the attempt settled on a provisional
    /// Relayed path first.
    #[cfg(feature = "autonat")]
    Nat(minip2p_nat::NatEvent),
    /// Gossipsub output: messages, subscription changes, and diagnostics.
    /// Discovery-owned beacon-topic traffic never appears here.
    #[cfg(feature = "pubsub")]
    Gossipsub(minip2p_pubsub::GossipsubEvent),
    /// Discovery peer-book changes from signed beacons and mDNS.
    #[cfg(feature = "_peer-book")]
    Discovery(minip2p_discovery::DiscoveryEvent),
    /// mDNS hit a hard failure (a socket that will not send, say).
    ///
    /// A capability failure event: mDNS keeps running and retries, and the
    /// rest of the endpoint is unaffected. A failure on one network interface
    /// leaves mDNS running on the others. Each is reported when it starts or
    /// changes, so one that keeps recurring is reported once;
    /// [`Self::MdnsRecovered`] follows once nothing is failing. A goodbye that
    /// could not be sent during an mDNS shutdown is final: no recovery
    /// follows it.
    #[cfg(feature = "mdns")]
    MdnsFailed { error: minip2p_mdns::MdnsError },
    /// mDNS recovered from every [`Self::MdnsFailed`]: no interface is failing.
    #[cfg(feature = "mdns")]
    MdnsRecovered,
    /// Relay-service output: reservations, circuits, rejected and restored
    /// address sources, relay-mesh members joining and leaving, and runtime
    /// errors.
    #[cfg(feature = "relay-server")]
    RelayServer(minip2p_relay_server::RelayServerEvent),
}

impl EndpointEvent {
    /// Returns `true` if this is a stream-scoped event for the given peer
    /// and stream.
    pub fn matches_stream(&self, peer_id: &PeerId, stream: StreamKey) -> bool {
        self.stream() == Some((peer_id, stream))
    }

    /// The peer and stream a stream-scoped event names.
    pub fn stream(&self) -> Option<(&PeerId, StreamKey)> {
        match self {
            Self::StreamReady {
                peer_id, stream, ..
            }
            | Self::StreamData {
                peer_id, stream, ..
            }
            | Self::StreamWritable { peer_id, stream }
            | Self::StreamWriteAccepted { peer_id, stream }
            | Self::StreamWriteAborted {
                peer_id, stream, ..
            }
            | Self::StreamRemoteWriteClosed { peer_id, stream }
            | Self::StreamWriteStopped {
                peer_id, stream, ..
            }
            | Self::StreamClosed { peer_id, stream } => Some((peer_id, *stream)),
            _ => None,
        }
    }
}

impl EndpointEvent {
    /// The Endpoint event for a swarm event, naming a `StreamReady`'s
    /// protocol by its handle in `protocols`.
    pub(crate) fn from_swarm(event: SwarmEvent, protocols: &mut ProtocolTable) -> Self {
        match event {
            SwarmEvent::ConnectionEstablished {
                peer_id,
                conn_id,
                outbound: _,
            } => Self::ConnectionEstablished { peer_id, conn_id },
            SwarmEvent::ConnectionClosed {
                peer_id,
                conn_id,
                reason,
            } => Self::ConnectionClosed {
                peer_id,
                conn_id,
                reason,
            },
            SwarmEvent::ConnectionReplaced {
                peer_id,
                old,
                new,
                old_path,
                new_path,
                new_outbound: _,
            } => Self::ConnectionReplaced {
                peer_id,
                old,
                new,
                old_path,
                new_path,
            },
            SwarmEvent::IdentifyReceived {
                peer_id,
                conn_id,
                info,
            } => Self::IdentifyReceived {
                peer_id,
                conn_id,
                info,
            },
            SwarmEvent::PeerReady {
                peer_id,
                conn_id,
                protocols,
            } => Self::PeerReady {
                peer_id,
                conn_id,
                protocols,
            },
            SwarmEvent::IdentifyFailed {
                peer_id,
                conn_id,
                cause,
            } => Self::IdentifyFailed {
                peer_id,
                conn_id,
                cause,
            },
            SwarmEvent::PingRttMeasured {
                peer_id,
                conn_id,
                rtt_ms,
            } => Self::PingRttMeasured {
                peer_id,
                conn_id,
                rtt_ms,
            },
            SwarmEvent::PingFailed {
                peer_id,
                conn_id,
                cause,
            } => Self::PingFailed {
                peer_id,
                conn_id,
                cause,
            },
            SwarmEvent::StreamReady {
                peer_id,
                conn_id,
                stream_id,
                protocol_id,
                initiated_locally,
            } => Self::StreamReady {
                peer_id,
                stream: StreamKey::new(conn_id, stream_id),
                protocol: protocols.for_event(&protocol_id),
                protocol_id,
                initiated_locally,
            },
            SwarmEvent::StreamData {
                peer_id,
                conn_id,
                stream_id,
                data,
            } => Self::StreamData {
                peer_id,
                stream: StreamKey::new(conn_id, stream_id),
                data,
            },
            SwarmEvent::StreamWritable {
                peer_id,
                conn_id,
                stream_id,
            } => Self::StreamWritable {
                peer_id,
                stream: StreamKey::new(conn_id, stream_id),
            },
            SwarmEvent::StreamRemoteWriteClosed {
                peer_id,
                conn_id,
                stream_id,
            } => Self::StreamRemoteWriteClosed {
                peer_id,
                stream: StreamKey::new(conn_id, stream_id),
            },
            SwarmEvent::StreamWriteStopped {
                peer_id,
                conn_id,
                stream_id,
                error_code,
            } => Self::StreamWriteStopped {
                peer_id,
                stream: StreamKey::new(conn_id, stream_id),
                error_code,
            },
            SwarmEvent::StreamClosed {
                peer_id,
                conn_id,
                stream_id,
            } => Self::StreamClosed {
                peer_id,
                stream: StreamKey::new(conn_id, stream_id),
            },
            SwarmEvent::Error(error) => Self::Error(error),
            SwarmEvent::DialFailed {
                conn_id,
                addr,
                reason,
            } => Self::DialFailed {
                conn_id,
                addr,
                reason,
            },
            SwarmEvent::ListenAddressesChanged { addrs } => Self::ListenAddressesChanged { addrs },
            SwarmEvent::ListenerError { addr, error } => Self::ListenerError { addr, error },
            SwarmEvent::ListenerRecovered { addr } => Self::ListenerRecovered { addr },
        }
    }
}
