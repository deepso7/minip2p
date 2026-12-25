use alloc::vec::Vec;

use minip2p_core::platform::{Deadline, Now};
use minip2p_core::{Bytes, Multiaddr, PeerAddr};

use crate::{ConnectionId, StreamId, TransportError, TransportEvent};

/// The core transport abstraction.
///
/// Concrete adapters (QUIC, WebSocket, etc.) implement this trait. The host
/// drives the transport by calling [`poll`](Transport::poll) and reacting to
/// [`TransportEvent`](crate::TransportEvent)s.
///
/// # Contract
///
/// All adapters must uphold the following guarantees:
///
/// ## Connection lifecycle
///
/// - `dial()` returns the allocated connection id before any events for that
///   connection are emitted.
/// - A dialed connection emits `Connected` exactly once after the handshake
///   completes. No stream events may precede `Connected`.
/// - An incoming connection emits `IncomingConnection` before `Connected`.
/// - A transport that can derive a [`ConnectionToken`](crate::ConnectionToken)
///   sets it on the endpoint of `Connected` and `PeerIdentityVerified`, and
///   both ends of the connection must set the same one. Leave it unset
///   rather than set one the remote end could compute differently.
/// - After `close()` is called, the connection eventually emits `Closed`.
///   No further events are emitted for that connection id after `Closed`.
/// - `Closed` carries the [`ConnectionCloseReason`](crate::ConnectionCloseReason):
///   `Local` after `close()`, otherwise the cause. A failure that ends a
///   connection is reported only as that reason, never also as `Error`.
/// - `ConnectionNotFound` is returned for any operation on an unknown or
///   already-closed connection id, except that `ack_stream` and
///   `reset_stream` still settle the streams of an unsettled connection (see
///   [Backpressure](#backpressure)).
///
/// ## Stream lifecycle
///
/// - `open_stream()` returns a `StreamId` and emits `StreamOpened` once the
///   stream is open on the wire, which may wait for a local stream slot or
///   the peer's stream credit. FIN may be issued before it and queues; writes
///   may return `Full` until then, followed by `StreamWritable`.
/// - Remote-initiated streams emit `IncomingStream` before any `StreamData`.
/// - `StreamData` may be emitted zero or more times for a stream.
/// - `StreamRemoteWriteClosed` is emitted at most once per stream when the
///   remote half-closes its write side.
/// - `StreamWriteStopped` is emitted at most once per stream when the remote
///   asks us to stop sending (QUIC only). Our write side is then closed; the
///   read side stays open.
/// - `StreamClosed` is emitted at most once when both sides are closed.
///   No further events are emitted for that stream after `StreamClosed`.
/// - `reset_stream()` immediately closes both directions and emits
///   `StreamClosed` (if not already emitted).
/// - `Closed` ends every stream still open on the connection. A transport
///   need not emit their `StreamClosed` first, and does not when the
///   connection fails (a QUIC loss, a Yamux keepalive timeout): the close's
///   reason is then the streams' cause too.
///
/// ## Backpressure
///
/// Writes follow ADR 0012's write-side contract:
///
/// - `send_stream` accepts as much of the payload as the stream can queue.
///   It returns `Ok(())` when every byte was accepted, or
///   [`TransportError::Full`] carrying the **unsent tail** (the whole payload
///   when nothing fit). Full is retryable, never a fault; the caller holds the
///   tail and sends it again later.
/// - Peer flow-control credit does not decide acceptance: accepted bytes
///   queue until credit drains them. They count against the stream and
///   connection send caps until they reach the transport's output, including
///   bytes already framed but not yet written.
/// - A Full arms a one-shot `StreamWritable` for that stream in the same call,
///   so no wakeup is lost. It fires once the stream can again queue at least
///   half of the smaller of its stream and connection send caps (a control
///   stream needs at most half a non-zero control reserve, the room it may be
///   left); freeing a shared cap wakes every armed stream on it. It never
///   fires once the write
///   side has ended (`StreamWriteStopped`, a reset, `close_stream_write`,
///   `StreamClosed`, or `Closed`); those tell the holder to drop its tail.
/// - No stream starves another: a transport bounds each stream's share of
///   its connection's send cap, so a stream stalled on peer credit fills
///   only its own share. A small reserve inside the connection cap is kept
///   for **control streams**, the ones the caller marks with
///   [`set_control_stream`](Transport::set_control_stream).
/// - Temporary send pressure never tears down a connection.
/// - Any error other than `Full` says nothing about how much was accepted:
///   a transport may queue a prefix and then fail. Treat such a stream as
///   broken rather than retrying the whole payload, which could repeat that
///   prefix.
///
/// Reads follow the read-side contract:
///
/// - Each stream delivers at most its **receive budget** of unacknowledged
///   `StreamData` bytes, equal to its per-stream receive window. Whoever
///   consumes the bytes calls [`ack_stream`](Transport::ack_stream), which
///   replenishes the budget and is what returns credit to the sender: a
///   reader that never acknowledges stalls its sender, and nothing else.
/// - An **unsettled stream** (delivered bytes not yet all acknowledged)
///   keeps its stream slot after it closes, until they are acknowledged or
///   abandoned by a local `reset_stream`. Inbound streams past the stream
///   limit are refused, so received data per connection stays within the
///   stream limit times the stream window.
/// - **The bound outlives the connection.** When a connection ends with
///   unsettled streams it becomes an **unsettled connection**: it keeps its
///   per-stream unacknowledged counts and its connection slot (see
///   [`UnsettledConnections`](crate::UnsettledConnections)) until every
///   stream settles, so close-and-reconnect churn cannot grow received data
///   past the connection limit times that per-connection bound. Everything
///   else about it is torn down as before, and `Closed` is still emitted.
///   With every slot held, `dial` fails with
///   [`TransportError::ResourceExhausted`] and inbound connections are
///   refused. Timeouts never free delivered bytes.
/// - Acknowledging more than a stream's unacknowledged bytes is
///   [`TransportError::AckExceedsDelivered`], also after its connection
///   ended. Acknowledging a closed stream releases its bytes, also after its
///   connection ended, without sending credit or producing events;
///   acknowledging a settled or unknown stream (or connection) is a no-op.
/// - `reset_stream` on a stream of an unsettled connection abandons its
///   bytes and settles it outright, with no event.
///
/// ## Event ordering
///
/// - Events for a single connection are returned in causal order within a
///   single `poll()` call.
/// - Events across different connections have no ordering guarantee.
/// - `poll()` never blocks. It returns an empty vec when idle.
///
/// ## Time
///
/// The host samples time once per drive iteration and passes that [`Now`] to
/// `poll()`, so every transport, agent, and runtime in one iteration observes
/// the same instant. Adapters that need to schedule work retain the last
/// sample they were given and report the resulting [`Deadline`] from
/// [`next_deadline`](Transport::next_deadline).
///
/// A portable adapter should read no clock of its own. An adapter that needs
/// finer time than the host's millisecond samples may still keep a clock
/// (minip2p's QUIC adapter samples an `Instant` once per poll and runs its
/// engine's timers on it), but everything it reports to the host -- deadlines
/// above all -- must be expressed on the timeline of the samples it was given,
/// never on its own. Such an adapter is inherently `std`-only.
pub trait Transport {
    /// Initiate an outbound connection and return its allocated connection id.
    ///
    /// The transport owns connection-id allocation for both inbound and
    /// outbound connections, so adapters can avoid collisions between accepted
    /// connections and later dials. The connection is not usable until
    /// `Connected` is emitted from `poll()`.
    fn dial(&mut self, addr: &PeerAddr) -> Result<ConnectionId, TransportError>;

    /// Start listening for inbound connections on the given address.
    ///
    /// Returns the actual resolved listen address and emits `Listening` on
    /// success with the same address. Incoming connections produce
    /// `IncomingConnection` followed by `Connected`.
    fn listen(&mut self, addr: &Multiaddr) -> Result<Multiaddr, TransportError>;

    /// Open a new bidirectional stream on an existing connection.
    ///
    /// Returns `InvalidState` if the connection is not yet `Connected`.
    /// Emits `StreamOpened` once the stream is open locally and may send,
    /// possibly much later (see [`TransportEvent::StreamOpened`]). A stream
    /// reset, or a connection closed, before then never gets `StreamOpened`:
    /// its `StreamClosed` (or the connection's `Closed`) arrives without it.
    fn open_stream(&mut self, id: ConnectionId) -> Result<StreamId, TransportError>;

    /// Write data to a stream.
    ///
    /// Accepts as much of `data` as the stream can queue. Returns
    /// [`TransportError::Full`] with the unsent tail when not every byte fit
    /// (see [Backpressure](#backpressure)), and `StreamSendFailed` if the
    /// write side is already closed. Empty data is a no-op. Any other error
    /// may follow a partially queued payload, so it is not safe to resend.
    fn send_stream(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
        data: Bytes,
    ) -> Result<(), TransportError>;

    /// Writes borrowed data to a stream and returns how many bytes it
    /// accepted.
    ///
    /// Same contract as [`send_stream`](Self::send_stream), except that a
    /// partial write is `Ok` with fewer bytes than `data` holds rather than
    /// [`TransportError::Full`]: the caller still has the tail.
    ///
    /// The default copies all of `data` and calls `send_stream`. A transport
    /// that can copy just the bytes it accepts should override it, and a
    /// wrapper should forward it.
    fn send_slice(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
        data: &[u8],
    ) -> Result<usize, TransportError> {
        match self.send_stream(id, stream_id, Bytes::copy_from_slice(data)) {
            Ok(()) => Ok(data.len()),
            Err(TransportError::Full { unsent, .. }) => Ok(data.len().saturating_sub(unsent.len())),
            Err(error) => Err(error),
        }
    }

    /// Half-close the write side of a stream (send FIN).
    ///
    /// The FIN follows every byte already accepted by `send_stream`, and
    /// disarms a pending `StreamWritable`. The remote will observe
    /// `StreamRemoteWriteClosed`. The stream remains
    /// readable until the remote also closes or the stream is reset.
    fn close_stream_write(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
    ) -> Result<(), TransportError>;

    /// Abruptly reset a stream in both directions.
    ///
    /// Emits `StreamClosed` if not already emitted. Pending writes are
    /// dropped, and the stream's unacknowledged bytes are abandoned: it
    /// settles at once. On an unsettled connection (one that already
    /// reported `Closed`) this only settles the stream, with no event.
    fn reset_stream(&mut self, id: ConnectionId, stream_id: StreamId)
    -> Result<(), TransportError>;

    /// Acknowledges `bytes` of the stream's delivered `StreamData` as
    /// consumed, replenishing its receive budget (see
    /// [Backpressure](#backpressure)).
    ///
    /// Fails with [`TransportError::AckExceedsDelivered`] when `bytes` is more
    /// than the stream's unacknowledged bytes. On a closed stream this
    /// releases the bytes, and the stream's slot once none are left, also
    /// after its connection ended (then the connection's slot goes with its
    /// last unsettled stream); on a settled or unknown stream or connection
    /// it does nothing.
    fn ack_stream(
        &mut self,
        id: ConnectionId,
        stream_id: StreamId,
        bytes: usize,
    ) -> Result<(), TransportError>;

    /// Marks a stream as a control stream, or back as an application stream.
    ///
    /// Streams start as application streams. A control stream may also queue
    /// into the reserve kept inside the connection's send cap, so application
    /// streams cannot starve it (see [Backpressure](#backpressure)). The swarm
    /// marks its own streams this way -- every stream while multistream
    /// negotiates it, and ping and Identify streams after -- so a transport
    /// never has to know protocols. Unknown streams and connections are
    /// ignored, as is the call on a transport without a reserve (the
    /// default).
    fn set_control_stream(&mut self, id: ConnectionId, stream_id: StreamId, control: bool) {
        let _ = (id, stream_id, control);
    }

    /// Whether stream bytes or FINs this transport accepted are still on
    /// their way out.
    ///
    /// What counts is everything the transport itself still holds: bytes
    /// queued behind a full send buffer or a peer's flow-control window, and
    /// frames not yet handed to the socket or protocol engine. A transport
    /// that can also tell when the peer has acknowledged a stream's end
    /// counts a FIN until then (QUIC does: a finished stream is pending
    /// until the peer has acknowledged every byte and the FIN), and one whose
    /// closed connections still need the peer's close to deliver their tail
    /// counts those until it comes (TCP does: dropping a socket before then
    /// can reset it and discard what the peer had not read). Bytes on a
    /// stream left open are best effort: they stop counting once handed on,
    /// though an engine (QUIC's congestion control) may still hold them. To
    /// deliver everything, close the write side before flushing.
    ///
    /// Hosts drive the transport until this is `false` before closing
    /// connections, so a short-lived sender does not cut off its last
    /// writes (`Endpoint::flush`). Defaults to `false`, which suits a
    /// transport that writes through at once.
    fn has_pending_writes(&self) -> bool {
        false
    }

    /// Gracefully close a connection.
    ///
    /// All streams are implicitly closed. The connection eventually emits
    /// `Closed` from `poll()`.
    fn close(&mut self, id: ConnectionId) -> Result<(), TransportError>;

    /// Drive the transport forward and return any pending events.
    ///
    /// Must be called regularly. Never blocks -- returns an empty vec when
    /// there is no work to do.
    ///
    /// `now` is the host's time sample for this drive iteration. Adapters must
    /// use it instead of reading a clock, and should retain it to answer
    /// [`next_deadline`](Transport::next_deadline).
    fn poll(&mut self, now: Now) -> Result<Vec<TransportEvent>, TransportError>;

    /// Returns when the transport next needs polling for a protocol timer, if
    /// it has one.
    ///
    /// The deadline is on the timeline of the [`Now`] samples passed to
    /// [`poll`](Transport::poll); a transport that has never been polled has
    /// no timeline to answer on and should return `None`. Runtime drivers
    /// combine this with socket readiness instead of polling on a fixed
    /// cadence. A deadline that has already expired means "poll now".
    ///
    /// Adapters with queued outbound work waiting on socket writability
    /// should report a near deadline so drivers keep polling until the queue
    /// drains.
    fn next_deadline(&self) -> Option<Deadline> {
        None
    }

    /// Returns the transport multiaddrs this node is currently listening
    /// on.
    ///
    /// The swarm driver snapshots this on each `poll()` tick and uses it
    /// to auto-populate Identify's `listen_addrs` so remote peers learn
    /// where they can reach us. Returning an empty vec is valid for
    /// transports that don't bind (outbound-only) or haven't bound yet.
    ///
    /// Default implementation returns empty; adapters that know their
    /// bound addresses should override.
    fn local_addresses(&self) -> Vec<Multiaddr> {
        Vec::new()
    }

    /// A counter that advances whenever [`local_addresses`](Transport::local_addresses)
    /// may report something different, or `None` when this transport cannot
    /// tell.
    ///
    /// The swarm caches the address list it advertises and rebuilds it only
    /// when this value (or its own external set) moves, so a transport that
    /// returns `Some` must advance it on every change -- a new listener, and
    /// an interface address a wildcard listener answers on. It never goes
    /// backwards, which is what lets a composite add its members' counters.
    /// The default, `None`, makes the swarm re-read `local_addresses` on
    /// every poll, which is always correct.
    fn local_addresses_revision(&self) -> Option<u64> {
        None
    }

    /// Returns the remote transport address for every active inbound/accepted
    /// connection (pre-`Closed`), intentionally excluding outbound dials.
    ///
    /// Each multiaddr is the source address of the accepted connection as
    /// the transport observes it, without any `/p2p/<peer-id>` suffix --
    /// peer identity lives on `ConnectionEndpoint`, not in this address.
    /// Hole-punch responders use this to distinguish a real inbound packet
    /// from their own simultaneous direct dial attempt.
    ///
    /// Default implementation returns empty; adapters should override.
    fn active_inbound_connection_sources(&self) -> Vec<Multiaddr> {
        Vec::new()
    }

    /// Sends one datagram to `target` outside any connection.
    ///
    /// This exists for hole punching: DCUtR's simultaneous open needs packets
    /// that leave the socket a later connection will arrive on, before any
    /// connection exists to carry them. Nothing is delivered reliably, nothing
    /// is acknowledged, and no event reports the outcome.
    ///
    /// Default implementation returns
    /// [`TransportError::Unsupported`], which is the honest answer for a
    /// transport with no connectionless send of its own -- a stream transport
    /// has nowhere to put a lone packet. Callers should treat it as "this path
    /// is not available here" rather than as a failure.
    fn send_datagram(&mut self, target: &Multiaddr, payload: &[u8]) -> Result<(), TransportError> {
        let _ = (target, payload);
        Err(TransportError::Unsupported {
            operation: "send_datagram",
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;

    /// A transport that implements only what the contract requires, so the
    /// defaults are what answers for everything else.
    struct Minimal;

    impl Transport for Minimal {
        fn dial(&mut self, _addr: &PeerAddr) -> Result<ConnectionId, TransportError> {
            Err(TransportError::Unsupported { operation: "dial" })
        }

        fn listen(&mut self, _addr: &Multiaddr) -> Result<Multiaddr, TransportError> {
            Err(TransportError::Unsupported {
                operation: "listen",
            })
        }

        fn open_stream(&mut self, _id: ConnectionId) -> Result<StreamId, TransportError> {
            Err(TransportError::Unsupported {
                operation: "open_stream",
            })
        }

        fn send_stream(
            &mut self,
            _id: ConnectionId,
            _stream_id: StreamId,
            _data: Bytes,
        ) -> Result<(), TransportError> {
            Err(TransportError::Unsupported {
                operation: "send_stream",
            })
        }

        fn close_stream_write(
            &mut self,
            _id: ConnectionId,
            _stream_id: StreamId,
        ) -> Result<(), TransportError> {
            Err(TransportError::Unsupported {
                operation: "close_stream_write",
            })
        }

        fn reset_stream(
            &mut self,
            _id: ConnectionId,
            _stream_id: StreamId,
        ) -> Result<(), TransportError> {
            Err(TransportError::Unsupported {
                operation: "reset_stream",
            })
        }

        fn ack_stream(
            &mut self,
            _id: ConnectionId,
            _stream_id: StreamId,
            _bytes: usize,
        ) -> Result<(), TransportError> {
            Err(TransportError::Unsupported {
                operation: "ack_stream",
            })
        }

        fn close(&mut self, _id: ConnectionId) -> Result<(), TransportError> {
            Err(TransportError::Unsupported { operation: "close" })
        }

        fn poll(&mut self, _now: Now) -> Result<Vec<TransportEvent>, TransportError> {
            Ok(Vec::new())
        }
    }

    #[test]
    fn a_transport_with_no_datagram_of_its_own_says_so() {
        let target: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().expect("address");

        let error = Minimal
            .send_datagram(&target, b"punch")
            .expect_err("no datagram here");
        assert_eq!(
            error,
            TransportError::Unsupported {
                operation: "send_datagram"
            }
        );
        assert!(Minimal.local_addresses().is_empty());
        assert!(Minimal.active_inbound_connection_sources().is_empty());
        assert_eq!(Minimal.next_deadline(), None);
        assert_eq!(Minimal.poll(Now::from_millis(0)), Ok(vec![]));
    }
}
