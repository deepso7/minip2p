use minip2p_secure_mux::{PqAuthPolicy, PqKexPolicy, YamuxConfig};
use minip2p_transport::{ConnectionNamespace, InvalidLimit};

/// Limits and identifiers for one [`TcpTransport`](crate::TcpTransport).
///
/// Two profiles: [`TcpConfig::default`] is the portable one (Yamux's 256 KiB
/// receive window), and [`TcpConfig::std_default`] the native one, with a
/// window sized for long, fat paths.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct TcpConfig {
    /// Namespace this transport allocates its connection ids in.
    ///
    /// Namespaces exist so several transports can hand ids to one swarm without
    /// colliding. Use [`ConnectionNamespace::TCP_IPV4`] and
    /// [`ConnectionNamespace::TCP_IPV6`] when you run one instance per address
    /// family; a single dual-stack instance can use either, since its own
    /// allocator already keeps its ids distinct.
    pub namespace: ConnectionNamespace,
    /// Ceiling on connections held at once, counting dialed and accepted alike.
    ///
    /// Every connection costs a session -- Noise state, a Yamux session, and
    /// whatever is buffered for it -- from the moment the byte stream comes up,
    /// which is well before the peer has proved who it is. Without a ceiling an
    /// unauthenticated peer decides how much of that a host holds. A dial past
    /// the ceiling fails the caller; an inbound one is dropped where it stands,
    /// because nothing has been announced about it to report against.
    ///
    /// An ended connection whose delivered bytes are not yet acknowledged or
    /// abandoned still counts (ADR 0012's unsettled connection).
    pub max_connections: usize,
    /// How long a connection may take to authenticate before it is dropped, or
    /// `None` to wait indefinitely.
    ///
    /// A ceiling alone is not enough: a peer that completes the TCP handshake
    /// and then says nothing holds its slot for as long as the socket lives,
    /// so a handful of silent peers can fill the ceiling and keep it full.
    /// Measured from the first [`poll`](minip2p_transport::Transport::poll)
    /// that sees the connection, since a transport owns no clock and that is
    /// the first time it is told what the time is.
    pub handshake_timeout_ms: Option<u64>,
    /// How many encrypted bytes one connection holds above its socket, beyond
    /// the one frame it always may.
    ///
    /// The session is pulled for the next frame only while this queue is
    /// below the limit (or empty, when the limit is zero), so a peer that reads slowly or not at all fills
    /// Yamux's send caps instead, and stream writes report
    /// [`TransportError::Full`](minip2p_transport::TransportError::Full)
    /// rather than tearing the connection down. A pull may overshoot by one
    /// Noise-encrypted Yamux frame; zero, the default, holds one frame at a
    /// time.
    ///
    /// The queue is first in, first out, so whatever sits in it has its order
    /// fixed: a deep one lets the first stream to write claim the link ahead
    /// of streams that write a moment later, and puts pings and window
    /// updates behind it. Shallow, frames wait in Yamux instead, which
    /// interleaves streams round-robin, at most
    /// [`YamuxConfig::max_frame_len`] each, and sends control frames first.
    /// The provider's own send buffer still keeps the link busy. How much it
    /// queues ahead of Yamux depends on the provider: `StdTcpProvider` asks
    /// the kernel to keep at most about 32 KiB unsent on Linux and Android
    /// (best effort), but other platforms' kernel buffers can still queue
    /// more, and smoltcp's is its per-socket `tx_buffer`. Raising this trades
    /// fairness and control latency for fewer, larger socket writes.
    pub max_buffered_send: usize,
    /// How long a connection may hold bytes its socket refuses before it is
    /// failed, or `None` to wait indefinitely.
    ///
    /// A socket that stops accepting is normal and momentary; one that never
    /// accepts again is a dead peer. Without a bound, such a connection sits
    /// with bytes queued forever -- and a host driven purely by deadlines
    /// would spin on it, since there is always work outstanding and never any
    /// progress.
    pub send_stall_timeout_ms: Option<u64>,
    /// Limits applied to each connection's Yamux session. Local opens beyond
    /// `max_streams` wait FIFO in an unbounded local-caller-only queue.
    pub yamux: YamuxConfig,
    /// Key-exchange policy for every connection's Noise handshake, dialed
    /// and accepted.
    ///
    /// The default, [`PqKexPolicy::Prefer`], offers the hybrid post-quantum
    /// `/minip2p/noise-mlkem768-hfs/1.0.0` first when this crate is built with
    /// its `pq` feature, and `/noise` after it: a dial to a peer without it
    /// (any other libp2p implementation) costs one extra round trip for the
    /// refused proposal, while accepting costs none. [`PqKexPolicy::Require`]
    /// offers and accepts only the hybrid handshake, and
    /// [`PqKexPolicy::Classical`] only `/noise`. Without `pq`, `Prefer`
    /// behaves as `Classical` and `Require` is refused by
    /// [`TcpTransport::with_config`](crate::TcpTransport::with_config).
    pub pq_kex: PqKexPolicy,
    /// Peer-authentication policy for every connection. Under
    /// [`PqAuthPolicy::Require`] (which needs [`PqKexPolicy::Require`], a
    /// post-quantum local identity and the `pq` feature) a peer must
    /// authenticate with a post-quantum identity before it is connected.
    pub pq_auth: PqAuthPolicy,
}

impl TcpConfig {
    /// The native profile the std `Endpoint` builder and the FFI bindings bind
    /// TCP with: [`TcpConfig::default`] with a 1,664 KiB Yamux
    /// [`receive_window`](YamuxConfig::receive_window), about 1.36× the
    /// bandwidth-delay product of 100 Mbit/s at 100 ms with quarter-window
    /// credit return (ADR 0120).
    ///
    /// [`TcpConfig::default`] is the portable profile and keeps the
    /// specification's 256 KiB window, which is what smoltcp and other
    /// embedded hosts can afford. With the default 256 streams, one connection
    /// may hold up to 416 MiB of unacknowledged received data under this
    /// profile, against 64 MiB under the portable one; lower the window or
    /// [`max_streams`](YamuxConfig::max_streams) where that is too much.
    pub fn std_default() -> Self {
        let mut config = Self::default();
        config.yamux.receive_window = 1_664 * 1024;
        config
    }

    /// Checks the limits can work: the Yamux invariants hold. A zero
    /// [`max_buffered_send`](Self::max_buffered_send) is valid.
    pub fn validate(&self) -> Result<(), InvalidLimit> {
        self.yamux.validate().map_err(|requirement| InvalidLimit {
            field: "TcpConfig::yamux",
            requirement,
        })
    }
}

impl Default for TcpConfig {
    fn default() -> Self {
        Self {
            namespace: ConnectionNamespace::TCP_IPV4,
            max_connections: 1_024,
            handshake_timeout_ms: Some(30_000),
            max_buffered_send: 0,
            send_stall_timeout_ms: Some(30_000),
            yamux: YamuxConfig::default(),
            pq_kex: PqKexPolicy::default(),
            pq_auth: PqAuthPolicy::default(),
        }
    }
}
