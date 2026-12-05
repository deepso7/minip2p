//! Drives two `TcpTransport`s over real loopback sockets.
//!
//! The virtual-link tests pin the transport's behaviour; these pin the seam
//! between it and an operating system -- partial writes, asynchronous connects,
//! readiness waits, and the addresses the kernel actually assigns.

#![cfg(feature = "std")]

use std::net::TcpListener as StdTcpListener;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use minip2p_core::platform::{Now, StdEntropy};
use minip2p_core::{Multiaddr, PeerAddr, Protocol};
use minip2p_identity::{Ed25519Keypair, Keypair, PeerId};
use minip2p_tcp::{StdTcpProvider, TcpProvider, TcpTransport};
use minip2p_transport::{
    Bytes, ConnectionCloseReason, ConnectionId, ConnectionToken, PollSource, SharedPoll, StreamId,
    Transport, TransportError, TransportEvent, WaitHandle,
};

type Node = TcpTransport<StdTcpProvider, StdEntropy>;

/// What one blocking wait on a source's shared poll saw.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum WaitOutcome {
    /// Something is due: input arrived, or work was already pending.
    Ready,
    /// Nothing arrived within the budget.
    TimedOut,
    /// The poll's wait handle interrupted it.
    Interrupted,
}

/// Whether a source reports work due now, on these tests' zero timeline.
trait Due {
    fn due(&self) -> bool;
}

impl Due for Node {
    fn due(&self) -> bool {
        Transport::next_deadline(self).is_some_and(|at| at.is_expired_at(Now::from_millis(0)))
    }
}

impl Due for StdTcpProvider {
    fn due(&self) -> bool {
        TcpProvider::next_deadline(self).is_some_and(|at| at.is_expired_at(Now::from_millis(0)))
    }
}

/// A source attached to a shared poll of its own, as a std swarm would hold
/// it, with a blocking wait over the two.
///
/// Starts detached, so the helpers that drive a source by polling alone keep
/// working; a test attaches it once it wants to wait. From then on readiness
/// reaches it only through [`wait_for_input`](Self::wait_for_input), as it
/// would through a swarm.
struct Attached<S> {
    inner: S,
    poll: SharedPoll,
}

impl<S: PollSource + Due> Attached<S> {
    fn detached(inner: S) -> Self {
        let poll = SharedPoll::new().expect("shared poll");
        Self { inner, poll }
    }

    fn new(inner: S) -> Self {
        let mut attached = Self::detached(inner);
        attached.attach();
        attached
    }

    fn attach(&mut self) {
        self.poll.attach(&mut self.inner).expect("attach");
    }

    /// Blocks until something is due, an interrupt, or `timeout`. Readiness
    /// is dispatched to the source and nothing is consumed.
    fn wait_for_input(&mut self, timeout: Duration) -> WaitOutcome {
        if self.poll.take_interrupt() {
            return WaitOutcome::Interrupted;
        }
        if self.inner.due() {
            return WaitOutcome::Ready;
        }
        let events = self
            .poll
            .harvest(&mut self.inner, timeout)
            .expect("harvest");
        if self.poll.take_interrupt() {
            WaitOutcome::Interrupted
        } else if events > 0 || self.inner.due() {
            WaitOutcome::Ready
        } else {
            WaitOutcome::TimedOut
        }
    }

    fn wait_handle(&self) -> WaitHandle {
        self.poll.wait_handle()
    }
}

impl<S> std::ops::Deref for Attached<S> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.inner
    }
}

impl<S> std::ops::DerefMut for Attached<S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.inner
    }
}

/// Long enough to absorb a loaded CI machine, short enough to fail a hang.
const PATIENCE: Duration = Duration::from_secs(20);

fn identity(seed: u8) -> Keypair {
    Keypair::from(Ed25519Keypair::from_secret_key_bytes([seed; 32]))
}

fn node(key: Keypair) -> Node {
    TcpTransport::new(StdTcpProvider::new(), key, StdEntropy)
}

/// Polls both nodes until `done`, or panics with what it saw.
fn run_until(
    a: &mut Node,
    b: &mut Node,
    a_events: &mut Vec<TransportEvent>,
    b_events: &mut Vec<TransportEvent>,
    mut done: impl FnMut(&[TransportEvent], &[TransportEvent]) -> bool,
) {
    let start = Instant::now();
    loop {
        let now = Now::from_millis(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
        a_events.extend(a.poll(now).expect("poll dialer"));
        b_events.extend(b.poll(now).expect("poll listener"));
        if done(a_events, b_events) {
            return;
        }
        assert!(
            start.elapsed() < PATIENCE,
            "timed out\n  dialer: {a_events:?}\n  listener: {b_events:?}"
        );
        thread::sleep(Duration::from_millis(1));
    }
}

/// Polls both nodes until neither has produced anything for a while.
///
/// Real sockets keep talking after the last event a test cares about -- Yamux
/// acknowledgements, window updates -- so "the assertion passed" is not the
/// same as "the wire is quiet". Anything asserting on an idle transport has to
/// establish that first.
fn settle(a: &mut Node, b: &mut Node) {
    let start = Instant::now();
    let mut quiet_rounds = 0;
    while quiet_rounds < 20 {
        let now = Now::from_millis(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
        let from_a = a.poll(now).expect("poll a");
        let from_b = b.poll(now).expect("poll b");
        if from_a.is_empty() && from_b.is_empty() {
            quiet_rounds += 1;
        } else {
            quiet_rounds = 0;
        }
        assert!(start.elapsed() < PATIENCE, "the link never went quiet");
        thread::sleep(Duration::from_millis(1));
    }
}

fn connected_peer(events: &[TransportEvent]) -> Option<&PeerId> {
    events.iter().find_map(|event| match event {
        TransportEvent::Connected { endpoint, .. } => endpoint.peer_id(),
        _ => None,
    })
}

fn connected_token(events: &[TransportEvent]) -> Option<ConnectionToken> {
    events.iter().find_map(|event| match event {
        TransportEvent::Connected { endpoint, .. } => endpoint.token(),
        _ => None,
    })
}

fn connection_id(events: &[TransportEvent]) -> Option<ConnectionId> {
    events.iter().find_map(|event| match event {
        TransportEvent::Connected { id, .. } => Some(*id),
        _ => None,
    })
}

fn is_connected(events: &[TransportEvent]) -> bool {
    events
        .iter()
        .any(|event| matches!(event, TransportEvent::Connected { .. }))
}

/// A listener bound to an ephemeral loopback port, and a dialer aimed at it.
struct Pair {
    dialer: Attached<Node>,
    listener: Attached<Node>,
    dialer_peer: PeerId,
    listener_peer: PeerId,
    dialer_events: Vec<TransportEvent>,
    listener_events: Vec<TransportEvent>,
    dialer_connection: ConnectionId,
    listener_connection: ConnectionId,
}

fn upgraded_pair() -> Pair {
    let dialer_key = identity(1);
    let listener_key = identity(2);
    let (dialer_peer, listener_peer) = (dialer_key.peer_id(), listener_key.peer_id());
    let mut dialer = node(dialer_key);
    let mut listener = node(listener_key);

    let bound = listener
        .listen(&"/ip4/127.0.0.1/tcp/0".parse::<Multiaddr>().expect("addr"))
        .expect("listener binds");
    assert!(bound.is_tcp_transport(), "unexpected bind address: {bound}");
    assert_ne!(
        bound.to_string(),
        "/ip4/127.0.0.1/tcp/0",
        "the kernel's chosen port must be reported back"
    );

    let target = PeerAddr::new(bound, listener_peer).expect("dial target");
    let dialer_connection = dialer.dial(&target).expect("dial starts");

    let mut dialer_events = Vec::new();
    let mut listener_events = Vec::new();
    run_until(
        &mut dialer,
        &mut listener,
        &mut dialer_events,
        &mut listener_events,
        |a, b| is_connected(a) && is_connected(b),
    );
    let listener_connection = connection_id(&listener_events).expect("listener connected");

    Pair {
        dialer: Attached::detached(dialer),
        listener: Attached::detached(listener),
        dialer_peer,
        listener_peer,
        dialer_events,
        listener_events,
        dialer_connection,
        listener_connection,
    }
}

#[test]
fn two_nodes_upgrade_over_loopback_and_authenticate_each_other() {
    let pair = upgraded_pair();

    assert_eq!(
        connected_peer(&pair.dialer_events),
        Some(&pair.listener_peer)
    );
    assert_eq!(
        connected_peer(&pair.listener_events),
        Some(&pair.dialer_peer)
    );
    let token = connected_token(&pair.dialer_events).expect("dialer token");
    assert_eq!(connected_token(&pair.listener_events), Some(token));

    let inbound = pair.listener.active_inbound_connection_sources();
    assert_eq!(inbound.len(), 1);
    assert!(
        inbound[0].is_tcp_transport(),
        "unexpected inbound source: {inbound:?}"
    );
    assert!(
        pair.dialer.active_inbound_connection_sources().is_empty(),
        "a dialed connection is not an inbound source"
    );
}

/// Polls `node`, acknowledging every byte delivered, as a reader that keeps
/// up does.
fn poll_and_ack(node: &mut Node, now: Now) -> Vec<TransportEvent> {
    let events = node.poll(now).expect("poll");
    for event in &events {
        if let TransportEvent::StreamData {
            id,
            stream_id,
            data,
        } = event
        {
            node.ack_stream(*id, *stream_id, data.len()).expect("ack");
        }
    }
    events
}

/// Writes `data`, returning the unsent tail if the stream was Full.
fn send_or_hold(node: &mut Node, id: ConnectionId, stream: StreamId, data: Bytes) -> Option<Bytes> {
    let error = node.send_stream(id, stream, data).err()?;
    assert!(
        matches!(error, TransportError::Full { .. }),
        "only Full is expected, got {error:?}"
    );
    error.into_unsent()
}

#[test]
fn a_payload_past_the_send_caps_arrives_intact_by_resending_on_writable() {
    let mut pair = upgraded_pair();
    let id = pair.dialer_connection;
    let stream = pair.dialer.open_stream(id).expect("open substream");

    let payload: Vec<u8> = (0..1024 * 1024u32).map(|byte| byte as u8).collect();
    let mut held = send_or_hold(&mut pair.dialer, id, stream, Bytes::from(payload.clone()));
    assert!(held.is_some(), "a write past the caps is Full");

    let mut received = Vec::new();
    let start = Instant::now();
    while received.len() < payload.len() {
        let now = Now::from_millis(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
        for event in pair.dialer.poll(now).expect("poll dialer") {
            if matches!(event, TransportEvent::StreamWritable { stream_id, .. } if stream_id == stream)
                && let Some(tail) = held.take()
            {
                held = send_or_hold(&mut pair.dialer, id, stream, tail);
            }
        }
        for event in poll_and_ack(&mut pair.listener, now) {
            if let TransportEvent::StreamData { data, .. } = event {
                received.extend_from_slice(&data);
            }
        }
        assert!(
            start.elapsed() < PATIENCE,
            "stalled at {} bytes",
            received.len()
        );
        thread::sleep(Duration::from_millis(1));
    }
    assert!(held.is_none(), "every byte was eventually accepted");
    assert_eq!(received, payload, "every byte, once, in order");
}

#[test]
fn a_reader_that_never_acks_stalls_its_sender_until_it_does() {
    let mut pair = upgraded_pair();
    let id = pair.dialer_connection;
    let stream = pair.dialer.open_stream(id).expect("open substream");
    let window = minip2p_tcp::TcpConfig::default().yamux.receive_window as usize;
    let payload = Bytes::from(vec![7u8; 4 * window]);
    let mut held = send_or_hold(&mut pair.dialer, id, stream, payload.clone());
    let mut unacked = 0;
    let mut listener_stream = None;
    let start = Instant::now();
    let mut quiet_since = Instant::now();
    while listener_stream.is_none() || quiet_since.elapsed() < Duration::from_millis(300) {
        let now = Now::from_millis(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
        for event in pair.dialer.poll(now).expect("poll dialer") {
            if matches!(event, TransportEvent::StreamWritable { stream_id, .. } if stream_id == stream)
                && let Some(tail) = held.take()
            {
                held = send_or_hold(&mut pair.dialer, id, stream, tail);
            }
        }
        for event in pair.listener.poll(now).expect("poll listener") {
            if let TransportEvent::StreamData {
                stream_id, data, ..
            } = event
            {
                listener_stream = Some(stream_id);
                unacked += data.len();
                quiet_since = Instant::now();
            }
        }
        assert!(start.elapsed() < PATIENCE, "the link never went quiet");
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(unacked, window, "a stalled reader holds exactly its budget");
    assert!(held.is_some(), "the sender is still holding its tail");

    let listener_stream = listener_stream.expect("data arrived");
    let listener_id = pair.listener_connection;
    pair.listener
        .ack_stream(listener_id, listener_stream, unacked)
        .expect("ack what was delivered");
    let mut received = unacked;
    while received < payload.len() {
        let now = Now::from_millis(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
        for event in pair.dialer.poll(now).expect("poll dialer") {
            if matches!(event, TransportEvent::StreamWritable { stream_id, .. } if stream_id == stream)
                && let Some(tail) = held.take()
            {
                held = send_or_hold(&mut pair.dialer, id, stream, tail);
            }
        }
        for event in poll_and_ack(&mut pair.listener, now) {
            if let TransportEvent::StreamData { data, .. } = event {
                received += data.len();
            }
        }
        assert!(start.elapsed() < PATIENCE, "stalled at {received} bytes");
        thread::sleep(Duration::from_millis(1));
    }
    assert_eq!(received, payload.len());
}

#[test]
fn writable_never_follows_a_close_or_reset_after_full() {
    let mut pair = upgraded_pair();
    let id = pair.dialer_connection;
    let closed = pair.dialer.open_stream(id).expect("open substream");
    let reset = pair.dialer.open_stream(id).expect("open substream");
    let payload = Bytes::from(vec![7u8; 1024 * 1024]);
    for stream in [closed, reset] {
        assert!(
            send_or_hold(&mut pair.dialer, id, stream, payload.clone()).is_some(),
            "a write past the caps is Full"
        );
    }
    pair.dialer.close_stream_write(id, closed).expect("close");
    pair.dialer.reset_stream(id, reset).expect("reset");

    let start = Instant::now();
    while start.elapsed() < Duration::from_millis(200) {
        let now = Now::from_millis(u64::try_from(start.elapsed().as_millis()).unwrap_or(u64::MAX));
        for event in pair.dialer.poll(now).expect("poll dialer") {
            assert!(
                !matches!(event, TransportEvent::StreamWritable { .. }),
                "unexpected {event:?}"
            );
        }
        pair.listener.poll(now).expect("poll listener");
        thread::sleep(Duration::from_millis(1));
    }
}

#[test]
fn substreams_carry_data_in_both_directions() {
    let mut pair = upgraded_pair();
    let dialer_id = pair.dialer_connection;
    let listener_id = pair.listener_connection;
    let stream = pair.dialer.open_stream(dialer_id).expect("open substream");
    pair.dialer
        .send_stream(dialer_id, stream, Bytes::from_static(b"ping"))
        .expect("send");

    run_until(
        &mut pair.dialer,
        &mut pair.listener,
        &mut pair.dialer_events,
        &mut pair.listener_events,
        |_, listener| {
            listener.iter().any(
                |event| matches!(event, TransportEvent::StreamData { data, .. } if &data[..] == b"ping"),
            )
        },
    );

    pair.listener
        .send_stream(listener_id, stream, Bytes::from_static(b"pong"))
        .expect("reply");
    run_until(
        &mut pair.dialer,
        &mut pair.listener,
        &mut pair.dialer_events,
        &mut pair.listener_events,
        |dialer, _| {
            dialer.iter().any(
                |event| matches!(event, TransportEvent::StreamData { data, .. } if &data[..] == b"pong"),
            )
        },
    );

    pair.dialer
        .close_stream_write(dialer_id, stream)
        .expect("FIN");
    run_until(
        &mut pair.dialer,
        &mut pair.listener,
        &mut pair.dialer_events,
        &mut pair.listener_events,
        |_, listener| {
            listener
                .iter()
                .any(|event| matches!(event, TransportEvent::StreamRemoteWriteClosed { .. }))
        },
    );
}

#[test]
fn closing_a_connection_reaches_the_peer() {
    let mut pair = upgraded_pair();
    pair.dialer
        .close(pair.dialer_connection)
        .expect("graceful close");

    let listener_id = pair.listener_connection;
    run_until(
        &mut pair.dialer,
        &mut pair.listener,
        &mut pair.dialer_events,
        &mut pair.listener_events,
        |_, listener| {
            listener.iter().any(
                |event| matches!(event, TransportEvent::Closed { id, .. } if *id == listener_id),
            )
        },
    );
    assert!(pair.dialer.connection_ids().is_empty());
    assert!(pair.listener.connection_ids().is_empty());
}

#[test]
fn a_refused_connect_is_reported_and_closed() {
    let probe = StdTcpListener::bind("127.0.0.1:0").expect("probe binds");
    let dead = probe.local_addr().expect("probe address");
    drop(probe);

    let listener_key = identity(2);
    let mut dialer = node(identity(1));
    let mut idle = node(identity(3));
    let target = PeerAddr::new(
        format!("/ip4/127.0.0.1/tcp/{}", dead.port())
            .parse()
            .expect("addr"),
        listener_key.peer_id(),
    )
    .expect("dial target");

    let id = dialer.dial(&target).expect("the dial starts");
    let mut dialer_events = Vec::new();
    let mut idle_events = Vec::new();
    run_until(
        &mut dialer,
        &mut idle,
        &mut dialer_events,
        &mut idle_events,
        |a, _| {
            a.iter()
                .any(|event| matches!(event, TransportEvent::Closed { .. }))
        },
    );

    assert!(
        dialer_events.iter().any(|event| matches!(
            event,
            TransportEvent::Closed { id: failed, reason: ConnectionCloseReason::Error(_) }
                if *failed == id
        )),
        "a refused connect must say why: {dialer_events:?}"
    );
    assert!(
        !dialer_events.iter().any(is_connected_event),
        "a refused connect must never report Connected: {dialer_events:?}"
    );
    assert!(dialer.connection_ids().is_empty());
}

fn is_connected_event(event: &TransportEvent) -> bool {
    matches!(event, TransportEvent::Connected { .. })
}

#[test]
fn ipv4_and_ipv6_wildcard_listeners_can_share_a_port() {
    let mut provider = StdTcpProvider::new();
    let ipv4 = provider
        .listen(&"/ip4/0.0.0.0/tcp/0".parse().expect("IPv4 wildcard"))
        .expect("the IPv4 wildcard binds");
    let port = match ipv4.protocols().get(1) {
        Some(Protocol::Tcp(port)) => *port,
        protocols => panic!("bound address has no TCP port: {protocols:?}"),
    };
    let ipv6 = format!("/ip6/::/tcp/{port}")
        .parse()
        .expect("IPv6 wildcard");

    provider
        .listen(&ipv6)
        .expect("separate IPv4 and IPv6 wildcard listeners share a port");
    assert_eq!(provider.local_addresses(), vec![ipv4, ipv6]);
}

#[test]
fn listening_again_on_a_bound_address_is_the_same_listener() {
    let mut transport = node(identity(1));
    let bound = transport
        .listen(&"/ip4/127.0.0.1/tcp/0".parse().expect("addr"))
        .expect("the first listen binds");
    let mut events = transport.poll(Now::from_millis(0)).expect("poll");

    for _ in 0..3 {
        transport
            .listen(&bound)
            .expect("listening again is not a second listener");
    }
    assert_eq!(
        transport.local_addresses(),
        vec![bound.clone()],
        "one address, one listener, however many times it was asked for"
    );

    events.extend(transport.poll(Now::from_millis(1)).expect("poll"));
    let announced: Vec<&TransportEvent> = events
        .iter()
        .filter(|event| matches!(event, TransportEvent::Listening { .. }))
        .collect();
    assert_eq!(
        announced,
        vec![&TransportEvent::Listening { addr: bound }],
        "the address is announced when it is bound, and not again"
    );
}

#[test]
fn names_are_refused_with_a_resolve_first_error() {
    let mut transport = node(identity(1));
    assert!(matches!(
        transport.listen(&"/dns/localhost/tcp/0".parse().expect("addr")),
        Err(TransportError::InvalidAddress { .. })
    ));

    let target = PeerAddr::new(
        "/dns4/localhost/tcp/1".parse().expect("addr"),
        identity(2).peer_id(),
    )
    .expect("dial target");
    let result = transport.dial(&target);
    assert!(
        matches!(&result, Err(TransportError::InvalidAddress { reason, .. })
            if reason.contains("resolve it to /ip4 or /ip6 first")),
        "got {result:?}"
    );
}

#[test]
fn an_idle_wait_times_out_and_input_wakes_it() {
    let mut pair = upgraded_pair();
    let dialer_id = pair.dialer_connection;
    let listener_id = pair.listener_connection;
    let stream = pair.dialer.open_stream(dialer_id).expect("open substream");
    run_until(
        &mut pair.dialer,
        &mut pair.listener,
        &mut pair.dialer_events,
        &mut pair.listener_events,
        |_, listener| {
            listener
                .iter()
                .any(|event| matches!(event, TransportEvent::IncomingStream { .. }))
        },
    );

    settle(&mut pair.dialer, &mut pair.listener);

    pair.dialer.attach();
    let started = Instant::now();
    let outcome = pair.dialer.wait_for_input(Duration::from_millis(150));
    assert_eq!(outcome, WaitOutcome::TimedOut);
    assert!(
        started.elapsed() >= Duration::from_millis(120),
        "an idle wait must actually sleep, took {:?}",
        started.elapsed()
    );

    pair.listener
        .send_stream(listener_id, stream, Bytes::from_static(b"wake up"))
        .expect("send");
    let _ = pair.listener.poll(Now::from_millis(0)).expect("flush");
    assert_eq!(
        pair.dialer.wait_for_input(PATIENCE),
        WaitOutcome::Ready,
        "arriving data must end the wait"
    );
    assert!(
        pair.dialer
            .poll(Now::from_millis(0))
            .expect("poll")
            .iter()
            .any(|event| matches!(
                event,
                TransportEvent::StreamData { data, .. } if &data[..] == b"wake up"
            )),
        "the wait must not have consumed the input"
    );
}

#[test]
fn a_driver_with_buffered_writes_wakes_when_the_peer_acts() {
    let mut pair = upgraded_pair();
    let id = pair.dialer_connection;
    let stream = pair.dialer.open_stream(id).expect("open substream");
    settle(&mut pair.dialer, &mut pair.listener);

    let payload = vec![7u8; 512 * 1024];
    let held = send_or_hold(&mut pair.dialer, id, stream, Bytes::from(payload));
    assert!(held.is_some(), "past the window and send buffer is Full");
    pair.dialer.attach();
    let parking = Instant::now();
    while pair.dialer.wait_for_input(Duration::from_millis(50)) != WaitOutcome::TimedOut {
        let _ = pair.dialer.poll(Now::from_millis(0)).expect("poll dialer");
        assert!(parking.elapsed() < PATIENCE, "the dialer never parked");
    }

    assert_eq!(
        pair.dialer.wait_for_input(Duration::from_millis(100)),
        WaitOutcome::TimedOut,
        "buffered writes with an idle peer are nothing to wake for"
    );

    let draining = Instant::now();
    let woke = loop {
        match pair.dialer.wait_for_input(Duration::ZERO) {
            WaitOutcome::TimedOut => {}
            outcome => break outcome,
        }
        let _ = poll_and_ack(&mut pair.listener, Now::from_millis(0));
        assert!(
            draining.elapsed() < PATIENCE,
            "the peer never drained enough to wake the writer"
        );
    };
    assert_eq!(
        woke,
        WaitOutcome::Ready,
        "a draining peer must wake the writer"
    );
}

#[test]
fn a_wait_handle_interrupts_a_blocked_wait() {
    let mut pair = upgraded_pair();
    pair.dialer.attach();
    let handle = pair.dialer.wait_handle();

    let (started, wait_started) = mpsc::channel();
    thread::spawn(move || {
        wait_started.recv().expect("the waiter starts");
        thread::sleep(Duration::from_millis(50));
        handle.interrupt();
    });

    started.send(()).expect("signal the interrupter");
    let began = Instant::now();
    let outcome = pair.dialer.wait_for_input(PATIENCE);

    assert_eq!(outcome, WaitOutcome::Interrupted);
    assert!(
        began.elapsed() < PATIENCE,
        "the interrupt must cut the wait short"
    );
}

#[test]
fn queued_events_are_never_slept_through() {
    let mut pair = upgraded_pair();
    pair.dialer.attach();
    let id = pair.dialer_connection;
    let _ = pair.dialer.open_stream(id).expect("open substream");

    let began = Instant::now();
    assert_eq!(
        pair.dialer.wait_for_input(PATIENCE),
        WaitOutcome::Ready,
        "a queued event must short-circuit the wait"
    );
    assert!(began.elapsed() < Duration::from_secs(1));
    assert!(matches!(
        pair.dialer
            .poll(Now::from_millis(0))
            .expect("poll")
            .as_slice(),
        [TransportEvent::StreamOpened { stream_id, .. }] if *stream_id == StreamId::new(1)
    ));
}

/// Tests that drive `StdTcpProvider` directly.
///
/// Some of what a provider owes its caller cannot be seen through a
/// `TcpTransport`: an orderly shutdown of both halves, an interrupt that lands
/// between waits, and the shape of the addresses it will accept.
mod provider {
    use super::*;
    use minip2p_tcp::{SocketHandle, TcpError, TcpEvent, TcpProvider};
    use std::io::Read;

    /// Polls both providers until `found` matches, collecting everything seen.
    fn pump_until(
        a: &mut StdTcpProvider,
        b: &mut StdTcpProvider,
        a_seen: &mut Vec<TcpEvent>,
        b_seen: &mut Vec<TcpEvent>,
        mut found: impl FnMut(&[TcpEvent], &[TcpEvent]) -> bool,
    ) {
        let start = Instant::now();
        loop {
            a_seen.extend(a.poll(Now::from_millis(0)).expect("poll a"));
            b_seen.extend(b.poll(Now::from_millis(0)).expect("poll b"));
            if found(a_seen, b_seen) {
                return;
            }
            assert!(
                start.elapsed() < PATIENCE,
                "timed out\n  a: {a_seen:?}\n  b: {b_seen:?}"
            );
            thread::sleep(Duration::from_millis(1));
        }
    }

    /// Connects two providers, returning both ends of the stream.
    fn linked() -> (StdTcpProvider, SocketHandle, StdTcpProvider, SocketHandle) {
        let mut server = StdTcpProvider::new();
        let mut client = StdTcpProvider::new();
        let bound = server
            .listen(&"/ip4/127.0.0.1/tcp/0".parse().expect("addr"))
            .expect("bind");
        let outbound = client.connect(&bound).expect("connect starts");

        let (mut server_seen, mut client_seen) = (Vec::new(), Vec::new());
        pump_until(
            &mut server,
            &mut client,
            &mut server_seen,
            &mut client_seen,
            |server, client| {
                server
                    .iter()
                    .any(|event| matches!(event, TcpEvent::Accepted { .. }))
                    && client
                        .iter()
                        .any(|event| matches!(event, TcpEvent::Connected { .. }))
            },
        );
        let accepted = server_seen
            .iter()
            .find_map(|event| match event {
                TcpEvent::Accepted { socket, .. } => Some(*socket),
                _ => None,
            })
            .expect("accepted");
        (server, accepted, client, outbound)
    }

    #[test]
    fn a_connecting_socket_accepts_no_bytes_before_connected() {
        let mut server = StdTcpProvider::new();
        let mut client = StdTcpProvider::new();
        let bound = server
            .listen(&"/ip4/127.0.0.1/tcp/0".parse().expect("addr"))
            .expect("bind");
        let outbound = client.connect(&bound).expect("connect starts");

        assert_eq!(
            client.send(outbound, b"too early").expect("short write"),
            0,
            "the provider must preserve the Connected gate even if the kernel connected quickly"
        );

        let (mut server_seen, mut client_seen) = (Vec::new(), Vec::new());
        pump_until(
            &mut server,
            &mut client,
            &mut server_seen,
            &mut client_seen,
            |server, client| {
                server
                    .iter()
                    .any(|event| matches!(event, TcpEvent::Accepted { .. }))
                    && client
                        .iter()
                        .any(|event| matches!(event, TcpEvent::Connected { .. }))
            },
        );
        assert!(
            !server_seen
                .iter()
                .any(|event| matches!(event, TcpEvent::Received { .. })),
            "a pre-Connected send must not reach the peer"
        );
    }

    #[test]
    fn a_queued_close_prevents_waiting() {
        let (mut server, server_socket, mut client, client_socket) = linked();
        server.close_write(server_socket).expect("server FIN");

        let (mut server_seen, mut client_seen) = (Vec::new(), Vec::new());
        pump_until(
            &mut server,
            &mut client,
            &mut server_seen,
            &mut client_seen,
            |_, client| {
                client
                    .iter()
                    .any(|event| matches!(event, TcpEvent::RemoteWriteClosed { .. }))
            },
        );
        client_seen.clear();

        client.close_write(client_socket).expect("client FIN");
        let mut client = Attached::new(client);
        assert_eq!(
            client.wait_for_input(PATIENCE),
            WaitOutcome::Ready,
            "a queued terminal event is immediate work"
        );
        assert!(matches!(
            client.poll(Now::from_millis(0)).expect("poll").as_slice(),
            [TcpEvent::Closed { socket, .. }] if *socket == client_socket
        ));
    }

    #[test]
    fn a_stream_closed_from_both_ends_is_retired() {
        let (mut server, server_socket, mut client, client_socket) = linked();

        client.close_write(client_socket).expect("client FIN");
        let (mut server_seen, mut client_seen) = (Vec::new(), Vec::new());
        pump_until(
            &mut server,
            &mut client,
            &mut server_seen,
            &mut client_seen,
            |server, _| {
                server
                    .iter()
                    .any(|event| matches!(event, TcpEvent::RemoteWriteClosed { .. }))
            },
        );

        server.close_write(server_socket).expect("server FIN");
        pump_until(
            &mut server,
            &mut client,
            &mut server_seen,
            &mut client_seen,
            |server, client| {
                server
                    .iter()
                    .any(|event| matches!(event, TcpEvent::Closed { .. }))
                    && client
                        .iter()
                        .any(|event| matches!(event, TcpEvent::Closed { .. }))
            },
        );

        for seen in [&server_seen, &client_seen] {
            assert!(
                seen.iter()
                    .any(|event| matches!(event, TcpEvent::Closed { reason: None, .. })),
                "an orderly shutdown must not be reported as a failure: {seen:?}"
            );
        }
    }

    #[test]
    fn an_interrupt_absorbed_by_a_harvest_is_not_lost() {
        let (mut server, _server_socket, client, _client_socket) = linked();
        let mut client = Attached::new(client);

        client.wait_handle().interrupt();
        client
            .poll
            .harvest(&mut client.inner, Duration::ZERO)
            .expect("harvest absorbs it");
        let _ = client.poll(Now::from_millis(0)).expect("poll");
        let _ = server
            .poll(Now::from_millis(0))
            .expect("keep the peer quiet");

        let began = Instant::now();
        assert_eq!(
            client.wait_for_input(Duration::from_secs(5)),
            WaitOutcome::Interrupted,
            "an interrupt absorbed by a poll must still end the next wait"
        );
        assert!(began.elapsed() < Duration::from_secs(5));

        assert_eq!(
            client.wait_for_input(Duration::from_millis(50)),
            WaitOutcome::TimedOut,
            "the interrupt must not fire twice"
        );
    }

    #[test]
    fn bytes_already_delivered_survive_the_retirement_that_follows() {
        let (mut server, server_socket, mut client, client_socket) = linked();

        server.close_write(server_socket).expect("server FIN");
        let payload = b"the last thing said".to_vec();
        let mut offset = 0;
        while offset < payload.len() {
            offset += client
                .send(client_socket, &payload[offset..])
                .expect("send");
        }
        client.close_write(client_socket).expect("client FIN");

        let (mut server_seen, mut client_seen) = (Vec::new(), Vec::new());
        pump_until(
            &mut server,
            &mut client,
            &mut server_seen,
            &mut client_seen,
            |server, _| {
                server
                    .iter()
                    .any(|event| matches!(event, TcpEvent::Closed { .. }))
            },
        );

        let received: Vec<u8> = server_seen
            .iter()
            .filter_map(|event| match event {
                TcpEvent::Received { data, .. } => Some(data.clone()),
                _ => None,
            })
            .flatten()
            .collect();
        assert_eq!(
            received, payload,
            "a stream that ends still handed over what it delivered: {server_seen:?}"
        );

        let position = |wanted: fn(&TcpEvent) -> bool| {
            server_seen
                .iter()
                .position(&wanted)
                .unwrap_or_else(|| panic!("missing event in {server_seen:?}"))
        };
        let data = position(|event| matches!(event, TcpEvent::Received { .. }));
        let fin = position(|event| matches!(event, TcpEvent::RemoteWriteClosed { .. }));
        let closed = position(|event| matches!(event, TcpEvent::Closed { .. }));
        assert!(data < fin && fin < closed, "out of order: {server_seen:?}");
    }

    /// Fills a socket's buffers without reading, and reports how much went in.
    #[cfg(target_os = "linux")]
    fn stuff(peer: &mut std::net::TcpStream) -> usize {
        use std::io::Write as _;

        peer.set_nonblocking(true).expect("non-blocking");
        let chunk = vec![0u8; 64 * 1024];
        let mut total = 0;
        loop {
            match peer.write(&chunk) {
                Ok(0) => break,
                Ok(written) => total += written,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                Err(_) => break,
            }
        }
        total
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn one_busy_socket_cannot_monopolise_a_poll() {
        let mut server = StdTcpProvider::new();
        let bound = server
            .listen(&"/ip4/127.0.0.1/tcp/0".parse().expect("addr"))
            .expect("bind");
        let port = bound
            .to_string()
            .rsplit('/')
            .next()
            .expect("port")
            .to_string();
        let mut peer = std::net::TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect");

        let start = Instant::now();
        while server
            .poll(Now::from_millis(0))
            .expect("poll")
            .iter()
            .all(|event| !matches!(event, TcpEvent::Accepted { .. }))
        {
            assert!(
                start.elapsed() < PATIENCE,
                "the connection was never accepted"
            );
            thread::sleep(Duration::from_millis(1));
        }

        let buffered = stuff(&mut peer);
        assert!(
            buffered > 128 * 1024,
            "the kernel held only {buffered} bytes, too little to outlast one poll's budget"
        );
        thread::sleep(Duration::from_millis(50));

        let batch = server.poll(Now::from_millis(0)).expect("poll");
        let mut max_chunk = 0;
        let taken: usize = batch
            .iter()
            .map(|event| match event {
                TcpEvent::Received { data, .. } => {
                    assert!(
                        data.len() <= 64 * 1024,
                        "chunk of {} bytes exceeds 64 KiB read size",
                        data.len()
                    );
                    max_chunk = max_chunk.max(data.len());
                    data.len()
                }
                _ => 0,
            })
            .sum();
        assert!(taken > 0, "the poll must make progress");
        assert!(
            taken <= 128 * 1024,
            "one poll took {taken} bytes, past its budget"
        );
        assert!(taken < buffered, "the budget must actually have bitten");

        assert!(
            server.due(),
            "work held back by the budget must be reported due, not slept through"
        );

        let mut rest = 0;
        while rest + taken < buffered {
            let more: usize = server
                .poll(Now::from_millis(0))
                .expect("poll")
                .iter()
                .map(|event| match event {
                    TcpEvent::Received { data, .. } => {
                        assert!(
                            data.len() <= 64 * 1024,
                            "chunk of {} bytes exceeds 64 KiB read size",
                            data.len()
                        );
                        max_chunk = max_chunk.max(data.len());
                        data.len()
                    }
                    _ => 0,
                })
                .sum();
            assert!(
                more <= 128 * 1024,
                "a follow-up poll took {more} bytes, past its budget"
            );
            rest += more;
            assert!(start.elapsed() < PATIENCE, "the remainder never arrived");
        }
        assert!(
            max_chunk > 16 * 1024,
            "a saturated socket should read chunks larger than 16 KiB, saw at most {max_chunk}"
        );
    }

    #[test]
    fn a_burst_of_connections_cannot_monopolise_a_poll() {
        let mut server = StdTcpProvider::new();
        let bound = server
            .listen(&"/ip4/127.0.0.1/tcp/0".parse().expect("addr"))
            .expect("bind");
        let port = bound
            .to_string()
            .rsplit('/')
            .next()
            .expect("port")
            .to_string();

        let burst = 40;
        let peers: Vec<_> = (0..burst)
            .map(|_| std::net::TcpStream::connect(format!("127.0.0.1:{port}")).expect("connect"))
            .collect();
        thread::sleep(Duration::from_millis(100));

        let accepted = server
            .poll(Now::from_millis(0))
            .expect("poll")
            .iter()
            .filter(|event| matches!(event, TcpEvent::Accepted { .. }))
            .count();
        assert!(accepted > 0, "the poll must make progress");
        assert!(
            accepted <= 32,
            "one poll accepted {accepted} connections, past its budget"
        );
        assert!(
            server.due(),
            "a backlog held back by the budget must be reported due, not slept through"
        );
        drop(peers);
    }

    /// The port of a bound `/ipX/tcp/port` address.
    fn port_of(addr: &Multiaddr) -> u16 {
        addr.to_string()
            .rsplit('/')
            .next()
            .expect("port")
            .parse()
            .expect("a numeric port")
    }

    /// Counts the connections one poll accepted.
    fn accepted_in(provider: &mut StdTcpProvider) -> usize {
        provider
            .poll(Now::from_millis(0))
            .expect("poll")
            .iter()
            .filter(|event| matches!(event, TcpEvent::Accepted { .. }))
            .count()
    }

    /// Whether the far side has closed this connection.
    ///
    /// The server under test never writes, so anything other than `WouldBlock`
    /// means the connection ended rather than that bytes arrived.
    fn peer_saw_the_end(peer: &mut std::net::TcpStream) -> bool {
        peer.set_nonblocking(true).expect("non-blocking");
        let mut byte = [0u8; 1];
        match peer.read(&mut byte) {
            Ok(0) => true,
            Ok(_) => false,
            Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => false,
            Err(_) => true,
        }
    }

    #[test]
    fn a_connection_past_the_accept_budget_is_deferred_not_dropped() {
        let mut server = StdTcpProvider::new();
        let bound = server
            .listen(&"/ip4/127.0.0.1/tcp/0".parse().expect("addr"))
            .expect("bind");
        let target = format!("127.0.0.1:{}", port_of(&bound));

        let burst = 40;
        let mut peers: Vec<std::net::TcpStream> = (0..burst)
            .map(|_| std::net::TcpStream::connect(&target).expect("connect"))
            .collect();
        thread::sleep(Duration::from_millis(200));

        let first = accepted_in(&mut server);
        assert_eq!(
            first, 32,
            "the budget has to have bitten for this test to prove anything"
        );

        thread::sleep(Duration::from_millis(50));
        for (index, peer) in peers.iter_mut().enumerate() {
            assert!(
                !peer_saw_the_end(peer),
                "peer {index} had its connection torn down rather than deferred"
            );
        }

        let start = Instant::now();
        let mut total = first;
        while total < burst {
            total += accepted_in(&mut server);
            assert!(
                start.elapsed() < PATIENCE,
                "only {total} of {burst} connections were ever accepted"
            );
            thread::sleep(Duration::from_millis(1));
        }
        assert_eq!(total, burst, "every queued connection is owed an accept");
    }

    #[test]
    fn a_flooded_listener_cannot_starve_a_later_bind() {
        let mut server = StdTcpProvider::new();
        let busy = server
            .listen(&"/ip4/127.0.0.1/tcp/0".parse().expect("addr"))
            .expect("bind the busy listener");
        let quiet = server
            .listen(&"/ip4/127.0.0.1/tcp/0".parse().expect("addr"))
            .expect("bind the quiet listener");
        let busy_target = format!("127.0.0.1:{}", port_of(&busy));

        let lonely = std::net::TcpStream::connect(format!("127.0.0.1:{}", port_of(&quiet)))
            .expect("dial the quiet listener");
        let lonely_source = format!("/tcp/{}", lonely.local_addr().expect("local addr").port());

        let mut served = false;
        for _ in 0..6 {
            for _ in 0..40 {
                let _ = std::net::TcpStream::connect(&busy_target).expect("flood connect");
            }
            thread::sleep(Duration::from_millis(50));

            let batch = server.poll(Now::from_millis(0)).expect("poll");
            served = batch.iter().any(|event| {
                matches!(event, TcpEvent::Accepted { remote, .. }
                    if remote.to_string().ends_with(&lonely_source))
            });
            if served {
                break;
            }
            for event in &batch {
                if let TcpEvent::Accepted { socket, .. } = event {
                    server.abort(*socket);
                }
            }
        }

        assert!(
            served,
            "a listener bound after a flooded one was never given a turn"
        );
        drop(lonely);
    }

    #[test]
    fn an_aborted_stream_is_never_mentioned_again_but_the_peer_still_finds_out() {
        let (mut server, server_socket, mut client, client_socket) = linked();

        client.send(client_socket, b"never mind").expect("send");
        client.abort(client_socket);

        let (mut server_seen, mut client_seen) = (Vec::new(), Vec::new());
        pump_until(
            &mut server,
            &mut client,
            &mut server_seen,
            &mut client_seen,
            |server, _| {
                server.iter().any(|event| {
                    matches!(
                        event,
                        TcpEvent::RemoteWriteClosed { .. } | TcpEvent::Closed { .. }
                    )
                })
            },
        );
        for _ in 0..50 {
            client_seen.extend(client.poll(Now::from_millis(0)).expect("poll client"));
            server_seen.extend(server.poll(Now::from_millis(0)).expect("poll server"));
            thread::sleep(Duration::from_millis(1));
        }

        assert!(
            client_seen.is_empty(),
            "an aborted handle is owed nothing further, got {client_seen:?}"
        );

        assert!(
            server_seen.iter().any(|event| matches!(
                event,
                TcpEvent::RemoteWriteClosed { socket } if *socket == server_socket
            )),
            "the peer must observe the stream ending: {server_seen:?}"
        );

        server.close_write(server_socket).expect("peer FIN");
        pump_until(
            &mut server,
            &mut client,
            &mut server_seen,
            &mut client_seen,
            |server, _| {
                server.iter().any(
                    |event| matches!(event, TcpEvent::Closed { socket, .. } if *socket == server_socket),
                )
            },
        );
        let error = server
            .send(server_socket, b"gone")
            .expect_err("a retired handle takes nothing");
        assert!(error.to_string().contains("is not open"), "got {error}");
    }

    #[test]
    fn an_abort_that_races_a_retirement_discards_it_too() {
        let (mut server, server_socket, mut client, client_socket) = linked();

        server.close_write(server_socket).expect("peer FIN");
        let (mut server_seen, mut client_seen) = (Vec::new(), Vec::new());
        pump_until(
            &mut server,
            &mut client,
            &mut server_seen,
            &mut client_seen,
            |_, client| {
                client
                    .iter()
                    .any(|event| matches!(event, TcpEvent::RemoteWriteClosed { .. }))
            },
        );
        client.close_write(client_socket).expect("client FIN");

        client.abort(client_socket);
        let after = client.poll(Now::from_millis(0)).expect("poll");
        assert!(
            after.is_empty(),
            "an aborted handle is owed nothing further, got {after:?}"
        );
    }

    #[test]
    fn addresses_must_be_a_bare_host_and_port() {
        let mut provider = StdTcpProvider::new();
        let suffixed: Multiaddr =
            "/ip4/127.0.0.1/tcp/1/p2p/QmYyQSo1c1Ym7orWxLYvCrM2EmxFTANf8wXmmE7DWjhx5N"
                .parse()
                .expect("addr");
        assert!(matches!(
            provider.connect(&suffixed),
            Err(TcpError::Address { .. })
        ));
        assert!(matches!(
            provider.listen(&suffixed),
            Err(TcpError::Address { .. })
        ));

        assert!(matches!(
            provider.connect(&"/ip4/127.0.0.1".parse().expect("addr")),
            Err(TcpError::Address { .. })
        ));
    }
}

/// A std swarm attaches its transport and, polled without ever blocking,
/// harvests readiness on every poll: TCP still connects and identifies.
#[test]
fn tcp_makes_progress_through_a_swarm_that_never_blocks() {
    use minip2p_swarm::{SwarmBuilder, SwarmEvent};

    let (listener_key, dialer_key) = (identity(3), identity(4));
    let mut listener = SwarmBuilder::new(&listener_key)
        .build(node(listener_key.clone()))
        .expect("listener swarm");
    let mut dialer = SwarmBuilder::new(&dialer_key)
        .build(node(dialer_key.clone()))
        .expect("dialer swarm");
    let bound = listener
        .core_mut()
        .listen(&"/ip4/127.0.0.1/tcp/0".parse::<Multiaddr>().expect("addr"))
        .expect("listen");
    let target = PeerAddr::new(bound, listener_key.peer_id()).expect("target");
    dialer.core_mut().dial(&target).expect("dial");

    let ready = |events: &[SwarmEvent]| {
        events
            .iter()
            .any(|event| matches!(event, SwarmEvent::PeerReady { .. }))
    };
    let (mut dialer_ready, mut listener_ready) = (false, false);
    let started = Instant::now();
    while !(dialer_ready && listener_ready) {
        assert!(started.elapsed() < PATIENCE, "never became ready");
        dialer_ready |= ready(&dialer.poll().expect("poll dialer"));
        listener_ready |= ready(&listener.poll().expect("poll listener"));
        thread::sleep(Duration::from_millis(1));
    }
}
