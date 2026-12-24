//! Two endpoints driven the way a foreign event loop does it: one outer epoll
//! set holding both descriptors, and [`host::deadline_ms`] as the timeout.

use std::net::UdpSocket;
use std::sync::mpsc;
use std::thread;
use std::time::{Duration, Instant};

use mio::unix::SourceFd;
use mio::{Events, Interest, Poll, Token};

use crate::batch::{HEADER, MIN_BATCH, NO_STREAM};
use crate::host::{self, Status};

const GIVE_UP: Duration = Duration::from_secs(20);

#[derive(Debug)]
struct Event {
    kind: u32,
    conn: u64,
    stream: u64,
    payload: Vec<u8>,
}

fn u32_at(bytes: &[u8], at: usize) -> u32 {
    u32::from_le_bytes(bytes[at..at + 4].try_into().expect("4 bytes"))
}

fn u64_at(bytes: &[u8], at: usize) -> u64 {
    u64::from_le_bytes(bytes[at..at + 8].try_into().expect("8 bytes"))
}

fn decode(mut bytes: &[u8]) -> Vec<Event> {
    let mut events = Vec::new();
    while !bytes.is_empty() {
        let end = HEADER + u32_at(bytes, 4) as usize;
        events.push(Event {
            kind: u32_at(bytes, 0),
            conn: u64_at(bytes, 8),
            stream: u64_at(bytes, 16),
            payload: bytes[HEADER..end].to_vec(),
        });
        bytes = &bytes[end..];
    }
    events
}

/// Fills a zeroed buffer through `fill`, which returns how much it wrote.
fn read_out(cap: usize, fill: impl FnOnce(&mut [u8]) -> i32) -> Result<Vec<u8>, i32> {
    let mut out = vec![0; cap];
    let count = fill(&mut out);
    let count = usize::try_from(count).map_err(|_negative| count)?;
    out.truncate(count);
    Ok(out)
}

struct Node {
    handle: u64,
}

impl Node {
    fn open() -> Self {
        let handle = host::open();
        assert_ne!(handle, 0, "open");
        Self { handle }
    }

    /// Starts a dial and returns its id.
    fn dial(&self, address: &[u8]) -> u64 {
        u64::try_from(host::connect(self.handle, address)).expect("dial")
    }

    /// Starts opening a stream and returns its id.
    fn open_stream(&self, conn: u64) -> u64 {
        u64::try_from(host::open_stream(self.handle, conn)).expect("open stream")
    }

    fn address(&self) -> Vec<u8> {
        read_out(256, |out| host::address(self.handle, out)).expect("address")
    }

    /// Polls until nothing is queued or due, returning every event.
    fn drain(&self, cap: usize) -> Vec<Event> {
        let mut events = Vec::new();
        loop {
            let batch = read_out(cap, |out| host::poll_batch(self.handle, out)).expect("poll");
            events.extend(decode(&batch));
            if batch.is_empty() && host::deadline_ms(self.handle) != 0 {
                return events;
            }
        }
    }

    /// Whether nothing is due, so the loop may sleep.
    fn idle(&self) -> bool {
        host::deadline_ms(self.handle) != 0
    }
}

impl Drop for Node {
    fn drop(&mut self) {
        host::close(self.handle);
    }
}

/// An outer epoll set over several nodes' descriptors.
struct Outer {
    poll: Poll,
    events: Events,
}

impl Outer {
    fn over(nodes: &[&Node]) -> Self {
        let poll = Poll::new().expect("outer poll");
        for (index, node) in nodes.iter().enumerate() {
            poll.registry()
                .register(
                    &mut SourceFd(&host::fd(node.handle)),
                    Token(index),
                    Interest::READABLE,
                )
                .expect("nest the descriptor");
        }
        Self {
            poll,
            events: Events::with_capacity(8),
        }
    }

    /// Waits for a descriptor or for the nodes' earliest deadline, and
    /// returns whether a descriptor ended the wait.
    fn wait(&mut self, nodes: &[&Node]) -> bool {
        let timeout = nodes
            .iter()
            .filter_map(|node| u64::try_from(host::deadline_ms(node.handle)).ok())
            .min()
            .map_or(GIVE_UP, Duration::from_millis);
        self.poll
            .poll(&mut self.events, Some(timeout))
            .expect("outer wait");
        !self.events.is_empty()
    }
}

/// Whether `node`'s descriptor is readable now: a fresh registration reports
/// the current level.
fn readable(node: &Node) -> bool {
    let mut outer = Outer::over(&[node]);
    outer
        .poll
        .poll(&mut outer.events, Some(Duration::ZERO))
        .expect("outer wait");
    !outer.events.is_empty()
}

/// A connected client and server with one stream opened by the client.
struct Pair {
    client: Node,
    server: Node,
    outer: Outer,
    client_stream: (u64, u64),
    server_stream: (u64, u64),
}

impl Pair {
    fn open() -> Self {
        let client = Node::open();
        let server = Node::open();
        let mut outer = Outer::over(&[&client, &server]);
        let dial = client.dial(&server.address());
        let (mut opening, mut client_stream, mut server_stream) = (None, None, None);
        let started = Instant::now();
        while client_stream.is_none() || server_stream.is_none() {
            assert!(started.elapsed() < GIVE_UP, "never connected");
            for event in client.drain(4096) {
                match event.kind {
                    1 => {}
                    8 => {
                        assert_eq!((event.stream, opening), (dial, None));
                        assert_ne!(event.conn, 0, "failed: {:?}", event.payload);
                        opening = Some((event.conn, client.open_stream(event.conn)));
                    }
                    2 => {
                        assert_eq!(event.payload, [1], "opened by this side");
                        client_stream = Some((event.conn, event.stream));
                        assert_eq!(client_stream, opening);
                    }
                    other => panic!("client got kind {other}"),
                }
            }
            for event in server.drain(4096) {
                match event.kind {
                    1 => {}
                    2 => {
                        assert_eq!(event.payload, [0], "opened by the peer");
                        server_stream = Some((event.conn, event.stream));
                    }
                    other => panic!("server got kind {other}"),
                }
            }
            if client.idle() && server.idle() {
                outer.wait(&[&client, &server]);
            }
        }
        Self {
            client_stream: client_stream.expect("client stream"),
            server_stream: server_stream.expect("server stream"),
            client,
            server,
            outer,
        }
    }
}

/// Sends what fits of `unsent` and drops it from the front.
fn push(node: &Node, (conn, stream): (u64, u64), unsent: &mut Vec<u8>) {
    while !unsent.is_empty() {
        let sent = host::send(node.handle, conn, stream, unsent);
        let sent = usize::try_from(sent).expect("send");
        if sent == 0 {
            return;
        }
        unsent.drain(..sent);
    }
}

#[test]
fn a_large_echo_crosses_two_endpoints_nested_in_one_epoll_set() {
    let mut pair = Pair::open();
    let payload: Vec<u8> = (0..6_000_000u32).map(|n| (n % 251) as u8).collect();
    let mut unsent = payload.clone();
    let mut echoing = Vec::new();
    let mut echoed = Vec::new();
    let mut backpressured = false;
    let started = Instant::now();
    while echoed.len() < payload.len() {
        assert!(
            started.elapsed() < GIVE_UP,
            "stalled at {} bytes",
            echoed.len()
        );
        push(&pair.client, pair.client_stream, &mut unsent);
        backpressured |= !unsent.is_empty();
        for event in pair.server.drain(64 * 1024) {
            if event.kind == 3 {
                let (conn, stream) = pair.server_stream;
                assert_eq!(
                    host::consumed(pair.server.handle, conn, stream, event.payload.len()),
                    0
                );
                echoing.extend(event.payload);
            }
        }
        push(&pair.server, pair.server_stream, &mut echoing);
        for event in pair.client.drain(MIN_BATCH) {
            if event.kind == 3 {
                let (conn, stream) = pair.client_stream;
                assert_eq!((event.conn, event.stream), (conn, stream));
                assert_eq!(
                    host::consumed(pair.client.handle, conn, stream, event.payload.len()),
                    0
                );
                echoed.extend(event.payload);
            }
        }
        if pair.client.idle() && pair.server.idle() {
            pair.outer.wait(&[&pair.client, &pair.server]);
        }
    }
    assert!(backpressured, "the payload must exceed the send queue");
    assert!(echoed == payload, "echo differs");
}

#[test]
fn an_idle_connection_sleeps_until_input_wakes_the_descriptor() {
    let mut pair = Pair::open();
    let started = Instant::now();
    loop {
        pair.client.drain(4096);
        pair.server.drain(4096);
        let quiet =
            |node: &Node| !readable(node) && !(0..1000).contains(&host::deadline_ms(node.handle));
        if quiet(&pair.client) && quiet(&pair.server) {
            break;
        }
        assert!(started.elapsed() < GIVE_UP, "never went idle");
        pair.outer.wait(&[&pair.client, &pair.server]);
    }

    let (conn, stream) = pair.client_stream;
    assert_eq!(host::send(pair.client.handle, conn, stream, b"ping"), 4);
    let mut woke = false;
    let received = loop {
        assert!(started.elapsed() < GIVE_UP, "never arrived");
        pair.client.drain(4096);
        woke |= Outer::over(&[&pair.server]).wait(&[&pair.server]);
        let mut events = pair.server.drain(4096);
        if let Some(event) = events.pop() {
            break event;
        }
    };
    assert!(woke, "the datagram made the descriptor readable");
    assert_eq!(
        (received.kind, received.payload.as_slice()),
        (3, &b"ping"[..])
    );
    assert!(!readable(&pair.server), "and draining cleared it");
}

/// A dial nobody answers has no input at all: only the deadline can
/// drive its retransmissions, and each sleep must be a real one.
#[test]
fn a_silent_peer_is_retried_from_the_deadline_alone() {
    let silent = UdpSocket::bind("127.0.0.1:0").expect("silent socket");
    let port = silent.local_addr().expect("address").port();
    let node = Node::open();
    let other = Node::open();
    let target = String::from_utf8(other.address()).expect("utf-8");
    let peer = target.rsplit('/').next().expect("peer id");
    let target = format!("/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/{peer}");
    node.dial(target.as_bytes());

    silent.set_nonblocking(true).expect("nonblocking");
    let received = || {
        let mut buffer = [0u8; 2048];
        core::iter::from_fn(|| silent.recv(&mut buffer).ok()).count()
    };
    assert!(node.drain(4096).is_empty());
    assert!(received() > 0, "the first flight left without a sleep");
    let mut outer = Outer::over(&[&node]);
    let started = Instant::now();
    let mut waits = 0;
    while received() == 0 {
        assert!(started.elapsed() < GIVE_UP, "never retransmitted");
        assert!(host::deadline_ms(node.handle) > 0, "asleep, with a timer");
        assert!(!outer.wait(&[&node]), "nothing arrives");
        waits += 1;
        assert!(node.drain(4096).is_empty());
    }
    assert!(waits < 50, "{waits} wakes for one retransmission is a spin");
}

#[test]
fn closing_one_side_reports_the_connection_closed_on_the_other() {
    let Pair {
        client,
        server,
        mut outer,
        client_stream: (conn, _),
        ..
    } = Pair::open();
    let server_handle = server.handle;
    drop(server);
    assert_eq!(host::fd(server_handle), Status::BadHandle.code());
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < GIVE_UP, "never closed");
        let events = client.drain(4096);
        if events
            .iter()
            .any(|event| (event.kind, event.conn, event.stream) == (4, conn, NO_STREAM))
        {
            break;
        }
        outer.wait(&[&client]);
    }
    assert_eq!(
        host::send(client.handle, conn, 0, b"late"),
        Status::Gone.code()
    );
    assert_eq!(
        host::open_stream(client.handle, conn),
        Status::Gone.code().into()
    );
}

/// Drives both ends until the server has written out a batch of `MIN_BATCH`
/// bytes holding data, and returns that batch's events.
fn first_data_batch(pair: &mut Pair) -> Vec<Event> {
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < GIVE_UP, "never arrived");
        pair.client.drain(4096);
        let batch = read_out(MIN_BATCH, |out| host::poll_batch(pair.server.handle, out));
        let events = decode(&batch.expect("poll"));
        if events.iter().any(|event| event.kind == 3) {
            return events;
        }
        if events.is_empty() && pair.client.idle() && pair.server.idle() {
            pair.outer.wait(&[&pair.client, &pair.server]);
        }
    }
}

/// The endpoint hands over whole chunks, so it counts a split chunk's tail as
/// delivered while the caller has seen only the head.
#[test]
fn credit_is_only_taken_for_bytes_a_batch_has_returned() {
    const TAIL: usize = 100;
    let mut pair = Pair::open();
    let refused = Status::Refused.code();
    let (conn, stream) = pair.client_stream;
    let head = MIN_BATCH - HEADER;
    let payload = vec![7u8; head + TAIL];
    let sent = host::send(pair.client.handle, conn, stream, &payload);
    assert_eq!(usize::try_from(sent), Ok(payload.len()));

    let events = first_data_batch(&mut pair);
    let (conn, stream) = pair.server_stream;
    let server = pair.server.handle;
    let consumed = |bytes| host::consumed(server, conn, stream, bytes);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].payload.len(), head, "the tail is still queued");
    assert_eq!(consumed(head + 1), refused, "one byte into the tail");
    assert_eq!(consumed(head), 0, "the refusal took nothing");
    assert_eq!(consumed(1), refused, "all that is left is queued");

    let tail = first_data_batch(&mut pair);
    assert_eq!(tail[0].payload.len(), TAIL);
    assert_eq!(consumed(TAIL + 1), refused);
    assert_eq!(consumed(TAIL - 1), 0);
    assert_eq!(consumed(1), 0);
    assert_eq!(consumed(1), refused, "open, and nothing owed");
    assert_eq!(consumed(0), 0);
}

#[test]
fn a_closed_connection_takes_credit_until_its_streams_settle() {
    let mut pair = Pair::open();
    let (conn, stream) = pair.client_stream;
    assert_eq!(host::send(pair.client.handle, conn, stream, b"ping"), 4);
    assert_eq!(first_data_batch(&mut pair)[0].payload, b"ping");

    let Pair {
        client,
        server,
        server_stream: (conn, stream),
        ..
    } = pair;
    drop(client);
    let mut outer = Outer::over(&[&server]);
    let started = Instant::now();
    while !server
        .drain(4096)
        .iter()
        .any(|event| (event.kind, event.conn, event.stream) == (4, conn, NO_STREAM))
    {
        assert!(started.elapsed() < GIVE_UP, "never closed");
        outer.wait(&[&server]);
    }
    let consumed = |stream, bytes| host::consumed(server.handle, conn, stream, bytes);
    assert_eq!(consumed(stream, 5), Status::Refused.code());
    assert_eq!(consumed(stream + 4, 5), 0, "never existed");
    assert_eq!(consumed(stream, 4), 0);
    assert_eq!(consumed(stream, 5), 0, "settled");
}

/// The close must not wait behind the data a closed sender still holds, or
/// the peer learns of it only from its 30 s idle timeout.
#[test]
fn closing_mid_transfer_is_reported_long_before_the_idle_timeout() {
    let Pair {
        client,
        server,
        client_stream,
        server_stream: (conn, _),
        ..
    } = Pair::open();
    let chunk = vec![7u8; host::MAX_SEND];
    while host::send(client.handle, client_stream.0, client_stream.1, &chunk) > 0 {}
    client.drain(4096);
    drop(client);

    let closed = Instant::now();
    let mut outer = Outer::over(&[&server]);
    loop {
        assert!(closed.elapsed() < Duration::from_secs(10), "never closed");
        let events = server.drain(256 * 1024);
        if events
            .iter()
            .any(|event| (event.kind, event.conn, event.stream) == (4, conn, NO_STREAM))
        {
            break;
        }
        outer.wait(&[&server]);
    }
}

#[test]
fn every_dial_settles_once_under_its_own_id() {
    let mut pair = Pair::open();
    let (conn, _) = pair.client_stream;
    let address = pair.server.address();
    let text = String::from_utf8(address.clone()).expect("utf-8");
    let peer = Node::open().address();
    let peer = String::from_utf8(peer).expect("utf-8");
    let peer = peer.rsplit('/').next().expect("peer id");
    let port = text.split('/').nth(4).expect("port");
    let wrong = format!("/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/{peer}");

    let redial = pair.client.dial(&address);
    let failing = pair.client.dial(wrong.as_bytes());
    assert_ne!(redial, failing);
    let mut settled = Vec::new();
    let started = Instant::now();
    while settled.len() < 2 {
        assert!(started.elapsed() < GIVE_UP, "never settled: {settled:?}");
        pair.server.drain(4096);
        for event in pair.client.drain(4096) {
            assert_ne!(event.kind, 1, "no new connection to announce");
            if event.kind == 8 {
                settled.push((event.stream, event.conn, event.payload.is_empty()));
            }
        }
        if pair.client.idle() && pair.server.idle() {
            pair.outer.wait(&[&pair.client, &pair.server]);
        }
    }
    settled.sort_unstable();
    assert_eq!(settled, [(redial, conn, true), (failing, 0, false)]);
}

#[test]
fn simultaneous_opens_match_their_returned_ids() {
    let mut pair = Pair::open();
    let (client_conn, _) = pair.client_stream;
    let (server_conn, _) = pair.server_stream;
    let ours = [(); 3].map(|()| pair.client.open_stream(client_conn));
    let theirs = pair.server.open_stream(server_conn);
    let (mut local, mut remote) = (Vec::new(), Vec::new());
    let started = Instant::now();
    while local.len() < ours.len() || remote.is_empty() {
        assert!(started.elapsed() < GIVE_UP, "never opened");
        pair.server.drain(4096);
        for event in pair.client.drain(4096) {
            assert_eq!((event.kind, event.conn), (2, client_conn));
            match event.payload.as_slice() {
                [1] => local.push(event.stream),
                [0] => remote.push(event.stream),
                other => panic!("side {other:?}"),
            }
        }
        if pair.client.idle() && pair.server.idle() {
            pair.outer.wait(&[&pair.client, &pair.server]);
        }
    }
    local.sort_unstable();
    assert_eq!(local, ours);
    assert_eq!(remote, [theirs]);
}

/// Closing never waits for a running call, which keeps the endpoint alive
/// until it returns.
#[test]
fn closing_during_a_call_returns_at_once_and_the_call_frees_the_endpoint() {
    let node = Node::open();
    let handle = node.handle;
    let address = String::from_utf8(node.address()).expect("utf-8");
    let port = address.split('/').nth(4).expect("port").to_owned();
    let rebind = || UdpSocket::bind(format!("127.0.0.1:{port}"));
    let (entered, wait_entered) = mpsc::channel();
    let (release, wait_release) = mpsc::channel::<()>();
    let call = thread::spawn(move || {
        host::run_inside(handle, || {
            entered.send(()).expect("test waits");
            wait_release.recv_timeout(GIVE_UP).expect("released");
        })
    });
    wait_entered.recv_timeout(GIVE_UP).expect("call running");
    assert_eq!(host::close(handle), 0, "while the call still runs");
    assert_eq!(host::fd(handle), Status::BadHandle.code());
    assert!(rebind().is_err(), "the call still holds the socket");
    release.send(()).expect("call waits");
    assert_eq!(call.join().expect("call"), 0, "finished normally");
    rebind().expect("the call's end closed the socket");
}

#[test]
fn bad_calls_are_errors_and_a_panic_disables_only_its_handle() {
    let bad = Status::BadHandle.code();
    for handle in [0, u64::MAX] {
        assert_eq!(host::fd(handle), bad);
        assert_eq!(host::deadline_ms(handle), -2);
        assert_eq!(host::poll_batch(handle, &mut [0u8; MIN_BATCH]), bad);
        assert_eq!(host::close(handle), bad);
    }

    let node = Node::open();
    let invalid = Status::InvalidArgument.code();
    assert_eq!(host::connect(node.handle, b"\xff"), invalid.into());
    assert_eq!(
        host::connect(node.handle, b"/ip4/127.0.0.1"),
        invalid.into()
    );
    assert_eq!(
        host::open_stream(node.handle, 1),
        Status::Gone.code().into()
    );
    assert_eq!(host::send(node.handle, 1, 0, b""), 0);
    let small = Status::BufferTooSmall.code();
    assert_eq!(host::address(node.handle, &mut [0u8; 4]), small);
    assert_eq!(
        host::poll_batch(node.handle, &mut [0u8; MIN_BATCH - 1]),
        small
    );

    let healthy = Node::open();
    let panicked = Status::Panicked.code();
    let panic = || std::panic::resume_unwind(Box::new("test"));
    assert_eq!(host::run_inside(node.handle, panic), panicked);
    assert_eq!(host::fd(node.handle), panicked, "poisoned");
    assert_eq!(host::deadline_ms(node.handle), -2);
    assert!(host::fd(healthy.handle) >= 0);
    assert_eq!(host::close(node.handle), 0);
    assert_eq!(host::close(node.handle), bad, "handles are never reused");
}
