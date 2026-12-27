//! Relayed connections, hole punching and reachability, against a relay and
//! an AutoNAT server that are Rust endpoints on their own threads.

use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};

use minip2p::{
    CircuitLimits, ConnectId, ConnectionId, Endpoint, EndpointEvent, EndpointWaitOutcome,
    Multiaddr, NatError, NatEvent, Path, PeerId, ReachabilityState, RelayStage, UpgradeStop,
};

use super::configured::Config;
use super::*;
use crate::batch::{Kind, Queue, Writer};
use crate::control::{DIAL_FAILED, DIAL_OUTCOME, PEER_READY, PROTOCOL as PROTOCOL_KEY};
use crate::nat::*;
use crate::portable::{ADDRESS, SET_CLOCK};
use crate::transport::LISTEN;
use crate::wire::{Encoder, Reader};

const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const NEVER: [u8; 1] = [0];
const ALWAYS: [u8; 1] = [2];

/// A Rust endpoint driven on its own thread until dropped.
struct Background {
    address: String,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

impl Background {
    fn run(
        mut endpoint: Endpoint,
        mut handle: impl FnMut(&mut Endpoint, EndpointEvent) + Send + 'static,
    ) -> Self {
        let address = endpoint.listen().expect("listens").to_string();
        let stop = Arc::new(AtomicBool::new(false));
        let stopped = Arc::clone(&stop);
        let thread = thread::spawn(move || {
            while !stopped.load(Ordering::Relaxed) {
                let next = endpoint.wait(Duration::from_millis(10));
                if let EndpointWaitOutcome::Event(event) = next.expect("drive") {
                    handle(&mut endpoint, event);
                }
            }
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }

    fn relay(listen: &str) -> Self {
        let builder = Endpoint::builder().relay_server();
        let builder = builder.listen_on(listen).expect("listen address");
        Self::run(builder.bind().expect("bind"), |_, _| {})
    }

    fn id(&self) -> String {
        let (_, id) = self.address.rsplit_once('/').expect("peer id");
        id.to_owned()
    }
}

impl Drop for Background {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(thread) = self.thread.take() {
            thread.join().expect("the background endpoint works");
        }
    }
}

fn client(listen: &str, relay: &Background, policy: [u8; 1]) -> Config {
    Config::default()
        .with(LISTEN, listen)
        .with(PROTOCOL_KEY, PROTOCOL)
        .with(RELAY, &relay.address)
        .with(RESERVATION_POLICY, policy)
}

fn text(value: &str) -> Vec<u8> {
    let mut out = Encoder::default();
    out.str(value);
    out.into_vec()
}

/// A `path` field.
fn relayed_by(relay: &str) -> Vec<u8> {
    [&[2], text(relay).as_slice()].concat()
}

const DIRECT: &[u8] = &[0];
const PUNCHED: &[u8] = &[1];

impl Node {
    fn query(&self, op: u32, input: &[u8]) -> Vec<u8> {
        self.call(op, input, 1024)
            .unwrap_or_else(|code| panic!("{op:#x}: {code} {}", self.last_error()))
    }

    fn connect_peer(&self, peer: &str) -> u64 {
        u64_at(&self.query(CONNECT_PEER, &text(peer)), 0)
    }

    fn path_of(&self, conn: u64) -> Result<Vec<u8>, i64> {
        self.call(CONNECTION_PATH, &conn.to_le_bytes(), 1024)
    }
}

/// Drives `nodes`, handing over each event with its node's index, until
/// `handle` says that it has seen enough.
fn drive(nodes: &[&Node], what: &str, mut handle: impl FnMut(usize, Event) -> bool) {
    let mut outer = Outer::over(nodes);
    let started = Instant::now();
    let mut seen = Vec::new();
    loop {
        assert!(started.elapsed() < GIVE_UP, "{what} never came: {seen:#?}");
        let mut worked = false;
        for (index, node) in nodes.iter().enumerate() {
            for event in node.drain(64 * 1024) {
                worked = true;
                seen.push(format!("{index}: {event:?}"));
                if handle(index, event) {
                    return;
                }
            }
        }
        if !worked && nodes.iter().all(|node| node.idle()) {
            outer.wait(nodes);
        }
    }
}

fn reserve(node: &Node, relay: &Background) {
    drive(&[node], "the reservation", |_, event| {
        event.kind == RELAY_RESERVED.0 && event.payload.starts_with(&text(&relay.id()))
    });
}

/// Sends `hello` from `nodes[0]` over a new stream on `conn`, and waits for
/// `nodes[1]` to have echoed it.
fn echo(nodes: &[&Node; 2], conn: u64) {
    let stream = nodes[0].open_stream(conn);
    let mut received = Vec::new();
    drive(nodes, "the echo", |index, event| {
        let node = nodes[index];
        match event.kind {
            2 if index == 0 => {
                assert_eq!((event.conn, event.stream), (conn, stream));
                assert_eq!(host::send(node.handle, conn, stream, b"hello"), 5);
            }
            3 => {
                node.consume(&event);
                if index == 0 {
                    received.extend(event.payload);
                } else {
                    let len = event.payload.len();
                    let sent = host::send(node.handle, event.conn, event.stream, &event.payload);
                    assert_eq!(usize::try_from(sent), Ok(len));
                }
            }
            _ => {}
        }
        received == b"hello"
    });
}

/// `dial` starts the dial, given the holder's id.
fn relayed_echo_over(listen: &str, dial: impl Fn(&Node, &str) -> u64) {
    let relay = Background::relay(listen);
    let forced = |policy| client(listen, &relay, policy).with(FORCE_RELAY, [1]);
    let holder = forced(ALWAYS).open().expect("open");
    assert_eq!(holder.query(ACTIVE_RESERVATION, &[]), [0]);
    reserve(&holder, &relay);
    let held = holder.query(ACTIVE_RESERVATION, &[]);
    let mut fields = Reader::new(&held);
    assert_eq!(fields.bool(), Ok(true));
    assert_eq!(fields.str(), Ok(relay.id().as_str()));
    assert_eq!(fields.bool(), Ok(true), "a real relay says when it expires");
    assert!(fields.u64().is_ok_and(|expires| expires > 0));
    assert!(fields.u64().is_ok_and(|renew_at| renew_at > 0));
    assert_eq!(fields.end(), Ok(()));

    let dialer = forced(NEVER).open().expect("open");
    let holder_id = holder.own_id();
    assert_eq!(dialer.query(PEER_PATH, &text(&holder_id)), [0]);
    let short = dialer.call(CONNECT_PEER, &text(&holder_id), 7);
    assert_eq!(short, Err(Status::BufferTooSmall.code().into()));
    let extra = [text(&holder_id).as_slice(), &[0]].concat();
    let extra = dialer.call(CONNECT_PEER, &extra, 8);
    assert_eq!(extra, Err(Status::InvalidArgument.code().into()));
    let id = dial(&dialer, &holder_id);

    let relayed = relayed_by(&relay.id());
    let (mut settled, mut inbound) = (None, None);
    let (mut started, mut usable) = (false, false);
    drive(&[&dialer, &holder], "the circuit", |index, event| {
        match (index, Kind(event.kind)) {
            (0, Kind(8)) => {
                assert_eq!(event.stream, id, "the refused calls dialed nothing");
                assert_ne!(event.conn, 0, "{:?}", event.payload);
                settled = Some(event.conn);
            }
            (0, RELAY_STARTED) => {
                let expected = [&id.to_le_bytes(), text(&relay.address).as_slice()].concat();
                assert_eq!(event.payload, expected);
                started = true;
            }
            (0, PATH_ESTABLISHED) => {
                let peer = text(&holder_id);
                let expected = [id.to_le_bytes().as_slice(), &peer, &relayed].concat();
                assert_eq!(event.payload, expected);
                assert_eq!(event.conn, 0, "about a dial");
                usable = true;
            }
            (1, INBOUND_PATH_ESTABLISHED) => {
                let expected = [text(&dialer.own_id()), relayed.clone()].concat();
                assert_eq!(event.payload, expected);
                inbound = Some(event.conn);
            }
            _ => {}
        }
        started && usable && settled.is_some() && inbound.is_some()
    });
    let (conn, inbound) = (settled.expect("settled"), inbound.expect("inbound"));
    assert_eq!(dialer.path_of(conn), Ok(relayed.clone()));
    assert_eq!(holder.path_of(inbound), Ok(relayed.clone()));
    let of_peer = dialer.query(PEER_PATH, &text(&holder_id));
    assert_eq!(of_peer, [&[1], relayed.as_slice()].concat());
    assert_eq!(dialer.peer_id(conn), Ok(holder_id));
    echo(&[&dialer, &holder], conn);

    holder.query(RESUME, &[]);
    reserve(&holder, &relay);

    let relay_id = relay.id();
    drop(relay);
    let (mut lost, mut closed) = (false, false);
    drive(&[&holder], "the relay's end", |_, event| {
        lost |= event.kind == RELAY_RESERVATION_LOST.0 && event.payload == text(&relay_id);
        closed |= event.kind == 4 && event.conn == inbound && event.stream == NO_STREAM;
        lost && closed
    });
    assert_eq!(holder.query(ACTIVE_RESERVATION, &[]), [0]);
    assert_eq!(holder.path_of(inbound), Err(Status::Gone.code().into()));
}

#[test]
fn a_peer_behind_a_quic_relay_is_reached_by_its_id_alone() {
    relayed_echo_over(LOOPBACK, Node::connect_peer);
}

#[test]
fn a_peer_behind_a_tcp_relay_is_reached_despite_a_dead_address() {
    relayed_echo_over(TCP, |dialer, peer| {
        dialer.dial(format!("/ip4/127.0.0.1/tcp/1/p2p/{peer}").as_bytes())
    });
}

/// The dialer closes the circuit once it has punched. A holder that learns of
/// that first sees one connection end and another begin, without the event of
/// an upgrade. Only the dialer's path is a punched one.
#[test]
fn a_punched_connection_replaces_the_relayed_one() {
    let relay = Background::relay(LOOPBACK);
    let open = |policy| {
        client(LOOPBACK, &relay, policy)
            .with(ALLOW_PRIVATE_PUNCH_TARGETS, [1])
            .open()
            .expect("open")
    };
    let (dialer, holder) = (open(NEVER), open(ALWAYS));
    reserve(&holder, &relay);
    let (dialer_id, holder_id) = (dialer.own_id(), holder.own_id());
    let id = dialer.connect_peer(&holder_id);

    let relayed = relayed_by(&relay.id());
    let mut conns: [Vec<u64>; 2] = Default::default();
    let mut ended: [Vec<u64>; 2] = Default::default();
    let mut upgrades: [Option<Vec<u8>>; 2] = Default::default();
    let mut settled = None;
    let nodes = [&dialer, &holder];
    let peers = [holder_id.as_str(), dialer_id.as_str()];
    drive(&nodes, "the upgrade", |index, event| {
        match Kind(event.kind) {
            Kind(1) if nodes[index].peer_id(event.conn).as_deref() == Ok(peers[index]) => {
                conns[index].push(event.conn);
            }
            Kind(4) if event.stream == NO_STREAM => ended[index].push(event.conn),
            Kind(8) => {
                assert_eq!(event.stream, id);
                settled = Some(event.conn);
            }
            PATH_UPGRADED | INBOUND_DIRECT_UPGRADE => {
                assert_eq!(event.conn, 0, "about two connections");
                upgrades[index] = Some(event.payload);
            }
            _ => {}
        }
        settled.is_some() && upgrades[0].is_some() && conns.iter().all(|conns| conns.len() == 2)
    });
    let between = |conns: &[u64]| {
        assert_eq!(conns.len(), 2, "{conns:?}");
        [conns[0].to_le_bytes(), conns[1].to_le_bytes()].concat()
    };
    let mut expected = Encoder::default();
    expected.u64(id).str(&holder_id).raw(&relayed).raw(PUNCHED);
    expected.raw(&between(&conns[0]));
    assert_eq!(upgrades[0], Some(expected.into_vec()));
    let expected = [text(&dialer_id), between(&conns[1])].concat();
    if let Some(upgrade) = &upgrades[1] {
        assert_eq!(upgrade, &expected);
    }
    for (index, node) in nodes.iter().enumerate() {
        let (old, new) = (conns[index][0], conns[index][1]);
        assert!(ended[index].contains(&old));
        assert_eq!(node.path_of(old), Err(Status::Gone.code().into()));
        let now = node.path_of(new).expect("connected");
        assert!(now == PUNCHED || (index == 1 && now == DIRECT), "{now:?}");
    }
    assert_eq!(settled, Some(conns[0][1]), "the dial waited for the better");
    echo(&nodes, conns[0][1]);
}

/// An AutoNAT server that can never dial back.
fn unreachable_verdict() -> Background {
    /// Its length, `DIAL_RESPONSE`, and the response: `E_DIAL_ERROR`.
    const ANSWER: [u8; 7] = [6, 0x08, 1, 0x1a, 2, 0x08, 100];
    let builder = Endpoint::builder()
        .protocol("/libp2p/autonat/1.0.0")
        .listen_on(LOOPBACK)
        .expect("listen address");
    Background::run(builder.bind().expect("bind"), |endpoint, event| {
        if let EndpointEvent::StreamData { stream, .. } = event {
            endpoint
                .send_stream(stream, ANSWER.to_vec())
                .expect("answer");
        }
    })
}

#[test]
fn a_private_verdict_makes_the_endpoint_reserve() {
    let (relay, server) = (Background::relay(LOOPBACK), unreachable_verdict());
    let node = client(LOOPBACK, &relay, [1])
        .with(AUTONAT_SERVER, &server.address)
        .with(CONFIDENCE_THRESHOLD, [1])
        .with(CONFIDENCE_WINDOW, [1])
        .open()
        .expect("open");
    assert_eq!(node.query(REACHABILITY, &[]), [0]);
    let (mut verdict, mut reserved) = (None, false);
    drive(&[&node], "the verdict", |_, event| {
        match Kind(event.kind) {
            REACHABILITY_CHANGED => verdict = Some(event.payload),
            RELAY_RESERVED => reserved = true,
            _ => {}
        }
        verdict.is_some() && reserved
    });
    assert_eq!(verdict, Some(vec![0, 2, 0, 0, 0, 0]));
    assert_eq!(node.query(REACHABILITY, &[]), [2]);
}

#[test]
fn a_direct_connection_has_a_direct_path_and_an_unknown_one_none() {
    let relay = Background::relay(LOOPBACK);
    let node = client(LOOPBACK, &relay, NEVER).open().expect("open");
    node.dial(relay.address.as_bytes());
    let mut conn = 0;
    drive(&[&node], "the connection", |_, event| {
        conn = event.conn;
        event.kind == PEER_READY.0
    });
    assert_eq!(node.path_of(conn), Ok(DIRECT.to_vec()));
    let gone = Err(Status::Gone.code().into());
    assert_eq!(node.path_of(conn + 1), gone);
    let refused = Err(Status::InvalidArgument.code().into());
    for op in [REACHABILITY, ACTIVE_RESERVATION, RESUME] {
        assert_eq!(node.call(op, &[0], 64), refused, "{op:#x}");
    }
    for op in [PEER_PATH, CONNECT_PEER] {
        assert_eq!(node.call(op, &text("nobody"), 64), refused, "{op:#x}");
    }
}

/// Every setting with a value of its type that works beside the others.
fn every_setting() -> Vec<(u16, Vec<u8>)> {
    let limits = CircuitLimits::default().yamux;
    let wide = |value: u64| value.to_le_bytes().to_vec();
    let size = |value: usize| wide(u64::try_from(value).expect("small"));
    let mut settings = vec![
        (FORCE_RELAY, vec![0]),
        (DCUTR, vec![1]),
        (RESERVATION_POLICY, NEVER.to_vec()),
        (ALLOW_PRIVATE_PUNCH_TARGETS, vec![0]),
        (CONFIDENCE_THRESHOLD, vec![3]),
        (CONFIDENCE_WINDOW, vec![5]),
        (
            CIRCUIT_RECEIVE_WINDOW,
            limits.receive_window.to_le_bytes().to_vec(),
        ),
        (
            CIRCUIT_MAX_FRAME_LEN,
            limits.max_frame_len.to_le_bytes().to_vec(),
        ),
        (CIRCUIT_MAX_STREAMS, size(limits.max_streams)),
        (CIRCUIT_MAX_BUFFERED_SEND, size(limits.max_buffered_send)),
        (
            CIRCUIT_MAX_TOTAL_BUFFERED_SEND,
            size(limits.max_total_buffered_send),
        ),
        (
            CIRCUIT_CONTROL_STREAM_RESERVE,
            size(limits.control_stream_reserve),
        ),
        (
            CIRCUIT_MAX_PENDING_CONTROL,
            size(limits.max_pending_control),
        ),
        (CIRCUIT_PQ_KEX, vec![0]),
        (CIRCUIT_PQ_AUTH, vec![0]),
    ];
    settings.extend((RELAY_STAGGER_MS..=MAX_CIRCUITS).map(|key| (key, wide(1_000))));
    settings
}

#[test]
fn every_setting_is_taken_once_and_whole() {
    let relay = Background::relay(LOOPBACK);
    let base = || {
        Config::default()
            .with(LISTEN, LOOPBACK)
            .with(RELAY, &relay.address)
            .with(RELAY, &relay.address)
            .with(AUTONAT_SERVER, &relay.address)
    };
    let refused = |config: Config, key: u16, why: &str| {
        let (status, message) = config.open().map(|_node| ()).expect_err("refused");
        assert_eq!(status, Status::InvalidArgument.code().into());
        assert_eq!(message, format!("setting {key:#06x}: {why}"));
    };
    let settings = every_setting();
    assert_eq!(settings.len(), 31, "22 of NatConfig, 9 of CircuitLimits");
    let all = |mut config: Config| {
        for (key, value) in &settings {
            config = config.with(*key, value);
        }
        config
    };
    drop(all(base()).open().expect("open"));
    for (key, value) in &settings {
        refused(all(base()).with(*key, value), *key, "given twice");
        let short = &value[1..];
        refused(base().with(*key, short), *key, "malformed input");
        let long = [value.as_slice(), &[0]].concat();
        refused(base().with(*key, long), *key, "malformed input");
    }
    for key in [RESERVATION_POLICY, CIRCUIT_PQ_KEX, CIRCUIT_PQ_AUTH] {
        refused(base().with(key, [3]), key, "not one of the choices");
    }
    let huge = u64::MAX.to_le_bytes();
    refused(base().with(RELAY_TIMEOUT_MS, huge), 0x0312, "too long");
    let why = "longer than a UDP datagram";
    refused(base().with(BLAST_PAYLOAD_LEN, huge), 0x0318, why);
    refused(base().with(0x0309, [0]), 0x0309, "unknown setting");
    refused(base().with(0x0329, [0]), 0x0329, "unknown setting");
}

#[test]
fn settings_reach_the_endpoint_which_says_what_can_not_work() {
    let relay = Background::relay(LOOPBACK);
    let says = |config: Config, why: &str| {
        let (status, message) = config.open().map(|_node| ()).expect_err("refused");
        assert_eq!(status, Status::InvalidArgument.code().into(), "{message}");
        assert!(message.contains(why), "{message:?} has no {why:?}");
    };
    let base = || Config::default().with(LISTEN, LOOPBACK);
    says(base().with(FORCE_RELAY, [1]), "force_relay requires");
    says(base().with(DCUTR, [1]), "at least one relay or AutoNAT");
    let server = || base().with(AUTONAT_SERVER, &relay.address);
    drop(server().open().expect("servers alone reserve nothing"));
    says(server().with(DCUTR, [1]), "reservation policy requires");
    let tiny = 1u32.to_le_bytes();
    says(base().with(CIRCUIT_RECEIVE_WINDOW, tiny), "CircuitLimits");
    says(base().with(CIRCUIT_PQ_KEX, [2]), "CircuitLimits::pq_kex");
    let no_id = base().with(RELAY, "/ip4/127.0.0.1/udp/1/quic-v1");
    says(no_id, "setting 0x0301: ");
}

#[test]
fn a_portable_endpoint_gives_up_on_a_silent_relay_by_its_own_clock() {
    let relay_id = Node::open_with(9, LOOPBACK).own_id();
    let relay = format!("/ip4/10.0.0.9/tcp/4001/p2p/{relay_id}");
    let peer = Node::open_with(8, LOOPBACK).own_id();
    let base = || {
        Config::default()
            .with(ADDRESS, "10.0.0.1/24")
            .with(LISTEN, "/ip4/10.0.0.1/tcp/4001")
            .with(RELAY, &relay)
            .with(RESERVATION_POLICY, NEVER)
    };
    let (_, message) = base().open().map(|_node| ()).expect_err("no hole punching");
    assert!(message.contains("DCUtR"), "{message}");
    let node = base()
        .with(DCUTR, [0])
        .with(RELAY_TIMEOUT_MS, 50u64.to_le_bytes())
        .open()
        .expect("open");
    let id = node.connect_peer(&peer);
    let mut kinds = Vec::new();
    for now in 0..1_000u64 {
        node.query(SET_CLOCK, &now.to_le_bytes());
        for event in node.drain(4096) {
            if Kind(event.kind) == RELAY_FAILED {
                assert!(now >= 50, "too early: {now}");
                let mut fields = Reader::new(&event.payload);
                assert_eq!(fields.u64(), Ok(id));
                assert_eq!(fields.str(), Ok(relay.as_str()));
                assert_eq!((fields.u8(), fields.u8()), (Ok(1), Ok(0)), "dialing");
                assert_eq!(fields.bool(), Ok(true));
                assert_eq!(fields.str(), Ok(relay_id.as_str()));
                assert_eq!((fields.u64(), fields.u64()), (Ok(now), Ok(50)));
                assert_eq!(fields.end(), Ok(()));
            }
            if Kind(event.kind) == DIAL_OUTCOME {
                let mut fields = Reader::new(&event.payload);
                assert_eq!((event.conn, fields.u64()), (0, Ok(id)));
                assert_eq!(fields.str(), Ok(peer.as_str()));
                assert_eq!(fields.u8(), Ok(2), "every route failed");
            }
            if Kind(event.kind) == DIAL_FAILED {
                let mut fields = Reader::new(&event.payload);
                fields.u64().expect("the relay's connection");
                assert_eq!(fields.str(), Ok(relay.as_str()));
            }
            assert!(event.kind != 8 || (event.conn, event.stream) == (0, id));
            kinds.push(event.kind);
        }
        if kinds.contains(&8) {
            break;
        }
    }
    let relay_gave_up = [RELAY_STARTED.0, RELAY_FAILED.0];
    let settled = [DIAL_OUTCOME.0, 8, DIAL_FAILED.0];
    assert_eq!(kinds, [&relay_gave_up[..], &settled[..]].concat());
    assert_eq!(node.query(PEER_PATH, &text(&peer)), [0]);
    assert_eq!(node.query(REACHABILITY, &[]), [0]);
    assert_eq!(node.query(RESUME, &[]), []);
}

/// The payload each event is reported with, all in one string of fields.
#[test]
fn every_event_reports_all_that_it_has() {
    let peer: PeerId = Node::open().own_id().parse().expect("peer id");
    let name = peer.to_string();
    let address: Multiaddr = "/ip4/192.0.2.1/udp/1/quic-v1".parse().expect("address");
    let relay = minip2p::PeerAddr::new(address.clone(), peer).expect("relay");
    let relay_text = relay.to_string();
    let connect_id = ConnectId::from_u64(7);
    let (old, new) = (ConnectionId::new(1 << 63), ConnectionId::new(9));
    let relayed = Path::Relayed { relay: peer };
    let failed = |error| NatEvent::RelayFailed {
        connect_id,
        relay: relay.clone(),
        error,
    };
    let fell_back = |reason| NatEvent::FellBackToRelay {
        connect_id,
        peer,
        reason,
    };
    let fields = |write: &dyn Fn(&mut Encoder)| {
        let mut out = Encoder::default();
        write(&mut out);
        out.into_vec()
    };
    let of_failed = |rest: &[u8]| {
        fields(&|out| {
            out.u64(7).str(&relay_text).raw(rest);
        })
    };
    let of_fallback = |rest: &[u8]| {
        fields(&|out| {
            out.u64(7).str(&name).raw(rest);
        })
    };
    let why = |tag: u8| [&[tag], text("why").as_slice()].concat();
    let timeout = |stage| NatError::Timeout {
        stage,
        relay: None,
        elapsed_ms: 3,
        budget_ms: 4,
    };
    let of_timeout = |stage: u8| {
        of_failed(&fields(&|out| {
            out.u8(1).u8(stage).bool(false).u64(3).u64(4);
        }))
    };
    let cases = [
        (
            NatEvent::ReachabilityChanged {
                old: ReachabilityState::Private,
                new: ReachabilityState::Public,
                confirmed_addrs: vec![address.clone()],
            },
            (REACHABILITY_CHANGED, 0),
            fields(&|out| {
                out.u8(2).u8(1).u32(1).str(&address.to_string());
            }),
        ),
        (
            NatEvent::PublicAddressesChanged {
                addrs: vec![address.clone(); 2],
            },
            (PUBLIC_ADDRESSES_CHANGED, 0),
            fields(&|out| {
                let address = address.to_string();
                out.u32(2).str(&address).str(&address);
            }),
        ),
        (
            NatEvent::RelayReserved {
                relay: peer,
                expires_unix_secs: None,
                renew_at_mono_ms: 5,
            },
            (RELAY_RESERVED, 0),
            fields(&|out| {
                out.str(&name).bool(false).u64(5);
            }),
        ),
        (
            NatEvent::RelayReservationLost { relay: peer },
            (RELAY_RESERVATION_LOST, 0),
            text(&name),
        ),
        (
            NatEvent::RelayStarted {
                connect_id,
                relay: relay.clone(),
            },
            (RELAY_STARTED, 0),
            of_failed(&[]),
        ),
        (
            failed(NatError::NoPathAvailable),
            (RELAY_FAILED, 0),
            of_failed(&[0]),
        ),
        (
            failed(timeout(RelayStage::RelayDial)),
            (RELAY_FAILED, 0),
            of_timeout(0),
        ),
        (
            failed(timeout(RelayStage::HopNegotiation)),
            (RELAY_FAILED, 0),
            of_timeout(1),
        ),
        (
            failed(timeout(RelayStage::HopStatus)),
            (RELAY_FAILED, 0),
            of_timeout(2),
        ),
        (
            failed(timeout(RelayStage::CircuitHandshake)),
            (RELAY_FAILED, 0),
            of_timeout(3),
        ),
        (
            failed(NatError::DialFailed("why".into())),
            (RELAY_FAILED, 0),
            of_failed(&why(2)),
        ),
        (
            failed(NatError::Protocol("why".into())),
            (RELAY_FAILED, 0),
            of_failed(&why(3)),
        ),
        (
            failed(NatError::RelayRefused("why".into())),
            (RELAY_FAILED, 0),
            of_failed(&why(4)),
        ),
        (
            failed(NatError::ResourceExhausted { resource: "why" }),
            (RELAY_FAILED, 0),
            of_failed(&why(5)),
        ),
        (
            NatEvent::PathEstablished {
                connect_id,
                peer,
                path: Path::Direct,
            },
            (PATH_ESTABLISHED, 0),
            of_fallback(DIRECT),
        ),
        (
            NatEvent::InboundPathEstablished {
                peer,
                path: relayed,
                conn_id: old,
            },
            (INBOUND_PATH_ESTABLISHED, old.as_u64()),
            [text(&name), relayed_by(&name)].concat(),
        ),
        (
            NatEvent::PathUpgraded {
                connect_id,
                peer,
                from: relayed,
                to: Path::Punched,
                old_conn_id: old,
                new_conn_id: new,
            },
            (PATH_UPGRADED, 0),
            of_fallback(&fields(&|out| {
                out.raw(&relayed_by(&name)).u8(1).u64(1 << 63).u64(9);
            })),
        ),
        (
            NatEvent::HolePunchFailed {
                connect_id,
                attempt: 2,
                reason: "why".into(),
            },
            (HOLE_PUNCH_FAILED, 0),
            fields(&|out| {
                out.u64(7).u32(2).str("why");
            }),
        ),
        (
            fell_back(UpgradeStop::StartTimeout { budget_ms: 6 }),
            (FELL_BACK_TO_RELAY, 0),
            of_fallback(&fields(&|out| {
                out.u8(0).u64(6);
            })),
        ),
        (
            fell_back(UpgradeStop::Unsupported),
            (FELL_BACK_TO_RELAY, 0),
            of_fallback(&[1]),
        ),
        (
            fell_back(UpgradeStop::ExchangeTimeout {
                round: 2,
                budget_ms: 6,
            }),
            (FELL_BACK_TO_RELAY, 0),
            of_fallback(&fields(&|out| {
                out.u8(2).u32(2).u64(6);
            })),
        ),
        (
            fell_back(UpgradeStop::UpgradeTimeout { budget_ms: 6 }),
            (FELL_BACK_TO_RELAY, 0),
            of_fallback(&fields(&|out| {
                out.u8(3).u64(6);
            })),
        ),
        (
            fell_back(UpgradeStop::PunchFailed { rounds: 3 }),
            (FELL_BACK_TO_RELAY, 0),
            of_fallback(&fields(&|out| {
                out.u8(4).u32(3);
            })),
        ),
        (
            fell_back(UpgradeStop::Aborted {
                reason: "why".into(),
            }),
            (FELL_BACK_TO_RELAY, 0),
            of_fallback(&why(5)),
        ),
        (
            NatEvent::ConnectFailed {
                connect_id,
                peer,
                error: NatError::NoPathAvailable,
            },
            (CONNECT_FAILED, 0),
            of_fallback(&[0]),
        ),
        (
            NatEvent::InboundDirectUpgrade {
                peer,
                old_conn_id: old,
                new_conn_id: new,
            },
            (INBOUND_DIRECT_UPGRADE, 0),
            fields(&|out| {
                out.str(&name).u64(1 << 63).u64(9);
            }),
        ),
        (
            NatEvent::InboundHolePunchSendFailed {
                peer,
                attempt: 2,
                target: address.clone(),
                reason: "why".into(),
            },
            (INBOUND_HOLE_PUNCH_SEND_FAILED, 0),
            fields(&|out| {
                out.str(&name).u32(2).str(&address.to_string()).str("why");
            }),
        ),
    ];
    for (event, (kind, conn), payload) in cases {
        let what = format!("{event:?}");
        let mut queue = Queue::new();
        push_event(event, &mut queue);
        let mut record = queue.pop_front().expect("one record");
        assert!(queue.is_empty());
        let mut out = vec![0; record.size()];
        assert!(Writer::new(&mut out).record(&mut record));
        let events = decode(&out);
        assert_eq!((events[0].kind, events[0].conn), (kind.0, conn), "{what}");
        assert_eq!(events[0].stream, NO_STREAM);
        assert_eq!(events[0].payload, payload, "{what}");
    }
}
