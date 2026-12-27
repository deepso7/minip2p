//! Endpoints opened from encoded settings: several addresses and protocols,
//! records of any size, and errors that say why.

use super::*;
use std::cell::RefCell;
use std::collections::VecDeque;

use minip2p::{HybridKeypair, Keypair, RESERVED_PROTOCOL_IDS};

use crate::control::{
    ADD_PROTOCOL, AGENT_VERSION, CANCEL_CONNECT, CLOSE_REASON, CLOSE_WITHIN, CONNECT_ANY,
    CONNECT_DEADLINE, CONNECTION, CONNECTION_OF, DIAL_OUTCOME, DIAL_WINDOW, ENDPOINT_CLOSED,
    HYBRID_SEED, IDENTIFIED, KEYPAIR, LAST_DRIVER_ERROR, LAST_ERROR, NEXT_RECORD, OPEN_STREAM,
    PEER, PEER_READY, PEERS, PING, PONG, PQ_AUTH, PQ_KEX, PROTOCOL as PROTOCOL_KEY, PROTOCOL_WITH,
    QUEUED_BYTES, SEED, SEND_QUEUED, SET_EXTERNAL_ADDRS, STATS, TIMEOUTS, WRITE_ABORTED,
    WRITE_ACCEPTED, WRITE_BUDGET, WRITE_STATE, WRITE_STOPPED,
};
use crate::nat::{CONNECT_PEER, RESUME};
use crate::portable::{ADDRESS, SET_CLOCK, TAKE_PACKET};
use crate::transport::{LISTEN, LISTEN_ADDRS};
use crate::wire::{Encoder, Reader};

const TCP: &str = "/ip4/127.0.0.1/tcp/0";

/// Settings as a caller encodes them.
#[derive(Default)]
pub(super) struct Config(Encoder);

impl Config {
    pub(super) fn with(mut self, key: u16, value: impl AsRef<[u8]>) -> Self {
        self.0.raw(&key.to_le_bytes()).bytes(value.as_ref());
        self
    }

    pub(super) fn open(&self) -> Result<Node, (i64, String)> {
        let mut error = [0; 512];
        let handle = host::open_config(self.0.as_slice(), &mut error);
        u64::try_from(handle)
            .map(|handle| Node { handle })
            .map_err(|_negative| {
                let text = Reader::new(&error).str().unwrap_or("no framed message");
                (handle, text.to_owned())
            })
    }

    /// The status, text and cause of an open that has to fail.
    pub(super) fn refusal(&self) -> (i64, String, u8) {
        let mut error = [0xff; 512];
        let status = host::open_config(self.0.as_slice(), &mut error);
        let mut fields = Reader::new(&error);
        let text = fields.str().expect("a framed message").to_owned();
        (status, text, fields.u8().expect("a cause"))
    }
}

impl Node {
    pub(super) fn call(&self, op: u32, input: &[u8], cap: usize) -> Result<Vec<u8>, i64> {
        let mut out = vec![0; cap];
        let len = host::call(self.handle, op, input, &mut out[..]);
        out.truncate(usize::try_from(len).map_err(|_negative| len)?);
        Ok(out)
    }

    pub(super) fn last_error(&self) -> String {
        let text = self.call(LAST_ERROR, &[], 1024).expect("last error");
        String::from_utf8(text).expect("utf-8")
    }

    fn last_driver_error(&self) -> Vec<u8> {
        self.call(LAST_DRIVER_ERROR, &[], 3).expect("a code")
    }

    fn listen_addrs(&self) -> Vec<String> {
        let list = self.call(LISTEN_ADDRS, &[], 4096).expect("addresses");
        let mut list = Reader::new(&list);
        list.list(|item| item.str().map(str::to_owned))
            .expect("a list of strings")
    }

    pub(super) fn open_stream_on(&self, conn: u64, protocol: &str) -> Result<u64, i64> {
        let mut input = Encoder::default();
        input.u64(conn).str(protocol);
        self.call(OPEN_STREAM, input.as_slice(), 8)
            .map(|id| u64_at(&id, 0))
    }
}

fn opened(side: u8, protocol: &str) -> Vec<u8> {
    [&[side], protocol.as_bytes()].concat()
}

fn code(status: Status) -> i64 {
    status.code().into()
}

#[test]
fn one_descriptor_serves_quic_and_tcp_and_streams_name_their_protocol() {
    let config = |seed: u8| {
        Config::default()
            .with(SEED, [seed; 32])
            .with(LISTEN, LOOPBACK)
            .with(LISTEN, TCP)
            .with(PROTOCOL_KEY, "/first/1")
            .with(PROTOCOL_KEY, "/second/1")
            .open()
            .expect("open")
    };
    let (client, server) = (config(1), config(2));
    assert_eq!(client.own_id(), Node::open_with(1, LOOPBACK).own_id());
    let addresses = server.listen_addrs();
    assert_eq!(addresses.len(), 2);
    assert_eq!(addresses[0].as_bytes(), server.address());
    for (address, transport) in addresses.iter().zip(["/quic-v1/", "/tcp/"]) {
        assert!(address.contains(transport), "{address}");
        let mut outer = Outer::over(&[&client, &server]);
        client.dial(address.as_bytes());
        let (mut ours, mut theirs, mut received) = (None, None, Vec::new());
        let started = Instant::now();
        while received != b"hello" {
            assert!(started.elapsed() < GIVE_UP, "never arrived over {address}");
            let mut worked = false;
            for event in client.drain(4096) {
                worked = true;
                match event.kind {
                    8 => {
                        assert_ne!(event.conn, 0, "{:?}", event.payload);
                        let stream = client.open_stream_on(event.conn, "/second/1");
                        ours = Some((event.conn, stream.expect("open")));
                    }
                    2 => {
                        assert_eq!(Some((event.conn, event.stream)), ours);
                        assert_eq!(event.payload, opened(1, "/second/1"));
                        let sent = host::send(client.handle, event.conn, event.stream, b"hello");
                        assert_eq!(sent, 5);
                    }
                    1 | 16..=31 => {}
                    other => panic!("client got kind {other}"),
                }
            }
            for event in server.drain(4096) {
                worked = true;
                match event.kind {
                    2 => {
                        assert_eq!(event.payload, opened(0, "/second/1"));
                        theirs = Some((event.conn, event.stream));
                    }
                    3 => {
                        assert_eq!(Some((event.conn, event.stream)), theirs);
                        let more = host::consumed(server.handle, event.conn, event.stream, 6);
                        assert_eq!(more, Status::Refused.code(), "more than is owed");
                        server.consume(&event);
                        received.extend(event.payload);
                    }
                    1 | 16..=31 => {}
                    other => panic!("server got kind {other}"),
                }
            }
            if !worked && client.idle() && server.idle() {
                outer.wait(&[&client, &server]);
            }
        }
        let (conn, _) = ours.expect("connected");
        assert_eq!(client.peer_id(conn), Ok(server.own_id()));
        assert_eq!(host::disconnect(client.handle, conn), 0);
        let (mut left, mut right) = (false, false);
        while !(left && right) {
            assert!(started.elapsed() < GIVE_UP, "never closed over {address}");
            left |= client.drain(4096).iter().any(|event| event.kind == 4);
            right |= server
                .drain(4096)
                .iter()
                .any(|event| event.kind == 4 && event.stream == NO_STREAM);
            if client.idle() && server.idle() && !(left && right) {
                outer.wait(&[&client, &server]);
            }
        }
    }
}

#[test]
fn a_record_larger_than_the_buffer_waits_for_a_larger_one() {
    let names: Vec<String> = (0..20)
        .map(|n| format!("/{n}/{}", "x".repeat(60)))
        .collect();
    let mut config = Config::default().with(LISTEN, LOOPBACK);
    for name in &names {
        config = config.with(PROTOCOL_KEY, name);
    }
    let server = config.open().expect("open");
    let client = config.open().expect("open");
    let mut outer = Outer::over(&[&client, &server]);
    client.dial(&server.address());
    let mut small = [0; MIN_BATCH];
    let started = Instant::now();
    loop {
        assert!(started.elapsed() < GIVE_UP, "never identified");
        server.drain(64 * 1024);
        let len = host::poll_batch(client.handle, &mut small[..]);
        if len == Status::BufferTooSmall.code() {
            break;
        }
        assert!(len >= 0);
        if len == 0 && client.idle() && server.idle() {
            outer.wait(&[&client, &server]);
        }
    }
    assert_eq!(host::deadline_ms(client.handle), 0, "the record is waiting");
    let size = client.call(NEXT_RECORD, &[], 8).expect("its size");
    let size = usize::try_from(u64_at(&size, 0)).expect("a small size");
    let batch = read_out(size, |out| host::poll_batch(client.handle, out)).expect("it fits");
    let events = decode(&batch);
    assert_eq!(events.len(), 1);
    assert_eq!(events[0].kind, IDENTIFIED.0);
    let ready = client.drain(64 * 1024);
    let ready = ready.iter().find(|event| event.kind == PEER_READY.0);
    let mut fields = Reader::new(&ready.expect("ready").payload);
    assert_eq!(fields.str().map(str::to_owned), Ok(server.own_id()));
    let mut supported = fields
        .list(|item| item.str().map(str::to_owned))
        .expect("a list");
    fields.end().expect("nothing more");
    supported.retain(|name| name.contains('x'));
    supported.sort();
    let mut names = names;
    names.sort();
    assert_eq!(supported, names);
}

#[test]
fn a_refused_call_changes_nothing_and_says_why() {
    let config = || {
        Config::default()
            .with(LISTEN, LOOPBACK)
            .with(PROTOCOL_KEY, "/a/1")
    };
    let (client, server) = (config().open(), config().open());
    let (client, server) = (client.expect("open"), server.expect("open"));
    let pair = Pair::connect(client, server);
    let (node, conn) = (&pair.client, pair.client_conn);
    let mut input = Encoder::default();
    input.u64(conn).str("/a/1");
    let mut last = node.open_stream_on(conn, "/a/1").expect("open");
    let mut opened_none = |call: &str| {
        let next = node.open_stream_on(conn, "/a/1").expect("open");
        assert_eq!(next, last + 4, "{call} opened a stream");
        last = next;
    };
    opened_none("no call");
    let short = node.call(OPEN_STREAM, input.as_slice(), 7);
    assert_eq!(short, Err(code(Status::BufferTooSmall)));
    opened_none("a short output");

    input.u8(0);
    let trailing = node.call(OPEN_STREAM, input.as_slice(), 8);
    assert_eq!(trailing, Err(code(Status::InvalidArgument)));
    assert_eq!(node.last_error(), "malformed input");
    opened_none("trailing input");
    let unknown = node.open_stream_on(conn, "/b/1");
    assert_eq!(unknown, Err(code(Status::Refused)));
    assert!(node.last_error().contains("/b/1"), "{}", node.last_error());
    opened_none("an unknown protocol");
    let gone = node.open_stream_on(conn + 1, "/a/1");
    assert_eq!(gone, Err(code(Status::Gone)));
    opened_none("an unknown connection");
    for op in [0, 0x01ff, 0x02ff, 0x03ff, 0x0701, 0xffff_ffff] {
        assert_eq!(
            node.call(op, &[], 64),
            Err(code(Status::InvalidArgument)),
            "{op:#x}"
        );
        assert!(node.last_error().starts_with("unknown operation"));
        opened_none("an unknown operation");
    }
    assert_eq!(
        node.call(LAST_ERROR, &[], 3),
        Err(code(Status::BufferTooSmall))
    );
    assert!(node.last_error().starts_with("unknown operation"), "kept");
    opened_none("a short error output");
}

#[test]
fn every_failed_call_replaces_the_driver_error_and_text_of_the_last() {
    let server = node(&["/a/1"]);
    let mut pair = Pair::connect(node(&["/a/1", "/b/1"]), server);
    pair.client_event(PEER_READY.0);
    let (client, conn) = (&pair.client, pair.client_conn);
    let handle = client.handle;
    assert_eq!(client.last_driver_error(), [0; 3], "nothing failed yet");
    let refused = Err(code(Status::Refused));
    assert_eq!(client.open_stream_on(conn, "/b/1"), refused);
    assert_eq!(client.last_driver_error(), [1, 5, 0], "not spoken there");
    assert_eq!(client.open_stream_on(conn, "/c/1"), refused);
    assert_eq!(client.last_driver_error(), [1, 2, 0], "not registered here");
    assert_eq!(host::connect(handle, b"nonsense"), -3);
    assert_eq!(client.last_driver_error(), [0; 3]);
    assert!(!client.last_error().contains("/c/1"));
    let opening = client.open_stream_on(conn, "/a/1").expect("open");
    let status = Status::Refused.code();
    assert_eq!(host::send(handle, conn, opening, b"early"), status);
    assert_eq!(client.last_driver_error(), [1, 7, 0], "not ready");
    assert!(client.last_error().contains("still negotiating"));
    let gone = Status::Gone.code();
    assert_eq!(host::finish(handle, conn, 4_000), gone);
    assert_eq!(client.last_driver_error(), [1, 6, 0], "no such stream");
    assert_eq!(host::open_stream(handle, conn + 9), i64::from(gone));
    assert_eq!(client.last_driver_error(), [0; 3]);
    assert_eq!(client.last_error(), "Gone");
    let (key, _) = pair.stream("/a/1");
    let (client, stream) = (&pair.client, u64_at(&key, 8));
    assert_eq!(host::consumed(handle, conn, stream, 1), status);
    assert_eq!(client.last_driver_error(), [2, 16, 0], "more than is owed");
    client.call(CLOSE_WITHIN, &[0; 8], 0).expect("close");
    assert_eq!(client.last_driver_error(), [2, 16, 0], "kept");
}

#[test]
fn settings_that_cannot_work_name_themselves() {
    let base = || Config::default().with(LISTEN, LOOPBACK);
    let refused = |config: Config, text: &str| {
        let (status, message) = config.open().map(|_node| ()).expect_err("refused");
        assert_eq!(status, code(Status::InvalidArgument), "{message}");
        assert!(message.contains(text), "{message:?} has no {text:?}");
    };
    refused(base().with(0x0999, ""), "0x0999");
    refused(base().with(0x01ff, ""), "0x01ff");
    refused(base().with(0x03ff, ""), "0x03ff");
    refused(base().with(SEED, [1; 31]), "0x0101");
    refused(base().with(SEED, [1; 32]).with(SEED, [1; 32]), "twice");
    refused(base().with(PROTOCOL_KEY, "no slash"), "slash");
    refused(base().with(PROTOCOL_KEY, "/ipfs/ping/1.0.0"), "/ipfs/ping");
    refused(Config::default().with(LISTEN, "nonsense"), "0x0201");
    refused(Config::default().with(PROTOCOL_KEY, "/a/1"), "listen");
    let mut short = base();
    short.0.raw(&[1]);
    refused(short, "malformed");

    for listen in [LOOPBACK, TCP] {
        let first = Config::default().with(LISTEN, listen).open().expect("open");
        let address = String::from_utf8(first.address()).expect("utf-8");
        let (taken, _) = address.split_once("/p2p/").expect("peer id");
        let (status, message, cause) = Config::default().with(LISTEN, taken).refusal();
        assert_eq!((status, cause), (code(Status::Refused), 1), "{message}");
    }
    let (status, _, cause) = Config::default().with(LISTEN, "nonsense").refusal();
    assert_eq!((status, cause), (code(Status::InvalidArgument), 0));

    let mut tiny = [0xff; 6];
    assert_eq!(host::open_config(&[1], &mut tiny), -3);
    assert_eq!(tiny, [2, 0, 0, 0, b'm', b'a'], "cut to fit");
    let whole = [&[15, 0, 0, 0][..], b"malformed input"].concat();
    for (room, written) in [
        (3, vec![0xff; 3]),
        (19, whole.clone()),
        (21, [&whole[..], &[0, 0xff]].concat()),
    ] {
        let mut error = vec![0xff; room];
        assert_eq!(host::open_config(&[1], &mut error[..]), -3);
        assert_eq!(error, written, "a cause only if it fits");
    }
    assert_eq!(host::open_config(&[1], &mut [0u8; 0]), -3);
}

#[test]
fn control_settings_that_cannot_work_name_themselves() {
    let refused = |key: u16, value: &[u8], text: &str| {
        let config = Config::default().with(LISTEN, LOOPBACK).with(key, value);
        let (status, message) = config.open().map(|_node| ()).expect_err("refused");
        assert_eq!(status, code(Status::InvalidArgument), "{message}");
        assert!(message.contains(text), "{message:?} has no {text:?}");
    };
    refused(HYBRID_SEED, &[1; 63], "0x0103");
    refused(KEYPAIR, &[1; 32], "0x0104");
    refused(PQ_KEX, &[3], "0x0105");
    refused(PQ_AUTH, &[2], "0x0106");
    refused(AGENT_VERSION, &[0xff], "0x0107");
    refused(TIMEOUTS, &[0; 24], "negotiation_ms");
    refused(TIMEOUTS, &[1; 23], "0x0108");
    refused(CONNECT_DEADLINE, &[1; 9], "0x0109");
    refused(PROTOCOL_WITH, &protocol("no slash", false, None), "slash");
    let no_streams = protocol("/a/1", false, Some(0));
    refused(PROTOCOL_WITH, &no_streams, "0x010c");
    refused(PROTOCOL_WITH, &no_streams, "inbound_limit must be");
    refused(PQ_AUTH, &[1], "PqKexPolicy::Require");

    let twice = |first: u16, first_value: &[u8], second: u16, second_value: &[u8]| {
        let config = Config::default()
            .with(LISTEN, LOOPBACK)
            .with(first, first_value)
            .with(second, second_value);
        let (_, message) = config.open().map(|_node| ()).expect_err("refused");
        assert!(message.contains("twice"), "{message}");
    };
    twice(SEED, &[1; 32], HYBRID_SEED, &[1; 64]);
    twice(WRITE_BUDGET, &[1; 8], WRITE_BUDGET, &[1; 8]);
    twice(PROTOCOL_KEY, b"/a/1", PROTOCOL_KEY, b"/a/1");
    twice(
        PROTOCOL_KEY,
        b"/a/1",
        PROTOCOL_WITH,
        &protocol("/a/1", true, None),
    );
}

#[test]
fn every_key_encoding_gives_its_peer_id() {
    let id = |key: u16, value: &[u8]| {
        let config = Config::default().with(LISTEN, LOOPBACK).with(key, value);
        config.open().expect("open").own_id()
    };
    let hybrid = HybridKeypair::from_seed_bytes([7; 64]);
    assert_eq!(id(HYBRID_SEED, &[7; 64]), hybrid.peer_id().to_string());
    let hybrid = Keypair::from(hybrid).to_protobuf_bytes();
    assert_eq!(id(KEYPAIR, &hybrid), id(HYBRID_SEED, &[7; 64]));
    let classical = minip2p::Ed25519Keypair::from_secret_key_bytes([7; 32]);
    let classical = Keypair::from(classical).to_protobuf_bytes();
    assert_eq!(id(KEYPAIR, &classical), id(SEED, &[7; 32]));
}

#[test]
fn a_required_post_quantum_identity_turns_away_a_classical_peer() {
    let strict = || {
        Config::default()
            .with(LISTEN, LOOPBACK)
            .with(PQ_KEX, [1])
            .with(PQ_AUTH, [1])
            .open()
            .expect("open with a key of its own")
    };
    let mut pair = Pair::connect(strict(), strict());
    let conn = pair.client_conn;
    assert_eq!(pair.client.peer_id(conn), Ok(pair.server.own_id()));
    pair.server = Config::default()
        .with(LISTEN, LOOPBACK)
        .with(PQ_KEX, [2])
        .open()
        .expect("open");
    pair.outer = Outer::over(&[&pair.client, &pair.server]);
    pair.client.dial(&pair.server.address());
    let settled = pair.client_event(8);
    assert_eq!(settled.conn, 0, "they share no key exchange");
}

#[test]
fn a_cancelled_dial_settles_once_and_a_late_cancel_does_nothing() {
    let client = Config::default()
        .with(LISTEN, LOOPBACK)
        .open()
        .expect("open");
    let mut pair = Pair::over(client, node(&[]));
    let (_silent, address) = silent();
    let dial = pair.client.connect_any(&[&address]).expect("dial");
    let unknown = pair
        .client
        .call(CANCEL_CONNECT, &(dial + 1).to_le_bytes(), 0);
    assert_eq!(unknown, Ok(Vec::new()));
    pair.client.drain(4096);
    let cancelled = pair.client.call(CANCEL_CONNECT, &dial.to_le_bytes(), 0);
    assert_eq!(cancelled, Ok(Vec::new()));
    let events = pair.client.drain(4096);
    let kinds: Vec<u32> = events.iter().map(|event| event.kind).collect();
    assert_eq!(kinds, [DIAL_OUTCOME.0, 8]);
    let mut fields = Reader::new(&events[0].payload);
    assert_eq!(fields.u64(), Ok(dial));
    assert_eq!(fields.str(), Ok(OTHER_PEER));
    assert_eq!((fields.u8(), fields.end()), (Ok(4), Ok(())));
    assert_eq!((events[1].conn, events[1].stream), (0, dial));

    let second = pair.client.connect_any(&[&pair.server_address()]);
    let second = second.expect("dial");
    let settled = pair.client_event(8);
    assert_eq!(settled.stream, second, "the first settled only once");
    assert_ne!(settled.conn, 0);
    let late = pair.client.call(CANCEL_CONNECT, &second.to_le_bytes(), 0);
    assert_eq!(late, Ok(Vec::new()));
    let events = pair.client.drain(4096);
    assert!(events.iter().all(|event| ![4, 8].contains(&event.kind)));
    assert_eq!(pair.client.peer_id(settled.conn), Ok(pair.server.own_id()));
}

#[test]
fn dials_by_id_and_by_several_addresses_say_what_became_of_each() {
    let client = Config::default()
        .with(LISTEN, LOOPBACK)
        .with(CONNECT_DEADLINE, 50u64.to_le_bytes())
        .with(DIAL_WINDOW, 1u64.to_le_bytes())
        .open()
        .expect("open");
    let mut pair = Pair::over(client, node(&[]));
    let mut input = Encoder::default();
    input.str(OTHER_PEER);
    let bare = pair.client.call(CONNECT_PEER, input.as_slice(), 8);
    let bare = u64_at(&bare.expect("dial"), 0);
    let failed = pair.client_event(DIAL_OUTCOME.0);
    let mut fields = Reader::new(&failed.payload);
    assert_eq!((fields.u64(), fields.str()), (Ok(bare), Ok(OTHER_PEER)));
    assert_eq!(fields.u8(), Ok(1), "no usable route");
    assert_eq!((fields.u32(), fields.u32()), (Ok(0), Ok(0)));
    assert_eq!(fields.end(), Ok(()));

    let (_silent, address) = silent();
    pair.client.connect_any(&[&address]).expect("dial");
    let failed = pair.client_event(DIAL_OUTCOME.0);
    let mut fields = Reader::new(&failed.payload);
    fields
        .u64()
        .and_then(|_| fields.str())
        .expect("dial and peer");
    assert_eq!(fields.u8(), Ok(3), "timed out");
    assert!(fields.u64().expect("elapsed") >= 50);
    let candidates = fields.list(|item| {
        assert_eq!(item.bool(), Ok(true));
        Ok::<_, crate::wire::Malformed>((item.str()?.to_owned(), item.str()?.to_owned()))
    });
    assert_eq!(candidates.expect("a list")[0].0, address);

    let mixed = pair.client.connect_any(&[&address, &pair.server_address()]);
    assert_eq!(mixed, Err(code(Status::InvalidArgument)));
    assert_eq!(
        pair.client.connect_any(&[]),
        Err(code(Status::InvalidArgument))
    );
    let broken = pair.client.connect_any(&["/ip4/nowhere"]);
    assert_eq!(broken, Err(code(Status::InvalidArgument)));
    assert!(pair.client.last_error().contains("/ip4/nowhere"));

    let mut pair = Pair::over(node(&[]), node(&[]));
    let live = pair.server_address();
    let dead = live.replace("127.0.0.1", "127.0.0.2");
    assert_ne!(live, dead);
    pair.client.connect_any(&[&dead, &live]).expect("dial");
    let settled = pair.client_event(DIAL_OUTCOME.0);
    let mut fields = Reader::new(&settled.payload);
    fields
        .u64()
        .and_then(|_| fields.str())
        .expect("dial and peer");
    assert_eq!(fields.u8(), Ok(0), "connected");
    assert_eq!(fields.u64(), Ok(settled.conn));
    assert_eq!((fields.u8(), fields.end()), (Ok(0), Ok(())), "direct");
}

#[test]
fn disconnecting_a_dials_connection_first_turns_its_outcome_too() {
    let mut pair = Pair::connect(node(&["/a/1"]), node(&["/a/1"]));
    let dial = pair.client.dial(&pair.server.address());
    assert_eq!(host::disconnect(pair.client.handle, pair.client_conn), 0);
    let outcome = pair.client_event(DIAL_OUTCOME.0);
    let mut fields = Reader::new(&outcome.payload);
    assert_eq!(fields.u64(), Ok(dial));
    assert_eq!(fields.str().map(str::to_owned), Ok(pair.server.own_id()));
    assert_eq!((fields.u8(), fields.end()), (Ok(5), Ok(())));
    assert_eq!(pair.client_event(8).conn, 0);
}

#[test]
fn disconnecting_no_connection_leaves_failed_dials_alone() {
    let client = node(&[]);
    let mut peer = Encoder::default();
    peer.str(OTHER_PEER);
    for _ in 0..3 {
        client.call(CONNECT_PEER, peer.as_slice(), 8).expect("dial");
    }
    let mut small = [0; MIN_BATCH];
    let len = host::poll_batch(client.handle, &mut small[..]);
    let mut events = decode(&small[..usize::try_from(len).expect("poll")]);
    assert_eq!(host::deadline_ms(client.handle), 0, "some are left");
    assert_eq!(host::disconnect(client.handle, 0), 0);
    events.extend(client.drain(4096));
    let outcomes = events.iter().filter(|event| event.kind == DIAL_OUTCOME.0);
    let codes: Vec<u8> = outcomes
        .map(|event| event.payload[8 + 4 + OTHER_PEER.len()])
        .collect();
    assert_eq!(codes, [1; 3]);
    let settled = events.iter().filter(|event| event.kind == 8);
    let mut messages = settled.map(|event| String::from_utf8_lossy(&event.payload));
    assert!(messages.all(|message| message.contains("no usable route")));
}

#[test]
fn a_peer_is_described_by_identify_ping_and_the_queries() {
    let server = Config::default()
        .with(LISTEN, LOOPBACK)
        .with(PROTOCOL_KEY, "/a/1")
        .with(AGENT_VERSION, "blood-test/7")
        .open()
        .expect("open");
    let (external, mut list) = ("/ip4/192.0.2.1/udp/9/quic-v1", Encoder::default());
    list.list([external], |out, text| {
        out.str(text);
    });
    let set = server.call(SET_EXTERNAL_ADDRS, list.as_slice(), 0);
    assert_eq!(set, Ok(Vec::new()));
    let mut pair = Pair::connect(node(&["/b/1"]), server);
    let id = pair.server.own_id();
    let conn = pair.client_conn;
    let mut peer = Encoder::default();
    peer.str(&id);
    let peer = peer.as_slice();

    let identified = pair.client_event(IDENTIFIED.0);
    assert_eq!(identified.conn, conn);
    let identity = identified.payload[4 + id.len()..].to_vec();
    let mut fields = Reader::new(&identity);
    assert_eq!((fields.bool(), fields.str().is_ok()), (Ok(true), true));
    assert_eq!(
        (fields.bool(), fields.str()),
        (Ok(true), Ok("blood-test/7"))
    );
    assert_eq!((fields.bool(), fields.bytes().is_ok()), (Ok(true), true));
    assert_eq!((fields.bool(), fields.str().is_ok()), (Ok(true), true));
    assert!(texts(&mut fields).iter().any(|address| address == external));
    assert!(texts(&mut fields).iter().any(|protocol| protocol == "/a/1"));
    assert_eq!(fields.end(), Ok(()));
    pair.client_event(PEER_READY.0);

    let known = pair.client.call(PEER, peer, 4096).expect("peer");
    let expected = [&[1][..], &conn.to_le_bytes(), &[1], &identity].concat();
    assert_eq!(known, expected);
    let current = pair.client.call(CONNECTION_OF, peer, 9);
    assert_eq!(current, Ok([&[1][..], &conn.to_le_bytes()].concat()));
    let info = pair.client.call(CONNECTION, &conn.to_le_bytes(), 4096);
    let info = info.expect("connection");
    let mut fields = Reader::new(&info);
    assert_eq!(fields.str(), Ok(id.as_str()));
    assert!(
        pair.server_address()
            .starts_with(fields.str().expect("address"))
    );
    assert_eq!((fields.u8(), fields.bool()), (Ok(0), Ok(true)));
    assert!(texts(&mut fields).iter().any(|protocol| protocol == "/a/1"));
    let gone = pair
        .client
        .call(CONNECTION, &(conn + 9).to_le_bytes(), 4096);
    assert_eq!(gone, Err(code(Status::Gone)));
    let peers = pair.client.call(PEERS, &[], 4096).expect("peers");
    assert_eq!(texts(&mut Reader::new(&peers)), std::slice::from_ref(&id));
    let stats = pair.client.call(STATS, &[], 4096).expect("stats");
    let mut fields = Reader::new(&stats);
    assert_eq!((fields.u64(), fields.u64()), (Ok(1), Ok(1)));
    assert_eq!(texts(&mut fields).len(), 1);

    assert_eq!(pair.client.call(RESUME, &[], 0), Ok(Vec::new()));
    assert_eq!(pair.client.call(PING, peer, 0), Ok(Vec::new()));
    let pong = pair.client_event(PONG.0);
    assert_eq!(pong.conn, conn);
    assert_eq!(pong.payload.len(), 4 + id.len() + 8);

    let mut stranger = Encoder::default();
    stranger.str(OTHER_PEER);
    let stranger = stranger.as_slice();
    let gone = pair.client.call(PING, stranger, 0);
    assert_eq!(gone, Err(code(Status::Gone)));
    assert_eq!(pair.client.call(PEER, stranger, 8), Ok(vec![0, 0]));
    assert_eq!(pair.client.call(CONNECTION_OF, stranger, 8), Ok(vec![0]));
}

#[test]
fn queued_writes_are_all_or_nothing_and_report_their_end() {
    const BUDGET: usize = 4 * 1024 * 1024;
    let client = Config::default()
        .with(LISTEN, LOOPBACK)
        .with(PROTOCOL_KEY, "/a/1")
        .with(WRITE_BUDGET, (BUDGET as u64).to_le_bytes())
        .open()
        .expect("open");
    let mut pair = Pair::connect(client, node(&["/a/1"]));
    let (stream, theirs) = pair.stream("/a/1");
    let send = |pair: &Pair, len: usize| {
        let input = [&stream[..], &vec![5; len]].concat();
        let short = pair.client.call(SEND_QUEUED, &input, 8);
        assert_eq!(short, Err(code(Status::BufferTooSmall)));
        let answer = pair.client.call(SEND_QUEUED, &input, 9).expect("send");
        (answer[0], u64_at(&answer, 1))
    };
    let held = |pair: &Pair| {
        let bytes = pair.client.call(QUEUED_BYTES, &[], 8).expect("bytes");
        let state = pair.client.call(WRITE_STATE, &stream, 2).expect("state");
        (u64_at(&bytes, 0), state[0], state[1])
    };
    assert_eq!(send(&pair, BUDGET + 1), (2, BUDGET as u64));
    assert_eq!(send(&pair, BUDGET), (0, 0));
    let (queued, pending, closing) = held(&pair);
    assert!(queued > 0, "more than the stream takes at once");
    assert_eq!((pending, closing), (1, 0));
    assert_eq!(send(&pair, BUDGET), (1, BUDGET as u64 - queued));
    let (conn, id) = (u64_at(&stream, 0), u64_at(&stream, 8));
    assert_eq!(host::finish(pair.client.handle, conn, id), 0);
    assert_eq!(send(&pair, 1), (3, 0));
    assert_eq!(held(&pair).2, 1);
    let (accepted, received) = (RefCell::new(false), RefCell::new(0));
    pair.until(|pair, side, event| {
        match (side, event.kind) {
            (Side::Client, kind) if kind == WRITE_ACCEPTED.0 => {
                assert_eq!((event.conn, event.stream), (conn, id));
                *accepted.borrow_mut() = true;
            }
            (Side::Server, 3) => {
                pair.server.consume(event);
                *received.borrow_mut() += event.payload.len();
            }
            _ => {}
        }
        *accepted.borrow() && *received.borrow() == BUDGET
    });
    assert_eq!(held(&pair), (0, 0, 0));
    assert_eq!(host::finish(pair.server.handle, theirs.0, theirs.1), 0);

    let (stream, theirs) = pair.stream("/a/1");
    let input = [&stream[..], &vec![5; BUDGET]].concat();
    pair.client.call(SEND_QUEUED, &input, 9).expect("send");
    assert_eq!(host::reset(pair.server.handle, theirs.0, theirs.1), 0);
    let aborted = pair.client_event(WRITE_ABORTED.0);
    assert_eq!(
        (aborted.conn, aborted.stream),
        (u64_at(&stream, 0), u64_at(&stream, 8))
    );
    assert!(u64_at(&aborted.payload, 0) > 0, "some was never taken");
}

#[test]
fn a_peer_that_stops_reading_sends_its_code_before_the_error() {
    let mut pair = Pair::connect(node(&["/a/1"]), node(&["/a/1"]));
    let (_, theirs) = pair.stream("/a/1");
    assert_eq!(host::reset(pair.server.handle, theirs.0, theirs.1), 0);
    let mut kinds = Vec::new();
    pair.until(|_, side, event| {
        if side == Side::Client {
            kinds.push(event.kind);
        }
        side == Side::Client && event.kind == 4
    });
    let stopped = kinds.iter().position(|kind| *kind == WRITE_STOPPED.0);
    let stopped = stopped.expect("typed");
    assert_eq!(kinds[stopped + 1], 5);
}

#[test]
fn an_automatically_acknowledged_protocol_needs_no_credit_and_can_come_later() {
    const LEN: usize = 6 * 1024 * 1024;
    let server = Config::default()
        .with(LISTEN, LOOPBACK)
        .with(PROTOCOL_WITH, protocol("/auto/1", true, None))
        .open()
        .expect("open");
    let add = |name: &str, auto_ack| {
        let mut input = Encoder::default();
        input.str(name).bool(auto_ack);
        server.call(ADD_PROTOCOL, input.as_slice(), 0)
    };
    assert_eq!(add("/late/1", true), Ok(Vec::new()));
    assert_eq!(add("/manual/1", false), Ok(Vec::new()));
    assert_eq!(add("/manual/1", true), Ok(Vec::new()));
    let reserved = add(RESERVED_PROTOCOL_IDS[0], true);
    assert_eq!(reserved, Err(code(Status::Refused)));
    let mut pair = Pair::connect(node(&["/auto/1", "/late/1", "/manual/1"]), server);
    for name in ["/auto/1", "/late/1"] {
        let (stream, theirs) = pair.stream(name);
        let input = [&stream[..], &vec![5; LEN]].concat();
        let sent = pair.client.call(SEND_QUEUED, &input, 9).expect("send");
        assert_eq!(sent[0], 0);
        let mut received = 0;
        pair.until(|pair, side, event| {
            if side == Side::Server && event.kind == 3 {
                assert_eq!((event.conn, event.stream), theirs);
                received += event.payload.len();
                let consumed = host::consumed(pair.server.handle, theirs.0, theirs.1, 1);
                assert_eq!(consumed, Status::Refused.code(), "nothing is owed");
            }
            received == LEN
        });
    }
    let (stream, theirs) = pair.stream("/manual/1");
    let input = [&stream[..], b"hello"].concat();
    pair.client.call(SEND_QUEUED, &input, 9).expect("send");
    pair.until(|_, side, event| side == Side::Server && event.kind == 3);
    assert_eq!(host::consumed(pair.server.handle, theirs.0, theirs.1, 5), 0);
}

#[test]
fn a_stream_over_the_inbound_limit_waits_for_an_earlier_one() {
    let server = Config::default()
        .with(LISTEN, LOOPBACK)
        .with(PROTOCOL_WITH, protocol("/one/1", false, Some(1)))
        .open()
        .expect("open");
    let mut add = Encoder::default();
    add.str("/two/1").bool(false);
    let added = server.call(ADD_PROTOCOL, add.as_slice(), 0);
    assert_eq!(added, Ok(Vec::new()));
    let mut pair = Pair::connect(node(&["/one/1", "/two/1"]), server);
    let (_, first) = pair.stream("/one/1");
    let waiting = pair.client.open_stream_on(pair.client_conn, "/one/1");
    let waiting = waiting.expect("open");
    let (_, other) = pair.stream("/two/1");
    assert_ne!(other.1, waiting, "it overtook the waiting one");
    assert_eq!(host::reset(pair.server.handle, first.0, first.1), 0);
    pair.until(|_, side, event| side == Side::Server && event.kind == 2 && event.stream == waiting);
}

#[test]
fn a_graceful_close_reports_and_leaves_only_its_last_events() {
    let mut pair = Pair::connect(node(&["/a/1"]), node(&["/a/1"]));
    let (stream, _) = pair.stream("/a/1");
    let (conn, id) = (u64_at(&stream, 0), u64_at(&stream, 8));
    let handle = pair.client.handle;
    let closed = pair.client.call(CLOSE_WITHIN, &2000u64.to_le_bytes(), 0);
    assert_eq!(closed, Ok(Vec::new()));
    assert_eq!(host::fd(handle), Status::BadHandle.code());
    assert_eq!(host::send(handle, conn, id, b"x"), Status::BadHandle.code());
    assert_eq!(host::open_stream(handle, conn), -1);
    assert_eq!(host::disconnect(handle, conn), -1);
    assert_eq!(host::reset(handle, conn, id), -1);
    assert_eq!(host::finish(handle, conn, id), -1);
    assert_eq!(host::pending(handle), -1);
    assert_eq!(host::connect(handle, b""), -1);
    assert_eq!(host::consumed(handle, conn, id, 1), 0);
    assert_eq!(pair.client.call(STATS, &[], 4096), Err(-1));
    assert_eq!(host::deadline_ms(handle), 0, "events are left");
    let events = pair.client.drain(4096);
    let end = events.iter().position(|event| event.kind == CLOSE_REASON.0);
    let end = end.expect("typed");
    assert_eq!(
        (events[end].conn, &events[end].payload[..]),
        (conn, &[0][..])
    );
    assert_eq!((events[end + 1].kind, events[end + 1].conn), (4, conn));
    let report = events.last().expect("a report");
    assert_eq!(report.kind, ENDPOINT_CLOSED.0);
    assert_eq!(report.payload, [0; 9], "drained, all finished, no errors");
    assert_eq!(host::deadline_ms(handle), -1);
    assert_eq!(pair.client.peer_id(conn), Err(Status::Gone.code()));
    let reason = pair.server_event(CLOSE_REASON.0);
    assert_eq!(reason.payload, [&[1][..], &0u64.to_le_bytes()].concat());
    assert_eq!(host::close(handle), 0);
    assert_eq!(host::close(handle), -1);
}

#[test]
fn an_old_handle_gets_no_new_kinds_but_the_report_it_asks_for() {
    let mut pair = Pair::connect(Node::open(), Node::open());
    let mut peer = Encoder::default();
    peer.str(&pair.server.own_id());
    let pinged = pair.client.call(PING, peer.as_slice(), 0);
    assert_eq!(pinged, Ok(Vec::new()));
    let (_, theirs) = pair.stream("/echo/1");
    let kinds = RefCell::new(Vec::new());
    assert_eq!(host::disconnect(pair.server.handle, theirs.0), 0);
    pair.until(|_, side, event| {
        kinds.borrow_mut().push(event.kind);
        side == Side::Client && event.kind == 4
    });
    pair.client.call(CLOSE_WITHIN, &[0; 8], 0).expect("close");
    kinds
        .borrow_mut()
        .extend(pair.server.drain(4096).iter().map(|event| event.kind));
    assert!(kinds.borrow().iter().all(|kind| (1..=8).contains(kind)));
    let last: Vec<u32> = pair
        .client
        .drain(4096)
        .iter()
        .map(|event| event.kind)
        .collect();
    assert_eq!(last, [ENDPOINT_CLOSED.0]);
}

#[test]
fn a_portable_endpoint_takes_the_same_settings_and_closes_without_waiting() {
    let config = || {
        Config::default()
            .with(ADDRESS, "10.0.0.1/24")
            .with(LISTEN, "/ip4/10.0.0.1/tcp/4001")
            .with(PQ_KEX, [1])
            .with(PQ_AUTH, [1])
    };
    let (_, message) = config().open().map(|_node| ()).expect_err("no such key");
    assert!(message.contains("post-quantum"), "{message}");
    let node = config().with(HYBRID_SEED, [7; 64]).open().expect("open");
    let hybrid = HybridKeypair::from_seed_bytes([7; 64]);
    assert_eq!(node.own_id(), hybrid.peer_id().to_string());
    let closed = node.call(CLOSE_WITHIN, &u64::MAX.to_le_bytes(), 0);
    assert_eq!(closed, Ok(Vec::new()));
    assert_eq!(node.call(TAKE_PACKET, &[], 1500), Ok(Vec::new()));
    assert_eq!(node.call(SET_CLOCK, &[0; 8], 0), Err(-1));
    let events = node.drain(4096);
    assert_eq!(
        events.last().map(|event| event.kind),
        Some(ENDPOINT_CLOSED.0)
    );
}

const OTHER_PEER: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";

fn node(protocols: &[&str]) -> Node {
    let config = Config::default().with(LISTEN, LOOPBACK);
    let config = protocols
        .iter()
        .fold(config, |config, name| config.with(PROTOCOL_KEY, name));
    config.open().expect("open")
}

/// The value of [`PROTOCOL_WITH`].
fn protocol(name: &str, auto_ack: bool, limit: Option<u32>) -> Vec<u8> {
    let mut value = Encoder::default();
    value.str(name).bool(auto_ack).option(limit, |out, limit| {
        out.u32(limit);
    });
    value.into_vec()
}

fn texts(fields: &mut Reader<'_>) -> Vec<String> {
    let list = fields.list(|item| item.str().map(str::to_owned));
    list.expect("a list of strings")
}

/// An address that takes packets and never answers, while the socket lives.
fn silent() -> (UdpSocket, String) {
    let socket = UdpSocket::bind("127.0.0.1:0").expect("bind");
    let port = socket.local_addr().expect("address").port();
    let address = format!("/ip4/127.0.0.1/udp/{port}/quic-v1/p2p/{OTHER_PEER}");
    (socket, address)
}

impl Node {
    fn connect_any(&self, addresses: &[&str]) -> Result<u64, i64> {
        let mut input = Encoder::default();
        input.list(addresses, |out, address| {
            out.str(address);
        });
        self.call(CONNECT_ANY, input.as_slice(), 8)
            .map(|id| u64_at(&id, 0))
    }
}

/// Two endpoints and the client's connection.
struct Pair {
    client: Node,
    client_conn: u64,
    server: Node,
    outer: Outer,
    unread: VecDeque<(Side, Event)>,
}

impl Pair {
    fn over(client: Node, server: Node) -> Self {
        Self {
            outer: Outer::over(&[&client, &server]),
            client,
            client_conn: 0,
            unread: VecDeque::new(),
            server,
        }
    }

    fn connect(client: Node, server: Node) -> Self {
        let mut pair = Self::over(client, server);
        pair.client.dial(&pair.server.address());
        let settled = pair.client_event(8);
        assert_ne!(settled.conn, 0, "{:?}", settled.payload);
        pair.client_conn = settled.conn;
        pair
    }

    /// Hands every event to `on` until it returns true, driving both. What
    /// was read after that event is kept for the next call.
    fn until(&mut self, mut on: impl FnMut(&Self, Side, &Event) -> bool) {
        let started = Instant::now();
        loop {
            while let Some((side, event)) = self.unread.pop_front() {
                if on(self, side, &event) {
                    return;
                }
            }
            assert!(started.elapsed() < GIVE_UP, "never happened");
            for (side, node) in [(Side::Client, &self.client), (Side::Server, &self.server)] {
                let events = node.drain(64 * 1024);
                self.unread
                    .extend(events.into_iter().map(|event| (side, event)));
            }
            if self.unread.is_empty() && self.client.idle() && self.server.idle() {
                self.outer.wait(&[&self.client, &self.server]);
            }
        }
    }

    fn event(&mut self, wanted: Side, kind: u32) -> Event {
        let mut found = None;
        self.until(|_, side, event| {
            if side == wanted && event.kind == kind {
                found = Some(Event {
                    payload: event.payload.clone(),
                    ..*event
                });
            }
            found.is_some()
        });
        found.expect("found")
    }

    fn client_event(&mut self, kind: u32) -> Event {
        self.event(Side::Client, kind)
    }

    fn server_event(&mut self, kind: u32) -> Event {
        self.event(Side::Server, kind)
    }

    /// Opens a stream from the client. Returns its encoded key there, and its
    /// key at the server.
    fn stream(&mut self, protocol: &str) -> (Vec<u8>, (u64, u64)) {
        let conn = self.client_conn;
        let ours = self.client.open_stream_on(conn, protocol).expect("open");
        let (mut ready, mut theirs) = (false, None);
        self.until(|_, side, event| {
            if event.kind == 2 {
                match side {
                    Side::Client => ready |= event.stream == ours,
                    Side::Server => theirs = Some((event.conn, event.stream)),
                }
            }
            ready && theirs.is_some()
        });
        let key = [conn.to_le_bytes(), ours.to_le_bytes()].concat();
        (key, theirs.expect("ready"))
    }

    fn server_address(&self) -> String {
        String::from_utf8(self.server.address()).expect("utf-8")
    }
}
