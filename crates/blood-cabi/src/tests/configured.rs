//! Endpoints opened from encoded settings: several addresses and protocols,
//! records of any size, and errors that say why.

use super::*;
use crate::control::{
    LAST_ERROR, NEXT_RECORD, OPEN_STREAM, PEER_READY, PROTOCOL as PROTOCOL_KEY, SEED,
};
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
                    1 | 16 => {}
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
                    1 | 16 => {}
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
    assert_eq!(events[0].kind, PEER_READY.0);
    let mut fields = Reader::new(&events[0].payload);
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
    let short = node.call(OPEN_STREAM, input.as_slice(), 7);
    assert_eq!(short, Err(code(Status::BufferTooSmall)));
    let first = node.open_stream_on(conn, "/a/1").expect("open");
    let second = node.open_stream_on(conn, "/a/1").expect("open");
    assert_eq!(second, first + 4, "the short call opened none");

    input.u8(0);
    let trailing = node.call(OPEN_STREAM, input.as_slice(), 8);
    assert_eq!(trailing, Err(code(Status::InvalidArgument)));
    assert_eq!(node.last_error(), "malformed input");
    let unknown = node.open_stream_on(conn, "/b/1");
    assert_eq!(unknown, Err(code(Status::Refused)));
    assert!(node.last_error().contains("/b/1"), "{}", node.last_error());
    let gone = node.open_stream_on(conn + 1, "/a/1");
    assert_eq!(gone, Err(code(Status::Gone)));
    for op in [0, 0x01ff, 0x02ff, 0x03ff, 0x0701, 0xffff_ffff] {
        assert_eq!(
            node.call(op, &[], 64),
            Err(code(Status::InvalidArgument)),
            "{op:#x}"
        );
        assert!(node.last_error().starts_with("unknown operation"));
    }
    assert_eq!(
        node.call(LAST_ERROR, &[], 3),
        Err(code(Status::BufferTooSmall))
    );
    assert!(node.last_error().starts_with("unknown operation"), "kept");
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

    let first = base().open().expect("open");
    let address = String::from_utf8(first.address()).expect("utf-8");
    let (taken, _) = address.split_once("/p2p/").expect("peer id");
    let again = Config::default().with(LISTEN, taken).open();
    let (status, message) = again.map(|_node| ()).expect_err("the port is taken");
    assert_eq!(status, code(Status::Refused), "{message}");

    let mut tiny = [0xff; 6];
    assert_eq!(host::open_config(&[1], &mut tiny), -3);
    assert_eq!(tiny, [2, 0, 0, 0, b'm', b'a'], "cut to fit");
    assert_eq!(host::open_config(&[1], &mut [0u8; 0]), -3);
}

/// Two configured endpoints and the client's connection.
struct Pair {
    client: Node,
    client_conn: u64,
    _server: Node,
}

impl Pair {
    fn connect(client: Node, server: Node) -> Self {
        let mut outer = Outer::over(&[&client, &server]);
        client.dial(&server.address());
        let started = Instant::now();
        loop {
            assert!(started.elapsed() < GIVE_UP, "never connected");
            server.drain(4096);
            let settled = client.drain(4096).into_iter().find(|event| event.kind == 8);
            if let Some(event) = settled {
                assert_ne!(event.conn, 0, "{:?}", event.payload);
                return Self {
                    client,
                    client_conn: event.conn,
                    _server: server,
                };
            }
            if client.idle() && server.idle() {
                outer.wait(&[&client, &server]);
            }
        }
    }
}
