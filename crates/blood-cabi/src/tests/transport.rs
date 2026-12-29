//! TCP beside QUIC, limits that bite, certificates and listener events.

use std::fs::File;
use std::process::Command;

use minip2p::{Multiaddr, PeerAddr};

use super::configured::Config;
use super::*;
use crate::batch::{Kind, Queue, Writer};
use crate::control::{DIAL_OUTCOME, IDENTIFIED, PEER_READY, PROTOCOL as PROTOCOL_KEY};
use crate::lane::OpenCause;
use crate::portable::ADDRESS;
use crate::transport::{
    self, BOUND_ADDRS, LISTEN, LISTEN_ADDRS, LISTEN_ADDRS_CHANGED, LISTEN_DEFAULT, LISTENER_FAILED,
    LISTENER_RECOVERED, QUIC_INTERFACE, QUIC_LIMITS, SET_WEBTRANSPORT_CERTIFICATE, TCP_CONFIG,
    WEBTRANSPORT_CERTIFICATE,
};
use crate::wire::{Encoder, Reader};

const TCP: &str = "/ip4/127.0.0.1/tcp/0";
const WEBTRANSPORT: &str = "/ip4/127.0.0.1/udp/0/quic-v1/webtransport";
const LEAF: &[u8] = include_bytes!("../../../../transports/quic/tests/fixtures/ca/localhost.pem");
const LEAF_KEY: &[u8] =
    include_bytes!("../../../../transports/quic/tests/fixtures/ca/localhost.key");
const CHAIN: &[u8] = include_bytes!("../../../../transports/quic/tests/fixtures/ca/chain.pem");
const CHAIN_KEY: &[u8] = include_bytes!("../../../../transports/quic/tests/fixtures/ca/chain.key");

/// An encoded setting whose optional fields are all absent but one.
fn only(field: usize, of: usize, value: &[u8]) -> Vec<u8> {
    let mut fields = vec![0; field];
    fields.push(1);
    fields.extend(value);
    fields.resize(fields.len() + of - field - 1, 0);
    fields
}

fn quic(field: usize, value: &[u8]) -> Vec<u8> {
    only(field, 15, value)
}

fn tcp(field: usize, value: &[u8]) -> Vec<u8> {
    only(field, 11, value)
}

fn pem(chain: &[u8], key: &[u8]) -> Vec<u8> {
    let mut fields = Encoder::default();
    fields.bytes(chain).bytes(key);
    fields.into_vec()
}

fn on(listen: &str) -> Config {
    Config::default()
        .with(LISTEN, listen)
        .with(PROTOCOL_KEY, PROTOCOL)
}

fn texts(node: &Node, op: u32) -> Vec<String> {
    let list = node.call(op, &[], 4096).expect("addresses");
    let mut list = Reader::new(&list);
    let texts = list.list(|item| item.str().map(str::to_owned));
    assert!(list.is_empty());
    texts.expect("a list of strings")
}

/// A client's stream to a server that may have others.
struct Link {
    client: Node,
    ours: (u64, u64),
    theirs: (u64, u64),
}

impl Link {
    fn open(client: Node, server: &Node, address: &str) -> Self {
        let mut outer = Outer::over(&[&client, server]);
        client.dial(address.as_bytes());
        let (mut ours, mut theirs) = (None, None);
        let mut outcome = None;
        let started = Instant::now();
        while ours.is_none() || theirs.is_none() {
            assert!(started.elapsed() < GIVE_UP, "never opened over {address}");
            for event in client.drain(4096) {
                match Kind(event.kind) {
                    DIAL_OUTCOME => outcome = Some(event.conn),
                    Kind(8) => {
                        assert_ne!(event.conn, 0, "{:?}", event.payload);
                        assert_eq!(outcome, Some(event.conn), "the outcome comes first");
                        client.open_stream(event.conn);
                    }
                    Kind(2) => ours = Some((event.conn, event.stream)),
                    Kind(1) | IDENTIFIED | PEER_READY => {}
                    _ => panic!("client got {event:?}"),
                }
            }
            for event in server.drain(4096) {
                match Kind(event.kind) {
                    Kind(2) => theirs = Some((event.conn, event.stream)),
                    Kind(1) | IDENTIFIED | PEER_READY => {}
                    _ => panic!("server got {event:?}"),
                }
            }
            let opening = ours.is_none() || theirs.is_none();
            if opening && client.idle() && server.idle() {
                outer.wait(&[&client, server]);
            }
        }
        Self {
            client,
            ours: ours.expect("client stream"),
            theirs: theirs.expect("server stream"),
        }
    }
}

/// Sends `size` bytes over every link at once and has the server return them.
///
/// A node is driven only once its descriptor is readable, its deadline has
/// passed or it was sent on: a missed wake stalls this. Returns how often the
/// server's descriptor woke it.
fn echo(server: &Node, links: &[Link], size: u32) -> usize {
    let nodes: Vec<&Node> = links
        .iter()
        .map(|link| &link.client)
        .chain([server])
        .collect();
    let mut outer = Outer::over(&nodes);
    let sent: Vec<Vec<u8>> = (0..links.len())
        .map(|link| (0..size).map(|n| (n % 251) as u8 ^ link as u8).collect())
        .collect();
    let mut unsent = sent.clone();
    let mut echoing = vec![Vec::new(); links.len()];
    let mut echoed = vec![Vec::new(); links.len()];
    let mut due = vec![true; nodes.len()];
    let mut woken = 0;
    let started = Instant::now();
    while echoed != sent {
        assert!(started.elapsed() < GIVE_UP, "the echo stalled");
        for (index, link) in links.iter().enumerate() {
            if !std::mem::take(&mut due[index]) {
                continue;
            }
            push(&link.client, link.ours, &mut unsent[index]);
            for event in link.client.drain(64 * 1024) {
                match Kind(event.kind) {
                    Kind(3) => {
                        link.client.consume(&event);
                        echoed[index].extend(event.payload);
                        due[index] = true;
                    }
                    Kind(6) => due[index] = true,
                    IDENTIFIED | PEER_READY => {}
                    _ => panic!("client got {event:?}"),
                }
            }
        }
        if std::mem::take(&mut due[links.len()]) {
            for event in server.drain(64 * 1024) {
                due[links.len()] |= matches!(event.kind, 3 | 6);
                if event.kind == 3 {
                    server.consume(&event);
                    let stream = (event.conn, event.stream);
                    let index = links.iter().position(|link| link.theirs == stream);
                    echoing[index.expect("a known stream")].extend(event.payload);
                }
            }
            for (link, bytes) in links.iter().zip(&mut echoing) {
                push(server, link.theirs, bytes);
            }
        }
        if !due.contains(&true) {
            if outer.wait(&nodes) {
                for event in &outer.events {
                    due[event.token().0] = true;
                }
                woken += usize::from(due[links.len()]);
            } else {
                due.fill(true);
            }
        }
    }
    woken
}

#[test]
fn a_tcp_echo_runs_on_the_descriptors_alone() {
    let server = on(TCP).open().expect("open");
    let address = texts(&server, LISTEN_ADDRS).remove(0);
    assert!(address.contains("/tcp/"), "{address}");
    let link = Link::open(on(TCP).open().expect("open"), &server, &address);
    let links = [link];
    assert!(echo(&server, &links, 1_000_000) > 0);

    let [link] = &links;
    server.drain(4096);
    link.client.drain(4096);
    while readable(&server) {
        server.drain(4096);
    }
    let sent = host::send(link.client.handle, link.ours.0, link.ours.1, b"x");
    assert_eq!(sent, 1);
    link.client.drain(4096);
    assert!(Outer::over(&[&server]).wait(&[&server]), "input woke it");
    let events = server.drain(4096);
    assert!(events.iter().any(|event| event.payload == b"x"));
}

#[test]
fn one_server_echoes_over_quic_and_tcp_at_the_same_time() {
    let server = on(LOOPBACK).with(LISTEN, TCP).open().expect("open");
    let addresses = texts(&server, LISTEN_ADDRS);
    assert_eq!(addresses.len(), 2);
    let links = [(LOOPBACK, "/quic-v1/"), (TCP, "/tcp/")].map(|(listen, transport)| {
        let address = addresses.iter().find(|address| address.contains(transport));
        let client = on(listen).open().expect("open");
        Link::open(client, &server, address.expect("bound"))
    });
    assert!(echo(&server, &links, 500_000) > 0);
}

#[test]
fn a_smaller_window_stalls_its_sender_until_credit_returns() {
    const TCP_WINDOW: u32 = 256 * 1024;
    const QUIC_WINDOW: u32 = 64 * 1024;
    /// More than what agreeing on the protocol takes of the window.
    const NEGOTIATION: usize = 256;
    for (listen, window, server) in [
        (
            TCP,
            TCP_WINDOW,
            on(TCP).with(TCP_CONFIG, tcp(4, &TCP_WINDOW.to_le_bytes())),
        ),
        (
            LOOPBACK,
            QUIC_WINDOW,
            on(LOOPBACK).with(QUIC_LIMITS, quic(8, &u64::from(QUIC_WINDOW).to_le_bytes())),
        ),
    ] {
        let window = window as usize;
        let server = server.open().expect("open");
        let address = texts(&server, LISTEN_ADDRS).remove(0);
        let link = Link::open(on(listen).open().expect("open"), &server, &address);
        let (conn, stream) = link.theirs;
        let consume = |bytes| host::consumed(server.handle, conn, stream, bytes);
        let mut outer = Outer::over(&[&link.client, &server]);
        let mut unsent = vec![7; 2 * window];
        let mut receive = |received: &mut usize, until: usize| {
            let started = Instant::now();
            while *received < until {
                assert!(started.elapsed() < GIVE_UP, "{received} over {listen}");
                push(&link.client, link.ours, &mut unsent);
                link.client.drain(64 * 1024);
                let data = server.drain(64 * 1024).into_iter();
                *received += data
                    .filter(|event| event.kind == 3)
                    .map(|event| event.payload.len())
                    .sum::<usize>();
                if link.client.idle() && server.idle() && *received < until {
                    outer.wait(&[&link.client, &server]);
                }
            }
        };
        let mut received = 0;
        receive(&mut received, window - NEGOTIATION);
        assert_eq!(consume(received + 1), Status::Refused.code());
        for _ in 0..3 {
            link.client.drain(64 * 1024);
            let trailing = server.drain(64 * 1024).into_iter();
            received += trailing
                .filter(|event| event.kind == 3)
                .map(|event| event.payload.len())
                .sum::<usize>();
        }
        assert!(received <= window, "{received} over {listen}");
        let first = received;
        assert_eq!(consume(first), 0, "the refused call returned nothing");
        receive(&mut received, 2 * window - 2 * NEGOTIATION);
        assert_eq!(consume(received - first), 0);
        assert_eq!(consume(1), Status::Refused.code());
    }
}

#[test]
fn a_full_tcp_endpoint_refuses_the_next_dial() {
    let server = on(TCP).open().expect("open");
    let other = on(TCP).open().expect("open");
    let client = on(TCP).with(TCP_CONFIG, tcp(0, &1u64.to_le_bytes()));
    let address = texts(&server, LISTEN_ADDRS).remove(0);
    let link = Link::open(client.open().expect("open"), &server, &address);
    link.client.dial(&other.address());
    let settled = link.client.drain(4096);
    let settled = settled.iter().find(|event| event.kind == 8);
    let settled = settled.expect("settled at once");
    assert_eq!(settled.conn, 0);
    let message = String::from_utf8_lossy(&settled.payload);
    assert!(message.contains("exhausted"), "{message}");
}

#[test]
fn settings_that_cannot_work_are_refused_by_name() {
    let zero = 0u64.to_le_bytes();
    let nan = f32::NAN.to_bits().to_le_bytes();
    for (config, text) in [
        (
            on(LOOPBACK).with(QUIC_LIMITS, quic(6, &zero)),
            "idle_timeout_ms",
        ),
        (
            on(LOOPBACK).with(QUIC_LIMITS, quic(14, &nan)),
            "time_threshold",
        ),
        (on(LOOPBACK).with(QUIC_LIMITS, quic(12, &[3])), "malformed"),
        (on(LOOPBACK).with(QUIC_LIMITS, [0; 14]), "malformed"),
        (on(LOOPBACK).with(QUIC_LIMITS, [0; 16]), "malformed"),
        (on(TCP).with(TCP_CONFIG, [0; 10]), "malformed"),
        (on(TCP).with(TCP_CONFIG, [0; 12]), "malformed"),
        (
            on(TCP).with(TCP_CONFIG, tcp(4, &[1, 0, 0, 0])),
            "receive_window",
        ),
        (
            on(TCP).with(TCP_CONFIG, [0; 11]).with(TCP_CONFIG, [0; 11]),
            "0x0204: given twice",
        ),
        (on(TCP).with(LISTEN_DEFAULT, [1]), "malformed"),
        (on(LOOPBACK).with(LISTEN_DEFAULT, []), "ip4"),
        (
            on(LOOPBACK).with(WEBTRANSPORT_CERTIFICATE, pem(LEAF, LEAF_KEY)),
            "webtransport",
        ),
        (
            on(WEBTRANSPORT).with(WEBTRANSPORT_CERTIFICATE, pem(LEAF, LEAF)),
            "PRIVATE KEY",
        ),
        (
            on(WEBTRANSPORT).with(WEBTRANSPORT_CERTIFICATE, pem(LEAF, CHAIN_KEY)),
            "does not match",
        ),
    ] {
        let (status, message) = config.open().map(|_node| ()).expect_err(text);
        assert!(message.contains(text), "{message:?} has no {text:?}");
        assert_eq!(status, Status::InvalidArgument.code().into(), "{message}");
    }
}

#[test]
fn the_default_listener_serves_both_families_and_names_what_it_bound() {
    let node = Config::default().with(LISTEN_DEFAULT, []).open();
    let node = node.expect("open");
    let bound = texts(&node, BOUND_ADDRS);
    assert_eq!(bound.len(), 2, "{bound:?}");
    assert!(bound[0].starts_with("/ip4/0.0.0.0/udp/"), "{bound:?}");
    assert!(bound[1].starts_with("/ip6/::/udp/"), "{bound:?}");
    let dialable: Vec<String> = bound
        .iter()
        .map(|address| format!("{address}/p2p/{}", node.own_id()))
        .collect();
    assert_eq!(texts(&node, LISTEN_ADDRS), dialable);
}

#[test]
fn a_certificate_is_swapped_only_for_one_that_works() {
    let swap = |node: &Node, fields: &[u8]| node.call(SET_WEBTRANSPORT_CERTIFICATE, fields, 0);
    let refused = |status: Status| Err(i64::from(status.code()));
    let derived = on(WEBTRANSPORT).open().expect("open");
    assert!(texts(&derived, LISTEN_ADDRS)[0].contains("/certhash/"));
    let fields = pem(CHAIN, CHAIN_KEY);
    assert_eq!(swap(&derived, &fields), refused(Status::Refused));
    assert!(derived.last_error().contains("no CA-signed"));

    let signed = on(LOOPBACK)
        .with(LISTEN, WEBTRANSPORT)
        .with(WEBTRANSPORT_CERTIFICATE, pem(LEAF, LEAF_KEY))
        .open()
        .expect("open");
    let addresses = texts(&signed, LISTEN_ADDRS);
    assert!(addresses[1].contains("/webtransport/p2p/"), "{addresses:?}");
    let trailing = [&fields[..], &[0]].concat();
    for (fields, text) in [
        (trailing, "malformed"),
        (pem(LEAF, CHAIN_KEY), "does not match"),
        (pem(b"", CHAIN_KEY), "CERTIFICATE"),
    ] {
        assert_eq!(swap(&signed, &fields), refused(Status::InvalidArgument));
        assert!(
            signed.last_error().contains(text),
            "{}",
            signed.last_error()
        );
    }
    assert_eq!(swap(&signed, &fields), Ok(Vec::new()));
    assert_eq!(texts(&signed, LISTEN_ADDRS), addresses);
}

#[test]
fn a_portable_endpoint_takes_tcp_limits_but_no_quic_ones() {
    let portable = || {
        Config::default()
            .with(ADDRESS, "10.0.0.1/24")
            .with(LISTEN, "/ip4/10.0.0.1/tcp/4001")
    };
    for (key, value) in [
        (LISTEN_DEFAULT, Vec::new()),
        (QUIC_LIMITS, vec![0; 15]),
        (WEBTRANSPORT_CERTIFICATE, pem(LEAF, LEAF_KEY)),
        (QUIC_INTERFACE, b"lo".to_vec()),
    ] {
        let refused = portable().with(key, value).open().map(|_node| ());
        let (status, message) = refused.expect_err("refused");
        assert_eq!(status, Status::InvalidArgument.code().into());
        assert!(message.contains("portable"), "{message}");
    }
    let bad = portable().with(TCP_CONFIG, tcp(4, &[1, 0, 0, 0])).open();
    let (_, message) = bad.map(|_node| ()).expect_err("refused");
    assert!(message.contains("receive_window"), "{message}");
    let node = portable().with(TCP_CONFIG, tcp(4, &(256u32 * 1024).to_le_bytes()));
    let node = node.open().expect("open");
    let swap = node.call(SET_WEBTRANSPORT_CERTIFICATE, &pem(LEAF, LEAF_KEY), 0);
    assert_eq!(swap, Err(Status::InvalidArgument.code().into()));
    assert_eq!(texts(&node, BOUND_ADDRS), ["/ip4/10.0.0.1/tcp/4001"]);
}

#[test]
fn quic_interface_validates_settings_and_reports_unavailable_interfaces() {
    let invalid = Status::InvalidArgument.code().into();
    let refused = Status::Refused.code().into();
    let other = OpenCause::Other as u8;
    let unavailable = OpenCause::InterfaceUnavailable as u8;

    for (config, expected_text) in [
        (
            on(LOOPBACK)
                .with(QUIC_INTERFACE, "lo")
                .with(QUIC_INTERFACE, "lo"),
            "0x0206: given twice",
        ),
        (on(LOOPBACK).with(QUIC_INTERFACE, [0xff]), "0x0206:"),
        (on(LOOPBACK).with(QUIC_INTERFACE, ""), "empty"),
        (on(LOOPBACK).with(QUIC_INTERFACE, "lo\0bad"), "NUL"),
        (on(TCP).with(QUIC_INTERFACE, "lo"), "QUIC"),
    ] {
        let (status, message, cause) = config.refusal();
        assert_eq!((status, cause), (invalid, other), "{message}");
        assert!(
            message.contains(expected_text),
            "{message:?} has no {expected_text:?}"
        );
    }

    let (status, message, cause) = on(LOOPBACK)
        .with(QUIC_INTERFACE, "minip2p_no_such_if0")
        .refusal();
    assert_eq!((status, cause), (refused, unavailable), "{message}");
    assert!(message.contains("minip2p_no_such_if0"), "{message}");

    #[cfg(target_os = "linux")]
    {
        let server = on(LOOPBACK)
            .with(QUIC_INTERFACE, "lo")
            .open()
            .expect("open");
        let address = texts(&server, LISTEN_ADDRS).remove(0);
        let client = on(LOOPBACK)
            .with(QUIC_INTERFACE, "lo")
            .open()
            .expect("open");
        let link = Link::open(client, &server, &address);
        let _ = echo(&server, &[link], 4096);
    }
}

/// The one record `push` queues, as a caller gets it.
fn pushed(push: impl FnOnce(&mut Queue)) -> Event {
    let mut queue = Queue::new();
    push(&mut queue);
    let mut record = queue.pop_front().expect("a record");
    assert!(queue.is_empty());
    let mut out = vec![0; record.size()];
    assert!(Writer::new(&mut out[..]).record(&mut record));
    let mut events = decode(&out);
    assert_eq!(events.len(), 1);
    events.remove(0)
}

#[test]
fn a_changed_listen_set_is_reported_whole() {
    let node = on(LOOPBACK).with(LISTEN, TCP).open().expect("open");
    let expected = texts(&node, LISTEN_ADDRS);
    let addresses: Vec<PeerAddr> = expected
        .iter()
        .map(|address| address.parse().expect("a peer address"))
        .collect();
    let event = pushed(|queue| transport::push_listen_addrs_changed(&addresses, queue));
    let place = (event.kind, event.conn, event.stream);
    assert_eq!(place, (LISTEN_ADDRS_CHANGED.0, 0, NO_STREAM));
    let mut fields = Reader::new(&event.payload);
    let texts = fields.list(|item| item.str().map(str::to_owned));
    assert_eq!(texts, Ok(expected));
    assert!(fields.is_empty());

    let address: Multiaddr = TCP.parse().expect("an address");
    let event = pushed(|queue| transport::push_listener_recovered(&address, queue));
    assert_eq!(event.kind, LISTENER_RECOVERED.0);
    assert_eq!(Reader::new(&event.payload).str(), Ok(TCP));
}

const IN_CHILD: &str = "MINIP2P_BLOOD_CABI_NO_DESCRIPTORS";

/// Whether an `accept` that finds no free descriptor drops the connection it
/// was for. Linux takes the descriptor first and leaves the connection queued
/// for the retry; XNU dequeues the connection first and then aborts it, so
/// that peer has to dial again.
const FAILED_ACCEPT_DROPS_THE_PEER: bool = cfg!(target_vendor = "apple");

/// Runs alone in a child process, since it takes every descriptor there is.
///
/// Only an accepted connection proves the listener recovered. The client dials
/// again just when its dial failed, so where the connection stays queued the
/// listener's own retry has to find it.
#[test]
fn a_listener_out_of_descriptors_says_so_and_recovers() {
    let name = "tests::transport::a_listener_out_of_descriptors_says_so_and_recovers";
    if std::env::var_os(IN_CHILD).is_none() {
        let output = Command::new("sh")
            .args(["-c", "ulimit -n 64 && exec \"$0\" \"$@\""])
            .arg(std::env::current_exe().expect("this test"))
            .args(["--exact", name, "--nocapture"])
            .env(IN_CHILD, "1")
            .output()
            .expect("run the child");
        assert!(output.status.success(), "{output:?}");
        assert!(String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        return;
    }
    let server = on(TCP).open().expect("open");
    let client = on(TCP).open().expect("open");
    let mut outer = Outer::over(&[&client, &server]);
    server.drain(4096);
    let mut dial = client.dial(&server.address());
    client.drain(4096);
    let taken: Vec<File> = std::iter::from_fn(|| File::open("/dev/null").ok()).collect();
    let bound = texts(&server, BOUND_ADDRS).remove(0);
    let mut taken = Some(taken);
    let mut seen = Vec::new();
    let mut failed_dials = 0;
    let mut connected = false;
    let started = Instant::now();
    while !connected || !seen.contains(&LISTENER_RECOVERED.0) {
        assert!(
            started.elapsed() < GIVE_UP,
            "saw only {seen:?}, {failed_dials} failed dials, connected: {connected}"
        );
        for event in client.drain(4096) {
            if Kind(event.kind) != Kind(8) {
                continue;
            }
            assert_eq!(event.stream, dial, "the latest dial settled");
            connected = event.conn != 0;
            if !connected {
                assert_eq!(seen, [LISTENER_FAILED.0], "{event:?}");
                failed_dials += 1;
                dial = client.dial(&server.address());
            }
        }
        for event in server.drain(4096) {
            if ![LISTENER_FAILED.0, LISTENER_RECOVERED.0].contains(&event.kind) {
                continue;
            }
            seen.push(event.kind);
            let mut fields = Reader::new(&event.payload);
            assert_eq!(fields.str(), Ok(bound.as_str()));
            if event.kind == LISTENER_FAILED.0 {
                let message = fields.str().expect("a message");
                assert!(message.contains("accepting a connection"), "{message}");
                assert_eq!((fields.u8(), fields.u8()), (Ok(5), Ok(0)), "I/O, other");
                taken = None;
            }
            assert!(fields.is_empty());
        }
        if client.idle() && server.idle() {
            outer.wait(&[&client, &server]);
        }
    }
    assert!(taken.is_none());
    assert_eq!(seen, [LISTENER_FAILED.0, LISTENER_RECOVERED.0]);
    assert_eq!(failed_dials, usize::from(FAILED_ACCEPT_DROPS_THE_PEER));
}
