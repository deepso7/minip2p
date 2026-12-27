//! Endpoints whose packets and clock the test moves: nothing here sleeps.

use super::configured::Config;
use super::*;
use crate::control::PROTOCOL as PROTOCOL_KEY;
use crate::nat::{CIRCUIT_MAX_FRAME_LEN, CIRCUIT_PQ_KEX};
use crate::portable::{
    ADDRESS, LINK, LISTEN_ON, MAX_ADDRESS, MDNS_BUFFERS, MTU, PUT_PACKET, SET_CLOCK, SOCKETS,
    TAKE_PACKET,
};
use crate::transport::{LISTEN, LISTEN_ADDRS, TCP_CONFIG};
use crate::wire::{Encoder, Reader};

fn node(address: &str) -> Node {
    Config::default()
        .with(ADDRESS, format!("{address}/24"))
        .with(LISTEN, format!("/ip4/{address}/tcp/4001"))
        .with(PROTOCOL_KEY, PROTOCOL)
        .open()
        .expect("open")
}

/// Moves every packet `from` has sent to `to`, and returns how many.
pub(super) fn deliver(from: &Node, to: &Node) -> usize {
    let mut moved = 0;
    loop {
        let packet = from.call(TAKE_PACKET, &[], MTU).expect("take");
        if packet.is_empty() {
            return moved;
        }
        to.call(PUT_PACKET, &packet, 0).expect("put");
        moved += 1;
    }
}

#[test]
fn two_endpoints_talk_through_the_callers_hands_on_a_manual_clock() {
    let (client, server) = (node("10.0.0.1"), node("10.0.0.2"));
    client.dial(&server.address());
    let mut received = Vec::new();
    let mut peer = None;
    for now in 0..10_000u64 {
        for node in [&client, &server] {
            node.call(SET_CLOCK, &now.to_le_bytes(), 0).expect("clock");
        }
        for event in client.drain(4096) {
            match event.kind {
                8 => {
                    assert_ne!(event.conn, 0, "{:?}", event.payload);
                    peer = client.peer_id(event.conn).ok();
                    client.open_stream(event.conn);
                }
                2 => {
                    let sent = host::send(client.handle, event.conn, event.stream, b"hello");
                    assert_eq!(sent, 5);
                }
                _ => {}
            }
        }
        for event in server.drain(4096) {
            if event.kind == 3 {
                server.consume(&event);
                received.extend(event.payload);
            }
        }
        deliver(&client, &server);
        deliver(&server, &client);
        if received == b"hello" {
            break;
        }
    }
    assert_eq!(received, b"hello");
    assert_eq!(peer, Some(server.own_id()));
    let back = client.call(SET_CLOCK, &[0; 8], 0);
    assert_eq!(back, Err(Status::InvalidArgument.code().into()));
    assert_eq!(client.last_error(), "the clock can't go back");
}

#[test]
fn a_portable_endpoint_has_no_descriptor_and_bounded_packets() {
    let node = node("10.0.0.1");
    assert_eq!(host::fd(node.handle), Status::Refused.code());
    let refused = Err(Status::InvalidArgument.code().into());
    assert_eq!(node.call(PUT_PACKET, &[], 0), refused);
    assert_eq!(node.call(PUT_PACKET, &[0; MTU + 1], 0), refused);
    let accepted = (0..1000)
        .take_while(|_| node.call(PUT_PACKET, &[0; 20], 0).is_ok())
        .count();
    assert_eq!(accepted, 256);
    node.drain(4096);
    node.call(PUT_PACKET, &[0; 20], 0).expect("room again");
    assert_eq!(
        node.call(TAKE_PACKET, &[], 0),
        Ok(Vec::new()),
        "nothing yet"
    );
    let peer = Node::open_with(1, LOOPBACK).own_id();
    node.dial(format!("/ip4/10.0.0.2/tcp/4001/p2p/{peer}").as_bytes());
    node.drain(4096);
    let short = node.call(TAKE_PACKET, &[], 1);
    assert_eq!(short, Err(Status::BufferTooSmall.code().into()));
    let packet = node.call(TAKE_PACKET, &[], MTU).expect("still there");
    assert_eq!(packet.first(), Some(&0x45), "an IPv4 packet");
}

#[test]
fn a_portable_endpoint_stays_on_its_thread_and_ends_with_it() {
    let node = node("10.0.0.1");
    let handle = node.handle;
    let elsewhere = thread::spawn(move || {
        let mut out = [0; 280];
        let polled = host::poll_batch(handle, &mut out[..]);
        (polled, host::close(handle))
    });
    let wrong = Status::WrongThread.code();
    assert_eq!(elsewhere.join().expect("no panic"), (wrong, wrong));
    assert_eq!(host::pending(handle), 0, "still open here");

    let left =
        thread::spawn(|| std::mem::ManuallyDrop::new(super::portable::node("10.0.0.3")).handle);
    let left = left.join().expect("no panic");
    assert_eq!(host::close(left), Status::BadHandle.code());

    assert_eq!(host::run_inside(handle, || panic!("staged")), -2);
    assert_eq!(host::pending(handle), Status::Panicked.code());
    assert_eq!(host::close(handle), 0);
    assert_eq!(host::close(handle), Status::BadHandle.code());
}

fn link(mtu: u32, packets: u32) -> Vec<u8> {
    let mut value = Encoder::default();
    value.u32(mtu).u32(packets);
    value.into_vec()
}

fn sockets(buffer: u32, max: u32, first_port: u16, last_port: u16) -> Vec<u8> {
    let mut value = Encoder::default();
    value.u32(buffer).u32(buffer).u32(1).u32(max).bool(false);
    value.raw(&first_port.to_le_bytes());
    value.raw(&last_port.to_le_bytes());
    value.into_vec()
}

#[test]
fn settings_shape_the_link_and_its_sockets() {
    let node = Config::default()
        .with(ADDRESS, "10.0.0.1/24")
        .with(LINK, link(576, 2))
        .with(SOCKETS, sockets(1024, 2, 5000, 5001))
        .with(LISTEN, "/ip4/10.0.0.1/tcp/0")
        .open()
        .expect("open");
    let refused = Err(Status::InvalidArgument.code().into());
    assert_eq!(node.call(PUT_PACKET, &[0; 577], 0), refused);
    for _ in 0..2 {
        node.call(PUT_PACKET, &[0; 576], 0).expect("room");
    }
    let full = Err(Status::Refused.code().into());
    assert_eq!(node.call(PUT_PACKET, &[0; 20], 0), full);

    let own = node.own_id();
    let bound = node.call(LISTEN_ON, b"/ip4/10.0.0.1/tcp/0", MAX_ADDRESS);
    let bound = String::from_utf8(bound.expect("listens")).expect("utf-8");
    let on = |port| format!("/ip4/10.0.0.1/tcp/{port}/p2p/{own}");
    assert_eq!(bound, on(5001), "drawn from the ports it may use");
    let list = node.call(LISTEN_ADDRS, &[], 512).expect("addresses");
    let list = Reader::new(&list).list(|item| item.str().map(str::to_owned));
    assert_eq!(list, Ok(vec![on(5000), bound]));
    let elsewhere = node.call(LISTEN_ON, b"/ip4/10.0.0.9/tcp/1", MAX_ADDRESS);
    assert_eq!(elsewhere, full, "{}", node.last_error());
}

#[test]
fn settings_that_cannot_work_are_named_and_none_panics() {
    let v4 = || Config::default().with(ADDRESS, "10.0.0.1/24");
    let v6 = || Config::default().with(ADDRESS, "fd00::1/64");
    let buffers = [link(1, 1), vec![1, 0, 0, 0]].concat();
    for (config, says) in [
        (Config::default().with(ADDRESS, "10.0.0.1"), "prefix length"),
        (Config::default().with(ADDRESS, "224.0.0.1/24"), "unicast"),
        (Config::default().with(ADDRESS, "0.0.0.0/0"), "unicast"),
        (Config::default().with(ADDRESS, "::/0"), "unicast"),
        (
            v4().with(ADDRESS, "10.0.0.2/24")
                .with(ADDRESS, "10.0.0.3/24"),
            "too many",
        ),
        (
            Config::default().with(LINK, link(1500, 1)),
            "address comes first",
        ),
        (
            Config::default().with(MDNS_BUFFERS, &buffers),
            "address comes first",
        ),
        (v4().with(LINK, link(575, 1)), "between 576"),
        (v6().with(LINK, link(1279, 1)), "between 1280"),
        (v4().with(LINK, link(65_536, 1)), "65535"),
        (v4().with(LINK, link(1500, 0)), "at least 1"),
        (v4().with(LINK, [0; 3]), "malformed"),
        (v4().with(SOCKETS, sockets(1024, 2, 2, 1)), "range"),
        (v4().with(SOCKETS, sockets(1024, 2, 0, 9)), "range"),
        (v4().with(SOCKETS, sockets(u32::MAX, 2, 1, 9)), "1 GiB"),
        (v4().with(MDNS_BUFFERS, &buffers), "isn't on"),
        (
            v4().with(CIRCUIT_MAX_FRAME_LEN, [0; 4]),
            "CircuitLimits::yamux",
        ),
        (v4().with(CIRCUIT_PQ_KEX, [1]), "CircuitLimits::pq_kex"),
        (v4().with(LISTEN, "/ip4/10.0.0.7/tcp/1"), "10.0.0.7"),
        (v4().with(LISTEN, "/ip4/10.0.0.1/udp/1/quic-v1"), "quic-v1"),
    ] {
        let (status, detail) = config.open().err().expect("refused");
        assert_eq!(status, Status::InvalidArgument.code().into(), "{detail}");
        assert!(detail.contains(says), "{detail:?} lacks {says:?}");
    }
}

#[test]
fn the_clock_takes_the_time_of_day_and_stays_in_range() {
    let node = node("10.0.0.1");
    let clock = |fields: &[u64]| {
        let input: Vec<u8> = fields
            .iter()
            .flat_map(|field| field.to_le_bytes())
            .collect();
        node.call(SET_CLOCK, &input, 0).map(drop)
    };
    assert_eq!(clock(&[5]), Ok(()));
    assert_eq!(clock(&[5, 1_800_000_000]), Ok(()), "the same time again");
    let refused = Err(Status::InvalidArgument.code().into());
    assert_eq!(clock(&[4]), refused);
    assert_eq!(clock(&[u64::MAX]), refused);
    assert_eq!(clock(&[6, 1, 1]), refused);
    assert_eq!(clock(&[]), refused);
}

#[test]
fn an_idle_endpoint_waits_for_packets_alone() {
    let node = node("10.0.0.1");
    while !node.drain(4096).is_empty() {}
    assert_eq!(host::deadline_ms(node.handle), -1);
    node.call(PUT_PACKET, &[0; 20], 0).expect("room");
    assert_eq!(host::deadline_ms(node.handle), 0, "a packet is waiting");
}

/// What opening a stream for [`PROTOCOL`] takes from its window.
const NEGOTIATION: &[u8] = b"\x13/multistream/1.0.0\n\x08/echo/1\n";

/// The bytes of its window that a server with these TCP limits, which returns
/// no credit, gets from an eager client. It stops well after `window` bytes.
fn filled_window(tcp_config: &[u8], window: usize) -> usize {
    let client = node("10.0.0.1");
    let server = Config::default()
        .with(ADDRESS, "10.0.0.2/24")
        .with(LISTEN, "/ip4/10.0.0.2/tcp/4001")
        .with(PROTOCOL_KEY, PROTOCOL)
        .with(TCP_CONFIG, tcp_config)
        .open()
        .expect("open");
    client.dial(&server.address());
    let (mut stream, mut received, mut quiet) = (None, NEGOTIATION.len(), 0);
    for now in 0..20_000u64 {
        for node in [&client, &server] {
            node.call(SET_CLOCK, &now.to_le_bytes(), 0).expect("clock");
        }
        for event in client.drain(4096) {
            match event.kind {
                8 => {
                    client.open_stream(event.conn);
                }
                2 => stream = Some((event.conn, event.stream)),
                _ => {}
            }
        }
        if let Some((conn, stream)) = stream {
            assert!(host::send(client.handle, conn, stream, &[7; 65_536]) >= 0);
        }
        let data = server.drain(4096).into_iter();
        received += data
            .filter(|event| event.kind == 3)
            .map(|event| event.payload.len())
            .sum::<usize>();
        deliver(&client, &server);
        deliver(&server, &client);
        if received >= window {
            quiet += 1;
        }
        if quiet > 500 {
            break;
        }
    }
    received
}

#[test]
fn tcp_limits_start_from_the_portable_defaults() {
    const KIB: usize = 1024;
    let max_connections = [&[1][..], &8u64.to_le_bytes(), &[0; 10]].concat();
    assert_eq!(filled_window(&max_connections, 256 * KIB), 256 * KIB);
    let window = [&[0; 4][..], &[1], &(512u32 * 1024).to_le_bytes(), &[0; 6]].concat();
    assert_eq!(filled_window(&window, 512 * KIB), 512 * KIB);
}

#[test]
fn an_endpoint_that_listens_nowhere_can_dial() {
    let client = Config::default()
        .with(ADDRESS, "10.0.0.1/24")
        .with(PROTOCOL_KEY, PROTOCOL)
        .open()
        .expect("open");
    let server = node("10.0.0.2");
    assert_eq!(client.address(), Vec::<u8>::new());
    let listed = client.call(LISTEN_ADDRS, &[], 512);
    assert_eq!(listed, Err(Status::Refused.code().into()));
    client.dial(&server.address());
    let mut received = Vec::new();
    for now in 0..10_000u64 {
        for node in [&client, &server] {
            node.call(SET_CLOCK, &now.to_le_bytes(), 0).expect("clock");
        }
        for event in client.drain(4096) {
            match event.kind {
                8 => {
                    client.open_stream(event.conn);
                }
                2 => {
                    host::send(client.handle, event.conn, event.stream, b"hello");
                }
                _ => {}
            }
        }
        let data = server.drain(4096).into_iter();
        received.extend(
            data.filter(|event| event.kind == 3)
                .flat_map(|event| event.payload),
        );
        deliver(&client, &server);
        deliver(&server, &client);
        if !received.is_empty() {
            break;
        }
    }
    assert_eq!(received, b"hello");
    let bound = client.call(LISTEN_ON, b"/ip4/10.0.0.1/tcp/4001", MAX_ADDRESS);
    let first = bound.expect("listens");
    assert_eq!(client.address(), first);
    let bound = client.call(LISTEN_ON, b"/ip4/10.0.0.1/tcp/4002", MAX_ADDRESS);
    let second = bound.expect("listens");
    assert_eq!(client.address(), first, "still the first one");
    let list = client.call(LISTEN_ADDRS, &[], 512).expect("addresses");
    let list = Reader::new(&list).list(|item| item.str().map(|text| text.as_bytes().to_vec()));
    assert_eq!(list, Ok(vec![first, second]));
}
