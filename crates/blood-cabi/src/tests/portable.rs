//! Endpoints whose packets and clock the test moves: nothing here sleeps.

use super::configured::Config;
use super::*;
use crate::control::PROTOCOL as PROTOCOL_KEY;
use crate::portable::{ADDRESS, MTU, PUT_PACKET, SET_CLOCK, TAKE_PACKET};
use crate::transport::LISTEN;

fn node(address: &str) -> Node {
    Config::default()
        .with(ADDRESS, format!("{address}/24"))
        .with(LISTEN, format!("/ip4/{address}/tcp/4001"))
        .with(PROTOCOL_KEY, PROTOCOL)
        .open()
        .expect("open")
}

/// Moves every packet `from` has sent to `to`, and returns how many.
fn deliver(from: &Node, to: &Node) -> usize {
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
    let short = node.call(TAKE_PACKET, &[], MTU - 1);
    assert_eq!(short, Err(Status::BufferTooSmall.code().into()));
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
