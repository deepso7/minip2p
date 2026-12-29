//! Linux network-namespace integration tests for QUIC interface pinning (#705).
//!
//! Spins up isolated `client`, `peer`, and `vpn` network namespaces linked by
//! `lan0` and `vpn0` veth pairs, runs every `QuicTransport` node unprivileged
//! as [`NODE_USER`], and captures raw packets on `lan0` and `vpn0` with
//! `AF_PACKET` observers to prove zero leakage across routing-policy rules,
//! blackholes, mid-connection route changes, retry queues, stateless Retry
//! replies, hole-punch datagrams, IPv6 ULA, bridge-port notifications, admin
//! down/up, and interface deletion/recreation.
//!
//! Needs root to create network namespaces, so every test is `#[ignore]`:
//!
//! ```text
//! CARGO_TARGET_X86_64_UNKNOWN_LINUX_GNU_RUNNER="sudo -E" \
//!   cargo test -p minip2p-quic --test netns -- --ignored
//! ```

#![cfg(target_os = "linux")]

use std::cell::RefCell;
use std::fs::File;
use std::io::{BufRead, BufReader, Read};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr, UdpSocket};
use std::process::{Child, Command, Stdio};
use std::sync::atomic::{AtomicU32, Ordering};
use std::sync::mpsc::{Receiver, channel};
use std::time::{Duration, Instant};

use minip2p_core::platform::{Clock, IoErrorKind, StdClock};
use minip2p_core::{Multiaddr, PeerAddr, PeerId};
use minip2p_quic::{QuicBindError, QuicLimits, QuicNodeConfig, QuicTransport};
use minip2p_transport::{Bytes, SharedPoll, Transport, TransportError, TransportEvent};
use socket2::{Domain, Protocol, Socket, Type};

const PROGRAM_ENV: &str = "MINIP2P_QUIC_NETNS_PROGRAM";
const PATIENCE: Duration = Duration::from_secs(15);
const NODE_USER: u32 = 65_534;
const ROOT: u32 = 0;

const CLIENT_V4: &str = "192.168.5.10";
const PEER_V4: &str = "192.168.5.20";
const CLIENT_VPN_V4: &str = "10.99.0.10";
const VPN_GW_V4: &str = "10.99.0.20";

const CLIENT_V6: &str = "fd77:0:0:1::10";
const PEER_V6: &str = "fd77:0:0:1::20";
const CLIENT_VPN_V6: &str = "fd77:0:0:2::10";
const VPN_GW_V6: &str = "fd77:0:0:2::20";

const QUIC_PORT: u16 = 4001;
const SENTINEL_PORT: u16 = 9999;

/// Reads the coordination command placed on `lo`'s interface alias.
fn lo_alias() -> String {
    std::fs::read_to_string("/sys/class/net/lo/ifalias")
        .map(|s| s.trim().to_owned())
        .unwrap_or_default()
}

fn wait_for_alias(expected: &str) {
    let deadline = Instant::now() + PATIENCE;
    while Instant::now() < deadline {
        if lo_alias() == expected {
            return;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    assert_eq!(lo_alias(), expected, "timed out waiting for alias");
}

fn quic_multiaddr(ip: IpAddr, port: u16) -> Multiaddr {
    match ip {
        IpAddr::V4(v4) => format!("/ip4/{v4}/udp/{port}/quic-v1"),
        IpAddr::V6(v6) => format!("/ip6/{v6}/udp/{port}/quic-v1"),
    }
    .parse()
    .expect("valid quic multiaddr")
}

fn peer_addr(ip: IpAddr, port: u16, peer_id: PeerId) -> PeerAddr {
    PeerAddr::new(quic_multiaddr(ip, port), peer_id).expect("valid peer addr")
}

fn bind_transport(
    bind_ip: IpAddr,
    port: u16,
    interface: Option<&str>,
    require_address_validation: bool,
) -> Result<QuicTransport, QuicBindError> {
    let limits = QuicLimits {
        require_address_validation,
        stream_receive_window: 4 * 1024 * 1024,
        ..QuicLimits::default()
    };
    let mut config = QuicNodeConfig::generate().with_limits(limits);
    if let Some(iface) = interface {
        config = config.with_interface(iface);
    }
    QuicTransport::bind(config, &[quic_multiaddr(bind_ip, port)])
}

/// Captures every non-loopback IPv4/IPv6 UDP packet in this namespace.
fn run_observer() {
    let every_protocol = Protocol::from(i32::from(3u16.to_be()));
    let mut socket =
        Socket::new(Domain::PACKET, Type::DGRAM, Some(every_protocol)).expect("packet socket");
    eprintln!("ready");
    let mut buf = [0u8; 9_000];
    loop {
        let len = socket.read(&mut buf).expect("packet read");
        let Some((src, dst, payload)) = buf.get(..len).and_then(parse_udp_packet) else {
            continue;
        };
        if src.ip().is_loopback() || dst.ip().is_loopback() {
            continue;
        }
        if dst.port() == SENTINEL_PORT
            && let Some(tag) = payload.strip_prefix(b"sentinel:")
        {
            eprintln!("sentinel {}", String::from_utf8_lossy(tag));
            continue;
        }
        eprintln!("udp {src} {dst} {}", payload.len());
    }
}

/// Parses an IPv4 or IPv6 UDP packet without IP options/extension headers.
fn parse_udp_packet(packet: &[u8]) -> Option<(SocketAddr, SocketAddr, &[u8])> {
    let version = packet.first()? >> 4;
    let (proto, src_ip, dst_ip, udp) = if version == 4 {
        let ihl = usize::from(packet.first()? & 0x0f) * 4;
        if ihl < 20 {
            return None;
        }
        let src: [u8; 4] = packet.get(12..16)?.try_into().ok()?;
        let dst: [u8; 4] = packet.get(16..20)?.try_into().ok()?;
        (
            *packet.get(9)?,
            IpAddr::V4(Ipv4Addr::from(src)),
            IpAddr::V4(Ipv4Addr::from(dst)),
            packet.get(ihl..)?,
        )
    } else if version == 6 {
        let src: [u8; 16] = packet.get(8..24)?.try_into().ok()?;
        let dst: [u8; 16] = packet.get(24..40)?.try_into().ok()?;
        (
            *packet.get(6)?,
            IpAddr::V6(Ipv6Addr::from(src)),
            IpAddr::V6(Ipv6Addr::from(dst)),
            packet.get(40..)?,
        )
    } else {
        return None;
    };
    if proto != 17 {
        return None;
    }
    let src_port = u16::from_be_bytes(udp.get(0..2)?.try_into().ok()?);
    let dst_port = u16::from_be_bytes(udp.get(2..4)?.try_into().ok()?);
    Some((
        SocketAddr::new(src_ip, src_port),
        SocketAddr::new(dst_ip, dst_port),
        udp.get(8..)?,
    ))
}

fn run_sentinel(target: SocketAddr, tag: &str) {
    let bind: SocketAddr = if target.is_ipv6() {
        SocketAddr::new(IpAddr::V6(Ipv6Addr::UNSPECIFIED), 0)
    } else {
        SocketAddr::new(IpAddr::V4(Ipv4Addr::UNSPECIFIED), 0)
    };
    let sock = UdpSocket::bind(bind).expect("sentinel bind");
    let msg = format!("sentinel:{tag}");
    sock.send_to(msg.as_bytes(), target).expect("sentinel send");
}

/// Echoes every received QUIC stream chunk back to the sender.
fn run_echo_server(bind_ip: IpAddr, port: u16) {
    let mut transport = bind_transport(bind_ip, port, None, true).expect("bind echo server");
    transport.listen_on_bound_addrs().expect("listen");
    let mut poll = SharedPoll::new().expect("poll");
    poll.attach(&mut transport).expect("attach");
    let mut clock = StdClock::new();
    eprintln!("ready {}", transport.local_peer_id());

    let mut held: Vec<(
        minip2p_transport::ConnectionId,
        minip2p_transport::StreamId,
        Bytes,
    )> = Vec::new();
    while lo_alias() != "quit" {
        drop(poll.harvest(&mut transport, Duration::from_millis(5)));
        let events = transport.poll(clock.now()).expect("server poll");
        for event in events {
            match event {
                TransportEvent::StreamData {
                    id,
                    stream_id,
                    data,
                } => {
                    let len = data.len();
                    transport.ack_stream(id, stream_id, len).expect("ack");
                    if let Err(TransportError::Full { unsent, .. }) =
                        transport.send_stream(id, stream_id, data)
                    {
                        held.push((id, stream_id, unsent));
                    }
                }
                TransportEvent::StreamWritable { id, stream_id } => {
                    let mut remaining = Vec::new();
                    for (hid, hstream, data) in held.drain(..) {
                        if hid == id && hstream == stream_id {
                            if let Err(TransportError::Full { unsent, .. }) =
                                transport.send_stream(hid, hstream, data)
                            {
                                remaining.push((hid, hstream, unsent));
                            }
                        } else {
                            remaining.push((hid, hstream, data));
                        }
                    }
                    held = remaining;
                }
                _ => {}
            }
        }
    }
}

/// Drives a dial, opens one stream, sends `payload`, and verifies echo.
fn dial_and_echo(
    transport: &mut QuicTransport,
    target: &PeerAddr,
    payload: &[u8],
) -> (minip2p_transport::ConnectionId, minip2p_transport::StreamId) {
    let mut clock = StdClock::new();
    let conn_id = transport.dial(target).expect("dial");
    let deadline = Instant::now() + PATIENCE;
    let mut connected = false;
    while !connected {
        assert!(Instant::now() < deadline, "timed out waiting for Connected");
        for event in transport.poll(clock.now()).expect("poll") {
            if matches!(event, TransportEvent::Connected { id, .. } if id == conn_id) {
                connected = true;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    let stream_id = transport.open_stream(conn_id).expect("open stream");
    let mut opened = false;
    while !opened {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for StreamOpened"
        );
        for event in transport.poll(clock.now()).expect("poll") {
            if matches!(
                event,
                TransportEvent::StreamOpened {
                    id,
                    stream_id: s,
                    ..
                } if id == conn_id && s == stream_id
            ) {
                opened = true;
            }
        }
        std::thread::sleep(Duration::from_millis(2));
    }

    echo_bytes(transport, conn_id, stream_id, payload);
    (conn_id, stream_id)
}

/// Sends `payload` on an open stream and waits until the exact byte count is echoed back.
fn echo_bytes(
    transport: &mut QuicTransport,
    conn_id: minip2p_transport::ConnectionId,
    stream_id: minip2p_transport::StreamId,
    payload: &[u8],
) {
    let mut clock = StdClock::new();
    let mut offset = 0usize;
    let mut received = 0usize;
    let deadline = Instant::now() + PATIENCE;
    while offset < payload.len() || received < payload.len() {
        assert!(
            Instant::now() < deadline,
            "echo stalled: sent={offset}/{} received={received}/{}",
            payload.len(),
            payload.len()
        );
        if offset < payload.len()
            && let Some(slice) = payload.get(offset..)
        {
            match transport.send_slice(conn_id, stream_id, slice) {
                Ok(n) => offset += n,
                Err(TransportError::Full { .. }) => {}
                Err(other) => assert_eq!(format!("{other:?}"), "", "unexpected send error"),
            }
        }
        for event in transport.poll(clock.now()).expect("poll") {
            if let TransportEvent::StreamData {
                id,
                stream_id: s,
                data,
            } = event
                && id == conn_id
                && s == stream_id
            {
                received += data.len();
                transport
                    .ack_stream(conn_id, stream_id, data.len())
                    .expect("ack");
            }
        }
        std::thread::sleep(Duration::from_millis(1));
    }
}

fn run_dial_ok(bind_ip: IpAddr, iface: &str, target_ip: IpAddr, peer_id: PeerId) {
    let mut transport = bind_transport(bind_ip, 0, Some(iface), true).expect("bind pinned");
    let target = peer_addr(target_ip, QUIC_PORT, peer_id);
    dial_and_echo(&mut transport, &target, b"hello-lan0");
    eprintln!("ok");
}

fn run_dial_err(bind_ip: IpAddr, iface: &str, target_ip: IpAddr, peer_id: PeerId) {
    let mut transport = bind_transport(bind_ip, 0, Some(iface), true).expect("bind pinned");
    let target = peer_addr(target_ip, QUIC_PORT, peer_id);
    let err = transport
        .dial(&target)
        .expect_err("dial must fail under policy/blackhole");
    assert!(
        matches!(err, TransportError::DialFailed { .. }),
        "unexpected error: {err:?}"
    );
    eprintln!("dial_err");
}

fn run_dgram_err(bind_ip: IpAddr, iface: &str, target_ip: IpAddr) {
    let mut transport = bind_transport(bind_ip, 0, Some(iface), true).expect("bind pinned");
    let target = quic_multiaddr(target_ip, QUIC_PORT);
    let err = transport
        .send_datagram(&target, b"holepunch")
        .expect_err("send_datagram must fail closed");
    assert!(
        matches!(err, TransportError::Io { .. }),
        "unexpected error: {err:?}"
    );
    eprintln!("dgram_err");
}

fn run_mid_conn_move(bind_ip: IpAddr, iface: &str, target_ip: IpAddr, peer_id: PeerId) {
    let mut transport = bind_transport(bind_ip, 0, Some(iface), true).expect("bind pinned");
    let target = peer_addr(target_ip, QUIC_PORT, peer_id);
    let (conn_id, stream_id) = dial_and_echo(&mut transport, &target, b"ping");
    eprintln!("established");
    wait_for_alias("move-done");

    let mut clock = StdClock::new();
    for _ in 0..8 {
        drop(transport.send_stream(conn_id, stream_id, Bytes::from(vec![0xab; 2048])));
        drop(transport.poll(clock.now()));
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(transport);
    eprintln!("done");
}

fn run_queued_flush_move(bind_ip: IpAddr, iface: &str, target_ip: IpAddr, peer_id: PeerId) {
    let mut transport = bind_transport(bind_ip, 0, Some(iface), true).expect("bind pinned");
    let target = peer_addr(target_ip, QUIC_PORT, peer_id);
    // Warm up congestion window (>512 KiB) so paced bursts overflow SO_SNDBUF.
    let (conn_id, stream_id) = dial_and_echo(&mut transport, &target, &vec![0x5a; 2 * 1024 * 1024]);
    eprintln!("warmed");
    wait_for_alias("fill-queue");

    let mut clock = StdClock::new();
    let chunk = vec![0xcd; 32 * 1024];
    let deadline = Instant::now() + PATIENCE;
    while !transport.has_pending_writes() {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for kernel EAGAIN to populate Socket::pending"
        );
        drop(transport.send_slice(conn_id, stream_id, &chunk));
        drop(transport.poll(clock.now()));
        std::thread::sleep(Duration::from_millis(1));
    }
    eprintln!("queued");
    wait_for_alias("flush-after-move");

    for _ in 0..10 {
        drop(transport.poll(clock.now()));
        std::thread::sleep(Duration::from_millis(5));
    }
    drop(transport);
    eprintln!("done");
}

fn run_incoming_listener(bind_ip: IpAddr, iface: &str, require_validation: bool) {
    let mut transport =
        bind_transport(bind_ip, QUIC_PORT, Some(iface), require_validation).expect("bind listener");
    transport.listen_on_bound_addrs().expect("listen");
    let mut poll = SharedPoll::new().expect("poll");
    poll.attach(&mut transport).expect("attach");
    let mut clock = StdClock::new();
    eprintln!("ready {}", transport.local_peer_id());

    while lo_alias() != "quit" {
        drop(poll.harvest(&mut transport, Duration::from_millis(5)));
        drop(transport.poll(clock.now()));
    }
    eprintln!("done");
}

fn run_raw_dialer(bind_ip: IpAddr, target_ip: IpAddr, peer_id: PeerId) {
    let mut transport = bind_transport(bind_ip, 0, None, true).expect("bind raw dialer");
    let target = peer_addr(target_ip, QUIC_PORT, peer_id);
    drop(transport.dial(&target));
    let mut clock = StdClock::new();
    let end = Instant::now() + Duration::from_millis(300);
    while Instant::now() < end {
        drop(transport.poll(clock.now()));
        std::thread::sleep(Duration::from_millis(10));
    }
    eprintln!("done");
}

fn run_bridge_survive(bind_ip: IpAddr, iface: &str, target_ip: IpAddr, peer_id: PeerId) {
    let mut transport =
        bind_transport(bind_ip, QUIC_PORT, Some(iface), true).expect("bind pinned listener");
    transport.listen_on_bound_addrs().expect("listen");
    let mut poll = SharedPoll::new().expect("poll");
    poll.attach(&mut transport).expect("attach");
    let mut clock = StdClock::new();
    eprintln!("ready");
    wait_for_alias("bridge-detached");

    // Drain any link watch notifications (including AF_BRIDGE RTM_DELLINK).
    for _ in 0..10 {
        drop(poll.harvest(&mut transport, Duration::from_millis(5)));
        for event in transport.poll(clock.now()).expect("poll") {
            if let TransportEvent::ListenerError { error, .. } = event {
                assert!(
                    !matches!(
                        error.as_ref(),
                        TransportError::Io {
                            kind: IoErrorKind::NotFound,
                            ..
                        }
                    ),
                    "AF_BRIDGE RTM_DELLINK falsely marked interface deleted: {error:?}"
                );
            }
        }
    }

    let target = peer_addr(target_ip, QUIC_PORT, peer_id);
    dial_and_echo(&mut transport, &target, b"after-bridge");
    eprintln!("ok");
}

fn run_admin_down_up(bind_ip: IpAddr, iface: &str, target_ip: IpAddr, peer_id: PeerId) {
    let mut transport =
        bind_transport(bind_ip, QUIC_PORT, Some(iface), true).expect("bind pinned listener");
    transport.listen_on_bound_addrs().expect("listen");
    let mut poll = SharedPoll::new().expect("poll");
    poll.attach(&mut transport).expect("attach");
    let mut clock = StdClock::new();
    // Drain initial Listening event.
    drop(transport.poll(clock.now()).expect("initial poll"));
    eprintln!("ready");

    // Wait for ListenerError(NetworkUnreachable) via SharedPoll wakeup.
    let deadline = Instant::now() + PATIENCE;
    let mut saw_down = false;
    while !saw_down {
        assert!(Instant::now() < deadline, "timed out waiting for link down");
        drop(poll.harvest(&mut transport, Duration::from_millis(50)));
        for event in transport.poll(clock.now()).expect("poll down") {
            if let TransportEvent::ListenerError { error, .. } = event
                && matches!(
                    error.as_ref(),
                    TransportError::Io {
                        kind: IoErrorKind::NetworkUnreachable,
                        ..
                    }
                )
            {
                saw_down = true;
            }
        }
    }
    // While down, sends fail closed.
    transport
        .send_datagram(&quic_multiaddr(target_ip, QUIC_PORT), b"while-down")
        .expect_err("send_datagram while down must fail");
    eprintln!("down");

    // Wait for ListenerRecovered via SharedPoll wakeup.
    let mut saw_up = false;
    while !saw_up {
        assert!(Instant::now() < deadline, "timed out waiting for link up");
        drop(poll.harvest(&mut transport, Duration::from_millis(50)));
        for event in transport.poll(clock.now()).expect("poll up") {
            if matches!(event, TransportEvent::ListenerRecovered { .. }) {
                saw_up = true;
            }
        }
    }
    eprintln!("recovered");

    // Confirm dialing works again after admin up.
    let target = peer_addr(target_ip, QUIC_PORT, peer_id);
    dial_and_echo(&mut transport, &target, b"after-recovery");
    eprintln!("ok");
}

fn run_delete_and_recreate(bind_ip: IpAddr, iface: &str, target_ip: IpAddr, peer_id: PeerId) {
    let mut transport =
        bind_transport(bind_ip, QUIC_PORT, Some(iface), true).expect("bind pinned listener");
    transport.listen_on_bound_addrs().expect("listen");
    let mut poll = SharedPoll::new().expect("poll");
    poll.attach(&mut transport).expect("attach");
    let target = peer_addr(target_ip, QUIC_PORT, peer_id);
    let (conn_id, _stream_id) = dial_and_echo(&mut transport, &target, b"before-del");
    eprintln!("established");

    let mut clock = StdClock::new();
    let deadline = Instant::now() + PATIENCE;
    let mut saw_not_found = false;
    let mut saw_closed = false;
    while !(saw_not_found && saw_closed) {
        assert!(
            Instant::now() < deadline,
            "timed out waiting for NotFound ({saw_not_found}) and Closed ({saw_closed})"
        );
        drop(poll.harvest(&mut transport, Duration::from_millis(50)));
        for event in transport.poll(clock.now()).expect("poll delete") {
            match event {
                TransportEvent::ListenerError { error, .. }
                    if matches!(
                        error.as_ref(),
                        TransportError::Io {
                            kind: IoErrorKind::NotFound,
                            ..
                        }
                    ) =>
                {
                    saw_not_found = true;
                }
                TransportEvent::Closed { id, .. } if id == conn_id => {
                    saw_closed = true;
                }
                _ => {}
            }
        }
    }
    eprintln!("deleted_and_closed");

    wait_for_alias("recreated");
    // Interface was recreated with same name & IP; pinned guard must stay dead.
    drop(poll.harvest(&mut transport, Duration::from_millis(10)));
    for event in transport.poll(clock.now()).expect("poll after recreate") {
        assert!(
            !matches!(event, TransportEvent::ListenerRecovered { .. }),
            "deleted interface must never recover"
        );
    }
    transport
        .dial(&target)
        .expect_err("dial after delete+recreate must fail closed");
    transport
        .send_datagram(&quic_multiaddr(target_ip, QUIC_PORT), b"after-del")
        .expect_err("send_datagram after delete+recreate must fail closed");
    eprintln!("all_refused");
}

fn run_missing_and_unpinned_repro(bind_ip: IpAddr, target_ip: IpAddr, peer_id: PeerId) {
    let err = bind_transport(bind_ip, 0, Some("no-such-if0"), true)
        .err()
        .expect("missing interface must fail");
    assert_eq!(
        err,
        QuicBindError::InterfaceNotFound {
            interface: "no-such-if0".into()
        }
    );
    eprintln!("not_found");

    // Without with_interface, traffic follows the OS source rule onto vpn0.
    let mut transport = bind_transport(bind_ip, 0, None, true).expect("bind unpinned");
    let target = peer_addr(target_ip, QUIC_PORT, peer_id);
    drop(transport.dial(&target));
    let mut clock = StdClock::new();
    for _ in 0..10 {
        drop(transport.poll(clock.now()));
        std::thread::sleep(Duration::from_millis(10));
    }
    eprintln!("repro_sent");
}

#[test]
#[ignore = "started by the other tests in this file"]
fn program() {
    let Ok(spec) = std::env::var(PROGRAM_ENV) else {
        return;
    };
    let parts: Vec<&str> = spec.split(' ').collect();
    match parts.as_slice() {
        ["observer"] => run_observer(),
        ["sentinel", addr, tag] => run_sentinel(addr.parse().expect("sentinel addr"), tag),
        ["echo_server", ip, port] => {
            run_echo_server(ip.parse().expect("ip"), port.parse().expect("port"));
        }
        ["dial_ok", bind_ip, iface, target_ip, peer_id] => {
            run_dial_ok(
                bind_ip.parse().expect("bind_ip"),
                iface,
                target_ip.parse().expect("target_ip"),
                peer_id.parse().expect("peer_id"),
            );
        }
        ["dial_err", bind_ip, iface, target_ip, peer_id] => {
            run_dial_err(
                bind_ip.parse().expect("bind_ip"),
                iface,
                target_ip.parse().expect("target_ip"),
                peer_id.parse().expect("peer_id"),
            );
        }
        ["dgram_err", bind_ip, iface, target_ip] => {
            run_dgram_err(
                bind_ip.parse().expect("bind_ip"),
                iface,
                target_ip.parse().expect("target_ip"),
            );
        }
        ["mid_conn_move", bind_ip, iface, target_ip, peer_id] => {
            run_mid_conn_move(
                bind_ip.parse().expect("bind_ip"),
                iface,
                target_ip.parse().expect("target_ip"),
                peer_id.parse().expect("peer_id"),
            );
        }
        ["queued_flush_move", bind_ip, iface, target_ip, peer_id] => {
            run_queued_flush_move(
                bind_ip.parse().expect("bind_ip"),
                iface,
                target_ip.parse().expect("target_ip"),
                peer_id.parse().expect("peer_id"),
            );
        }
        ["incoming_listener", bind_ip, iface, require_val] => {
            run_incoming_listener(
                bind_ip.parse().expect("bind_ip"),
                iface,
                require_val.parse().expect("bool"),
            );
        }
        ["raw_dialer", bind_ip, target_ip, peer_id] => {
            run_raw_dialer(
                bind_ip.parse().expect("bind_ip"),
                target_ip.parse().expect("target_ip"),
                peer_id.parse().expect("peer_id"),
            );
        }
        ["bridge_survive", bind_ip, iface, target_ip, peer_id] => {
            run_bridge_survive(
                bind_ip.parse().expect("bind_ip"),
                iface,
                target_ip.parse().expect("target_ip"),
                peer_id.parse().expect("peer_id"),
            );
        }
        ["admin_down_up", bind_ip, iface, target_ip, peer_id] => {
            run_admin_down_up(
                bind_ip.parse().expect("bind_ip"),
                iface,
                target_ip.parse().expect("target_ip"),
                peer_id.parse().expect("peer_id"),
            );
        }
        ["delete_and_recreate", bind_ip, iface, target_ip, peer_id] => {
            run_delete_and_recreate(
                bind_ip.parse().expect("bind_ip"),
                iface,
                target_ip.parse().expect("target_ip"),
                peer_id.parse().expect("peer_id"),
            );
        }
        ["missing_and_unpinned", bind_ip, target_ip, peer_id] => {
            run_missing_and_unpinned_repro(
                bind_ip.parse().expect("bind_ip"),
                target_ip.parse().expect("target_ip"),
                peer_id.parse().expect("peer_id"),
            );
        }
        _ => assert_eq!(spec, "", "unknown netns program"),
    }
}

/// One Linux network namespace, deleted on drop.
struct Ns {
    name: String,
}

impl Ns {
    fn new(role: &str) -> Self {
        static NEXT: AtomicU32 = AtomicU32::new(0);
        let id = NEXT.fetch_add(1, Ordering::Relaxed);
        let name = format!("minip2p-q-{}-{id}-{role}", std::process::id());
        ip(&format!("netns add {name}"));
        let ns = Self { name };
        ns.ip("link set lo up");
        ns
    }

    fn ip(&self, args: &str) {
        ip(&format!("-n {} {args}", self.name));
    }

    fn tc(&self, args: &str) {
        let output = Command::new("ip")
            .args(["netns", "exec", &self.name, "tc"])
            .args(args.split(' '))
            .output()
            .expect("run tc");
        assert!(
            output.status.success(),
            "tc {args} in {}: {}",
            self.name,
            String::from_utf8_lossy(&output.stderr)
        );
    }

    fn set_alias(&self, alias: &str) {
        self.ip(&format!("link set lo alias {alias}"));
    }

    fn start(&self, user: u32, spec: &str) -> Running {
        let mut child = Command::new("ip")
            .args(["netns", "exec", &self.name, "setpriv"])
            .args([format!("--reuid={user}"), format!("--regid={user}")])
            .arg("--clear-groups")
            .arg("/proc/self/fd/0")
            .args(["--ignored", "--exact", "--nocapture", "program"])
            .env(PROGRAM_ENV, spec)
            .current_dir("/")
            .stdin(File::open("/proc/self/exe").expect("open test binary"))
            .stdout(Stdio::null())
            .stderr(Stdio::piped())
            .spawn()
            .expect("spawn netns child");
        let stderr = child.stderr.take().expect("stderr");
        let (tx, rx) = channel();
        std::thread::spawn(move || {
            for line in BufReader::new(stderr).lines().map_while(Result::ok) {
                if tx.send(line).is_err() {
                    break;
                }
            }
        });
        Running {
            child,
            reports: rx,
            log: RefCell::default(),
        }
    }
}

impl Drop for Ns {
    fn drop(&mut self) {
        drop(
            Command::new("ip")
                .args(["netns", "delete", &self.name])
                .status(),
        );
    }
}

fn ip(args: &str) {
    let output = Command::new("ip")
        .args(args.split(' '))
        .output()
        .expect("run ip");
    assert!(
        output.status.success(),
        "ip {args} (needs root): {}",
        String::from_utf8_lossy(&output.stderr)
    );
}

struct Running {
    child: Child,
    reports: Receiver<String>,
    log: RefCell<Vec<String>>,
}

impl Running {
    fn wait_for(&self, wanted: &str) {
        let deadline = Instant::now() + PATIENCE;
        while Instant::now() < deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(line) = self.reports.recv_timeout(left) else {
                break;
            };
            self.log.borrow_mut().push(line.clone());
            if line == wanted {
                return;
            }
        }
        assert!(
            self.log.borrow().iter().any(|l| l == wanted),
            "did not receive `{wanted}`; log={:?}",
            self.log.borrow()
        );
    }

    fn wait_prefix(&self, prefix: &str) -> String {
        let deadline = Instant::now() + PATIENCE;
        let mut matched = None;
        while Instant::now() < deadline {
            let left = deadline.saturating_duration_since(Instant::now());
            let Ok(line) = self.reports.recv_timeout(left) else {
                break;
            };
            self.log.borrow_mut().push(line.clone());
            if let Some(rest) = line.strip_prefix(prefix) {
                matched = Some(rest.to_owned());
                break;
            }
        }
        assert!(
            matched.is_some(),
            "did not receive prefix `{prefix}`; log={:?}",
            self.log.borrow()
        );
        matched.expect("prefix matched")
    }

    fn udp_lines_since(&self, start_index: usize) -> Vec<String> {
        self.log
            .borrow()
            .get(start_index..)
            .unwrap_or(&[])
            .iter()
            .filter(|l| l.starts_with("udp "))
            .cloned()
            .collect()
    }

    fn log_len(&self) -> usize {
        self.log.borrow().len()
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        drop(self.child.kill());
        drop(self.child.wait());
    }
}

/// Three namespaces (`client`, `peer`, `vpn`) connected by `lan0` and `vpn0`,
/// with both IPv4 and IPv6 ULA configured.
struct Lab {
    client: Ns,
    peer: Ns,
    _vpn: Ns,
    vpn_obs: Running,
    peer_obs: Running,
}

impl Lab {
    fn new() -> Self {
        let client = Ns::new("cli");
        let peer = Ns::new("peer");
        let vpn = Ns::new("vpn");

        // lan0: client <-> peer
        client.ip(&format!(
            "link add lan0 type veth peer name lan0 netns {}",
            peer.name
        ));
        client.ip("link set lan0 addrgenmode none");
        peer.ip("link set lan0 addrgenmode none");
        client.ip("link set lan0 up");
        peer.ip("link set lan0 up");
        client.ip(&format!("addr add {CLIENT_V4}/24 dev lan0"));
        peer.ip(&format!("addr add {PEER_V4}/24 dev lan0"));
        client.ip(&format!("addr add {CLIENT_V6}/64 dev lan0 nodad"));
        peer.ip(&format!("addr add {PEER_V6}/64 dev lan0 nodad"));

        // vpn0: client <-> vpn
        client.ip(&format!(
            "link add vpn0 type veth peer name vpn0 netns {}",
            vpn.name
        ));
        client.ip("link set vpn0 addrgenmode none");
        vpn.ip("link set vpn0 addrgenmode none");
        client.ip("link set vpn0 up");
        vpn.ip("link set vpn0 up");
        client.ip(&format!("addr add {CLIENT_VPN_V4}/24 dev vpn0"));
        vpn.ip(&format!("addr add {VPN_GW_V4}/24 dev vpn0"));
        client.ip(&format!("addr add {CLIENT_VPN_V6}/64 dev vpn0 nodad"));
        vpn.ip(&format!("addr add {VPN_GW_V6}/64 dev vpn0 nodad"));

        // Routing table 100 routes everything via vpn0 gateway.
        client.ip(&format!(
            "route add default via {VPN_GW_V4} dev vpn0 table 100"
        ));
        client.ip(&format!(
            "-6 route add default via {VPN_GW_V6} dev vpn0 table 100"
        ));

        let vpn_obs = vpn.start(ROOT, "observer");
        vpn_obs.wait_for("ready");
        let peer_obs = peer.start(ROOT, "observer");
        peer_obs.wait_for("ready");

        let lab = Self {
            client,
            peer,
            _vpn: vpn,
            vpn_obs,
            peer_obs,
        };
        // Prime ARP caches on both links before tests install blackholes.
        lab.sync_lan("init");
        lab.sync_vpn("init");
        lab
    }

    fn start_echo_server(&self, bind_ip: &str) -> (Running, String) {
        let server = self
            .peer
            .start(NODE_USER, &format!("echo_server {bind_ip} {QUIC_PORT}"));
        let peer_id = server.wait_prefix("ready ");
        (server, peer_id)
    }

    /// Sends a sentinel packet through `vpn0` and waits until `vpn_obs` sees it,
    /// guaranteeing any earlier packet on `vpn0` has already been captured.
    fn sync_vpn(&self, tag: &str) {
        let _s = self.client.start(
            NODE_USER,
            &format!("sentinel {VPN_GW_V4}:{SENTINEL_PORT} {tag}"),
        );
        self.vpn_obs.wait_for(&format!("sentinel {tag}"));
    }

    /// Sends a sentinel packet from `peer` to `client` (or vice versa) on `lan0`
    /// and waits until `peer_obs` sees it.
    fn sync_lan(&self, tag: &str) {
        let _s = self.peer.start(
            NODE_USER,
            &format!("sentinel {CLIENT_V4}:{SENTINEL_PORT} {tag}"),
        );
        self.peer_obs.wait_for(&format!("sentinel {tag}"));
    }

    fn assert_no_vpn_udp(&self, tag: &str) {
        self.sync_vpn(tag);
        let leaked = self.vpn_obs.udp_lines_since(0);
        assert!(leaked.is_empty(), "leaked UDP packets on vpn0: {leaked:?}");
    }

    fn assert_no_lan_udp_since(&self, start: usize, tag: &str) {
        self.sync_lan(tag);
        let leaked = self.peer_obs.udp_lines_since(start);
        assert!(
            leaked.is_empty(),
            "unexpected UDP packets on lan0: {leaked:?}"
        );
    }
}

/// 1. Plain LAN dial + stream succeeds (`vpn0` = 0 packets).
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn plain_lan_dial_and_stream_succeeds() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    let client = lab.client.start(
        NODE_USER,
        &format!("dial_ok {CLIENT_V4} lan0 {PEER_V4} {peer_id}"),
    );
    client.wait_for("ok");
    lab.assert_no_vpn_udp("plain");
}

/// 2. Source rule (`from 192.168.5.10 lookup 100 -> vpn0`) fails dial, 0 packets on both `lan0` and `vpn0`.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn source_rule_fails_dial_with_zero_packets() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    lab.client
        .ip(&format!("rule add from {CLIENT_V4} lookup 100"));

    let lan_start = lab.peer_obs.log_len();
    let client = lab.client.start(
        NODE_USER,
        &format!("dial_err {CLIENT_V4} lan0 {PEER_V4} {peer_id}"),
    );
    client.wait_for("dial_err");
    lab.assert_no_vpn_udp("src_rule_vpn");
    lab.assert_no_lan_udp_since(lan_start, "src_rule_lan");
}

/// 3. Port rule (`ipproto 17 dport 4001 lookup 100 -> vpn0`) fails dial, 0 packets on both.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn port_rule_fails_dial_with_zero_packets() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    lab.client
        .ip(&format!("rule add ipproto 17 dport {QUIC_PORT} lookup 100"));

    let lan_start = lab.peer_obs.log_len();
    let client = lab.client.start(
        NODE_USER,
        &format!("dial_err {CLIENT_V4} lan0 {PEER_V4} {peer_id}"),
    );
    client.wait_for("dial_err");
    lab.assert_no_vpn_udp("port_rule_vpn");
    lab.assert_no_lan_udp_since(lan_start, "port_rule_lan");
}

/// 4. `blackhole` route fails dial, 0 packets on both.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn blackhole_route_fails_dial_with_zero_packets() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    lab.client
        .ip(&format!("route replace blackhole {PEER_V4}/32"));

    let lan_start = lab.peer_obs.log_len();
    let client = lab.client.start(
        NODE_USER,
        &format!("dial_err {CLIENT_V4} lan0 {PEER_V4} {peer_id}"),
    );
    client.wait_for("dial_err");
    lab.assert_no_vpn_udp("bh_vpn");
    lab.assert_no_lan_udp_since(lan_start, "bh_lan");
}

/// 5. Route moved to `vpn0` mid-connection: 0 QUIC packets leave on `vpn0`.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn route_moved_mid_connection_leaks_zero_packets_on_vpn0() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    let client = lab.client.start(
        NODE_USER,
        &format!("mid_conn_move {CLIENT_V4} lan0 {PEER_V4} {peer_id}"),
    );
    client.wait_for("established");

    lab.client
        .ip(&format!("rule add from {CLIENT_V4} lookup 100"));
    lab.client.set_alias("move-done");
    client.wait_for("done");
    lab.assert_no_vpn_udp("mid_conn");
}

/// 6. Queued packet flushed (`Socket::flush`) after route moves to `vpn0`: 0 packets on `vpn0` and `lan0`.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn queued_packet_flushed_after_route_moves_leaks_zero_packets() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    let client = lab.client.start(
        NODE_USER,
        &format!("queued_flush_move {CLIENT_V4} lan0 {PEER_V4} {peer_id}"),
    );
    client.wait_for("warmed");

    // Throttle lan0 with a deep tbf qdisc so sk_wmem_alloc fills SO_SNDBUF and
    // triggers WouldBlock, populating Socket::pending.
    lab.client
        .tc("qdisc replace dev lan0 root tbf rate 8kbit burst 1600 limit 4mb");
    lab.client.set_alias("fill-queue");
    client.wait_for("queued");

    // Move route to vpn0, drop the qdisc (which frees skbs queued before the
    // route change and makes the socket writable again), sync lan0 observer,
    // then let Socket::flush run.
    lab.client
        .ip(&format!("rule add from {CLIENT_V4} lookup 100"));
    lab.client.tc("qdisc del dev lan0 root");
    lab.sync_lan("before_flush");
    let lan_after_move = lab.peer_obs.log_len();

    lab.client.set_alias("flush-after-move");
    client.wait_for("done");

    lab.assert_no_vpn_udp("flush_vpn");
    // Only filter packets sourced from CLIENT_V4 (peer's echo server might
    // still send retransmissions toward CLIENT_V4).
    lab.sync_lan("after_flush");
    let client_leaks: Vec<String> = lab
        .peer_obs
        .udp_lines_since(lan_after_move)
        .into_iter()
        .filter(|line| line.starts_with(&format!("udp {CLIENT_V4}:")))
        .collect();
    assert!(
        client_leaks.is_empty(),
        "queued flush leaked packets from client on lan0: {client_leaks:?}"
    );
}

/// 7. Incoming connection replies (including Retry stateless replies) under source rule: 0 packets on `vpn0` and 0 replies on `lan0`.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn incoming_replies_including_retry_under_source_rule_leak_zero_packets() {
    for require_validation in [true, false] {
        let lab = Lab::new();
        let listener = lab.client.start(
            NODE_USER,
            &format!("incoming_listener {CLIENT_V4} lan0 {require_validation}"),
        );
        let listener_peer_id = listener.wait_prefix("ready ");
        lab.client
            .ip(&format!("rule add from {CLIENT_V4} lookup 100"));

        let lan_start = lab.peer_obs.log_len();
        let dialer = lab.peer.start(
            NODE_USER,
            &format!("raw_dialer {PEER_V4} {CLIENT_V4} {listener_peer_id}"),
        );
        dialer.wait_for("done");
        lab.client.set_alias("quit");
        listener.wait_for("done");

        lab.assert_no_vpn_udp(&format!("incoming_vpn_{require_validation}"));
        lab.sync_lan(&format!("incoming_lan_{require_validation}"));
        let replies: Vec<String> = lab
            .peer_obs
            .udp_lines_since(lan_start)
            .into_iter()
            .filter(|line| line.starts_with(&format!("udp {CLIENT_V4}:{QUIC_PORT} ")))
            .collect();
        assert!(
            replies.is_empty(),
            "require_validation={require_validation}: leaked reply packets on lan0: {replies:?}"
        );
    }
}

/// 8. Hole-punch `send_datagram` under source rule & blackhole: fails closed, 0 packets.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn send_datagram_under_source_rule_and_blackhole_fails_closed() {
    // Source rule
    {
        let lab = Lab::new();
        lab.client
            .ip(&format!("rule add from {CLIENT_V4} lookup 100"));
        let lan_start = lab.peer_obs.log_len();
        let client = lab
            .client
            .start(NODE_USER, &format!("dgram_err {CLIENT_V4} lan0 {PEER_V4}"));
        client.wait_for("dgram_err");
        lab.assert_no_vpn_udp("dgram_src_vpn");
        lab.assert_no_lan_udp_since(lan_start, "dgram_src_lan");
    }

    // Blackhole
    {
        let lab = Lab::new();
        lab.client
            .ip(&format!("route replace blackhole {PEER_V4}/32"));
        let lan_start = lab.peer_obs.log_len();
        let client = lab
            .client
            .start(NODE_USER, &format!("dgram_err {CLIENT_V4} lan0 {PEER_V4}"));
        client.wait_for("dgram_err");
        lab.assert_no_vpn_udp("dgram_bh_vpn");
        lab.assert_no_lan_udp_since(lan_start, "dgram_bh_lan");
    }
}

/// 9. IPv6 ULA (`fd77::...`) plain + source rule + blackhole.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn ipv6_ula_plain_source_rule_and_blackhole() {
    // Plain IPv6 ULA succeeds with 0 packets on vpn0.
    {
        let lab = Lab::new();
        let (_server, peer_id) = lab.start_echo_server(PEER_V6);
        let client = lab.client.start(
            NODE_USER,
            &format!("dial_ok {CLIENT_V6} lan0 {PEER_V6} {peer_id}"),
        );
        client.wait_for("ok");
        lab.assert_no_vpn_udp("v6_plain");
    }

    // IPv6 source rule fails dial & send_datagram with 0 packets on both.
    {
        let lab = Lab::new();
        let (_server, peer_id) = lab.start_echo_server(PEER_V6);
        lab.client
            .ip(&format!("-6 rule add from {CLIENT_V6} lookup 100"));
        let lan_start = lab.peer_obs.log_len();
        let client = lab.client.start(
            NODE_USER,
            &format!("dial_err {CLIENT_V6} lan0 {PEER_V6} {peer_id}"),
        );
        client.wait_for("dial_err");
        let dgram = lab
            .client
            .start(NODE_USER, &format!("dgram_err {CLIENT_V6} lan0 {PEER_V6}"));
        dgram.wait_for("dgram_err");
        lab.assert_no_vpn_udp("v6_src_vpn");
        lab.assert_no_lan_udp_since(lan_start, "v6_src_lan");
    }

    // IPv6 blackhole fails dial & send_datagram with 0 packets on both.
    {
        let lab = Lab::new();
        let (_server, peer_id) = lab.start_echo_server(PEER_V6);
        lab.client
            .ip(&format!("-6 route replace blackhole {PEER_V6}/128"));
        let lan_start = lab.peer_obs.log_len();
        let client = lab.client.start(
            NODE_USER,
            &format!("dial_err {CLIENT_V6} lan0 {PEER_V6} {peer_id}"),
        );
        client.wait_for("dial_err");
        let dgram = lab
            .client
            .start(NODE_USER, &format!("dgram_err {CLIENT_V6} lan0 {PEER_V6}"));
        dgram.wait_for("dgram_err");
        lab.assert_no_vpn_udp("v6_bh_vpn");
        lab.assert_no_lan_udp_since(lan_start, "v6_bh_lan");
    }
}

/// 10. Bridge port removal (`AF_BRIDGE` `RTM_DELLINK`) does NOT falsely mark interface deleted.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn bridge_port_removal_does_not_mark_interface_deleted() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    let client = lab.client.start(
        NODE_USER,
        &format!("bridge_survive {CLIENT_V4} lan0 {PEER_V4} {peer_id}"),
    );
    client.wait_for("ready");

    lab.client.ip("link add br0 type bridge");
    lab.client.ip("link set br0 up");
    lab.client.ip("link set lan0 master br0");
    // Detaching from bridge emits AF_BRIDGE RTM_DELLINK for lan0's ifindex.
    lab.client.ip("link set lan0 nomaster");
    lab.client.ip("link del br0");

    lab.client.set_alias("bridge-detached");
    client.wait_for("ok");
    lab.assert_no_vpn_udp("bridge");
}

/// 11. Interface admin down -> `ListenerError` (`NetworkUnreachable`) -> admin up -> `ListenerRecovered`.
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn interface_admin_down_and_up_emits_listener_error_and_recovered() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    let client = lab.client.start(
        NODE_USER,
        &format!("admin_down_up {CLIENT_V4} lan0 {PEER_V4} {peer_id}"),
    );
    client.wait_for("ready");

    lab.client.ip("link set lan0 down");
    client.wait_for("down");

    lab.client.ip("link set lan0 up");
    client.wait_for("recovered");
    client.wait_for("ok");
    lab.assert_no_vpn_udp("down_up");
}

/// 12. Interface deleted + recreated with same name -> `ListenerError` (`NotFound`), active connections closed immediately without sending, further sends fail closed (0 leaks).
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn interface_deleted_and_recreated_closes_connections_and_fails_closed() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    let client = lab.client.start(
        NODE_USER,
        &format!("delete_and_recreate {CLIENT_V4} lan0 {PEER_V4} {peer_id}"),
    );
    client.wait_for("established");

    // Delete lan0 (also destroys peer's end of the veth pair).
    lab.client.ip("link del lan0");
    client.wait_for("deleted_and_closed");

    // Recreate a brand-new veth named `lan0` with the exact same IP (new ifindex).
    lab.client.ip(&format!(
        "link add lan0 type veth peer name lan0 netns {}",
        lab.peer.name
    ));
    lab.client.ip("link set lan0 addrgenmode none");
    lab.peer.ip("link set lan0 addrgenmode none");
    lab.client.ip("link set lan0 up");
    lab.peer.ip("link set lan0 up");
    lab.client.ip(&format!("addr add {CLIENT_V4}/24 dev lan0"));
    lab.peer.ip(&format!("addr add {PEER_V4}/24 dev lan0"));

    // Drain pre-deletion handshake packets already buffered in peer_obs.
    lab.sync_lan("before_recreate_check");
    let lan_start = lab.peer_obs.log_len();
    lab.client.set_alias("recreated");
    client.wait_for("all_refused");

    lab.assert_no_vpn_udp("del_recreate_vpn");
    lab.sync_lan("del_recreate_lan");
    let client_leaks: Vec<String> = lab
        .peer_obs
        .udp_lines_since(lan_start)
        .into_iter()
        .filter(|line| line.starts_with(&format!("udp {CLIENT_V4}:")))
        .collect();
    assert!(
        client_leaks.is_empty(),
        "recreated interface leaked client packets on lan0: {client_leaks:?}"
    );
}

/// 13. Missing interface fails at open (`InterfaceNotFound`); without setting, behavior unchanged (repro sends on `vpn0`).
#[test]
#[ignore = "needs root for Linux network namespaces"]
fn missing_interface_fails_and_unpinned_repro_sends_on_vpn0() {
    let lab = Lab::new();
    let (_server, peer_id) = lab.start_echo_server(PEER_V4);
    lab.client
        .ip(&format!("rule add from {CLIENT_V4} lookup 100"));

    let client = lab.client.start(
        NODE_USER,
        &format!("missing_and_unpinned {CLIENT_V4} {PEER_V4} {peer_id}"),
    );
    client.wait_for("not_found");
    client.wait_for("repro_sent");

    lab.sync_vpn("repro");
    let observed = lab.vpn_obs.udp_lines_since(0);
    assert!(
        observed.iter().any(
            |line| line.contains(CLIENT_V4) && line.contains(&format!("{PEER_V4}:{QUIC_PORT}"))
        ),
        "unpinned repro must send QUIC packets onto vpn0; observed={observed:?}"
    );
}
