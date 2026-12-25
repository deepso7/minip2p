//! Stream and connection behaviour the engine leaves to the adapter: scanning
//! new and gated streams, terminal-event order, releasing the other half on a
//! stop or reset, opens past peer credit, copied reads, close reporting,
//! keepalive, and what the transport advertises.

use minip2p_transport::ConnectionCloseReason;
use std::time::{Duration, Instant};

use quinn_proto::{ConnectionError, Dir, Event, ReadError, TransportErrorCode, VarInt};

use super::*;
use crate::test_peer::{
    RawPeer, accept, allocation_len, drive_until, listening_server, loopback, now, peer_addr, sid,
    stream_bytes, stream_window,
};

/// Events about `stream`, in order.
fn stream_events(events: &[TransportEvent], stream: u64) -> Vec<TransportEvent> {
    events
        .iter()
        .filter(|event| match event {
            TransportEvent::IncomingStream { stream_id, .. }
            | TransportEvent::StreamData { stream_id, .. }
            | TransportEvent::StreamRemoteWriteClosed { stream_id, .. }
            | TransportEvent::StreamWriteStopped { stream_id, .. }
            | TransportEvent::StreamWritable { stream_id, .. }
            | TransportEvent::StreamClosed { stream_id, .. } => stream_id.as_u64() == stream,
            _ => false,
        })
        .cloned()
        .collect()
}

/// Waits until a datagram is queued on the server's socket, then a moment
/// more for the rest of a flight.
fn await_input(server: &mut QuicTransport) {
    let start = Instant::now();
    while !socket::has_queued_input(&server.socket().udp) {
        assert!(start.elapsed() < Duration::from_secs(5), "nothing arrived");
        std::thread::sleep(Duration::from_millis(1));
    }
    std::thread::sleep(Duration::from_millis(5));
}

/// Whether the peer's read of `stream` ends in a reset.
fn peer_saw_reset(peer: &mut RawPeer, stream: u64) -> bool {
    let mut recv = peer.conn().recv_stream(sid(stream));
    let Ok(mut chunks) = recv.read(true) else {
        return false;
    };
    let reset = loop {
        match chunks.next(usize::MAX) {
            Ok(Some(_)) => {}
            Ok(None) | Err(ReadError::Blocked) => break false,
            Err(ReadError::Reset(_)) => break true,
        }
    };
    let _credit = chunks.finalize();
    reset
}

/// Pumps both sides until a RESET_STREAM reaches the peer. A peer that sent
/// STOP_SENDING can no longer read the stream, so this counts frames.
fn await_peer_reset(server: &mut QuicTransport, peer: &mut RawPeer) {
    let start = Instant::now();
    while peer.conn().stats().frame_rx.reset_stream == 0 {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the peer never saw RESET_STREAM"
        );
        std::thread::sleep(Duration::from_millis(1));
        server.poll(now()).expect("poll");
        peer.pump();
    }
}

/// Writes `len` bytes on `stream` as the peer's credit allows,
/// pumping both sides, and returns every server event seen until `done`.
fn send_window(
    server: &mut QuicTransport,
    peer: &mut RawPeer,
    stream: u64,
    len: usize,
    mut done: impl FnMut(&[TransportEvent]) -> bool,
) -> Vec<TransportEvent> {
    let payload = vec![7u8; len];
    let mut sent = 0;
    let mut events = Vec::new();
    let start = Instant::now();
    while !done(&events) {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "stalled after {sent} bytes: {:?}",
            stream_events(&events, stream).len()
        );
        if sent < len {
            sent += peer.write(stream, &payload[sent..]);
        }
        peer.pump();
        std::thread::sleep(Duration::from_millis(1));
        events.extend(server.poll(now()).expect("poll"));
    }
    events
}

fn delivered(events: &[TransportEvent], stream: u64) -> usize {
    stream_bytes(events, stream).len()
}

#[test]
fn a_one_packet_request_with_fin_is_delivered_without_further_traffic() {
    let mut server = listening_server(QuicLimits::default());
    let (mut peer, id) = accept(&mut server, &mut [], |_| {});

    let raw = peer.open();
    peer.write(raw, b"request");
    peer.finish(raw);
    peer.service();
    await_input(&mut server);
    let events = server.poll(now()).expect("poll");

    let stream = StreamId::new(raw);
    assert_eq!(
        stream_events(&events, raw),
        [
            TransportEvent::IncomingStream {
                id,
                stream_id: stream
            },
            TransportEvent::StreamData {
                id,
                stream_id: stream,
                data: Bytes::from_static(b"request"),
            },
            TransportEvent::StreamRemoteWriteClosed {
                id,
                stream_id: stream
            },
        ]
    );

    server.close_stream_write(id, stream).expect("close write");
    let events = server.poll(now()).expect("poll");
    assert_eq!(
        stream_events(&events, raw),
        [TransportEvent::StreamClosed {
            id,
            stream_id: stream
        }]
    );
}

#[test]
fn a_fin_at_the_budget_boundary_surfaces_while_gated() {
    let mut server = listening_server(QuicLimits::default());
    let (mut peer, _) = accept(&mut server, &mut [], |_| {});
    let raw = peer.open();

    let mut finished = false;
    let payload = vec![7u8; stream_window()];
    let mut sent = 0;
    let mut events = Vec::new();
    let start = Instant::now();
    while !events
        .iter()
        .any(|event| matches!(event, TransportEvent::StreamRemoteWriteClosed { .. }))
    {
        assert!(
            start.elapsed() < Duration::from_secs(20),
            "FIN never surfaced"
        );
        sent += peer.write(raw, &payload[sent..]);
        if sent == payload.len() && !finished {
            peer.finish(raw);
            finished = true;
        }
        peer.pump();
        std::thread::sleep(Duration::from_millis(1));
        events.extend(server.poll(now()).expect("poll"));
    }

    let stream_events = stream_events(&events, raw);
    assert_eq!(delivered(&events, raw), stream_window());
    assert!(matches!(
        stream_events.last(),
        Some(TransportEvent::StreamRemoteWriteClosed { .. })
    ));
}

#[test]
fn a_reset_at_the_budget_boundary_surfaces_while_gated() {
    let mut server = listening_server(QuicLimits::default());
    let (mut peer, id) = accept(&mut server, &mut [], |_| {});
    let raw = peer.open();
    let mut events = send_window(&mut server, &mut peer, raw, stream_window(), |events| {
        delivered(events, raw) == stream_window()
    });

    peer.reset(raw, 3);
    let stream = StreamId::new(raw);
    drive_until(
        &mut server,
        &mut [&mut peer],
        &mut events,
        "reset",
        |events| {
            events.contains(&TransportEvent::StreamClosed {
                id,
                stream_id: stream,
            })
        },
    );
    let stream_events = stream_events(&events, raw);
    assert_eq!(delivered(&events, raw), stream_window());
    assert!(matches!(
        stream_events.last(),
        Some(TransportEvent::StreamClosed { .. })
    ));
}

#[test]
fn an_exact_window_stays_gated_and_resumes_on_ack_without_a_packet() {
    let mut server = listening_server(QuicLimits::default());
    let (mut peer, id) = accept(&mut server, &mut [], |_| {});
    let raw = peer.open();
    let stream = StreamId::new(raw);
    let mut events = send_window(&mut server, &mut peer, raw, stream_window(), |events| {
        delivered(events, raw) == stream_window()
    });
    assert!(server.connections[&id].is_gated(stream));

    let start = Instant::now();
    let mut more = 0;
    while more < 10 {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "no credit for more"
        );
        more += peer.write(raw, &[9u8; 10][more..]);
        peer.pump();
        std::thread::sleep(Duration::from_millis(1));
        events.extend(server.poll(now()).expect("poll"));
    }
    for _ in 0..20 {
        peer.pump();
        std::thread::sleep(Duration::from_millis(1));
        events.extend(server.poll(now()).expect("poll"));
    }
    assert_eq!(delivered(&events, raw), stream_window());
    assert!(server.connections[&id].is_gated(stream));

    server.ack_stream(id, stream, stream_window()).expect("ack");
    assert_eq!(stream_bytes(&server.pending_events, raw), [9u8; 10]);
    assert!(!server.connections[&id].is_gated(stream));
}

#[test]
fn reset_and_stop_in_one_packet_report_the_stop_before_the_close() {
    let mut server = listening_server(QuicLimits::default());
    let (mut peer, id) = accept(&mut server, &mut [], |_| {});
    let raw = peer.open();
    peer.write(raw, b"x");
    peer.stop(raw, 7);
    peer.reset(raw, 9);
    peer.service();

    let stream = StreamId::new(raw);
    let mut events = Vec::new();
    drive_until(
        &mut server,
        &mut [&mut peer],
        &mut events,
        "close",
        |events| {
            events.contains(&TransportEvent::StreamClosed {
                id,
                stream_id: stream,
            })
        },
    );
    for _ in 0..10 {
        peer.pump();
        std::thread::sleep(Duration::from_millis(1));
        events.extend(server.poll(now()).expect("poll"));
    }
    let stream_events = stream_events(&events, raw);
    assert_eq!(
        stream_events.first(),
        Some(&TransportEvent::IncomingStream {
            id,
            stream_id: stream
        })
    );
    let stopped = stream_events
        .iter()
        .position(|event| {
            *event
                == TransportEvent::StreamWriteStopped {
                    id,
                    stream_id: stream,
                    error_code: 7,
                }
        })
        .expect("stop reported");
    assert_eq!(
        stream_events.last(),
        Some(&TransportEvent::StreamClosed {
            id,
            stream_id: stream
        }),
        "{stream_events:?}"
    );
    assert!(stopped < stream_events.len() - 1);
}

/// One server stream slot, a peer granting 1,000 bytes per stream, and a
/// peer stream the server has read two bytes from and answered with more
/// than the peer's credit, so the engine holds some and the adapter queues
/// the rest.
fn one_slot_with_buffered_output() -> (QuicTransport, RawPeer, ConnectionId, u64) {
    let mut server = listening_server(QuicLimits {
        max_streams_per_connection: 1,
        ..QuicLimits::default()
    });
    let (mut peer, id) = accept(&mut server, &mut [], |config| {
        config.stream_receive_window(VarInt::from_u32(1_000));
    });
    let raw = peer.open();
    peer.write(raw, b"hi");
    let mut events = Vec::new();
    drive_until(
        &mut server,
        &mut [&mut peer],
        &mut events,
        "data",
        |events| delivered(events, raw) == 2,
    );
    server
        .send_stream(id, StreamId::new(raw), Bytes::from(vec![7; 10_000]))
        .expect("queued");
    assert!(server.connections[&id].pending_write_bytes() > 0);
    (server, peer, id, raw)
}

/// Waits until the peer may open another stream, then opens it and checks
/// that the server admits it.
fn reuse_the_slot(server: &mut QuicTransport, peer: &mut RawPeer) {
    let start = Instant::now();
    let next = loop {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the stream credit never came back"
        );
        if let Some(stream) = peer.conn().streams().open(Dir::Bi) {
            break u64::from(stream);
        }
        peer.pump();
        std::thread::sleep(Duration::from_millis(1));
        server.poll(now()).expect("poll");
    };
    peer.write(next, b"next");
    let mut events = Vec::new();
    drive_until(
        server,
        &mut [peer],
        &mut events,
        "the next stream",
        |events| delivered(events, next) == 4,
    );
    assert!(matches!(
        stream_events(&events, next).first(),
        Some(TransportEvent::IncomingStream { .. })
    ));
}

#[test]
fn a_peer_reset_releases_the_send_half_and_returns_stream_credit() {
    let (mut server, mut peer, id, raw) = one_slot_with_buffered_output();
    let stream = StreamId::new(raw);

    peer.reset(raw, 4);
    let mut events = Vec::new();
    drive_until(
        &mut server,
        &mut [&mut peer],
        &mut events,
        "reset",
        |events| {
            events.contains(&TransportEvent::StreamClosed {
                id,
                stream_id: stream,
            })
        },
    );
    assert_eq!(server.connections[&id].pending_write_bytes(), 0);
    await_peer_reset(&mut server, &mut peer);

    server.ack_stream(id, stream, 2).expect("settle");
    reuse_the_slot(&mut server, &mut peer);
}

/// A stream can report StreamClosed with writes still queued: our side
/// closed its write half behind queued bytes and the peer's FIN arrived. A
/// later STOP_SENDING must still drop that queue (no event follows the close)
/// rather than leave it retrying a send half the engine has reset.
#[test]
fn a_stop_after_stream_closed_still_drops_its_queued_writes() {
    let (mut server, mut peer, id, raw) = one_slot_with_buffered_output();
    let stream = StreamId::new(raw);
    server.close_stream_write(id, stream).expect("close write");
    peer.finish(raw);
    let mut events = Vec::new();
    drive_until(
        &mut server,
        &mut [&mut peer],
        &mut events,
        "close",
        |events| {
            events.contains(&TransportEvent::StreamClosed {
                id,
                stream_id: stream,
            })
        },
    );
    assert!(
        server.connections[&id].pending_write_bytes() > 0,
        "still queued"
    );

    peer.stop(raw, 3);
    let start = Instant::now();
    while peer.conn().stats().frame_rx.reset_stream == 0 {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the peer never saw RESET_STREAM"
        );
        std::thread::sleep(Duration::from_millis(1));
        events.extend(server.poll(now()).expect("poll"));
        peer.pump();
    }
    events.extend(server.poll(now()).expect("poll"));
    assert_eq!(server.connections[&id].pending_write_bytes(), 0);
    let after_close: Vec<_> = stream_events(&events, raw)
        .into_iter()
        .skip_while(|event| !matches!(event, TransportEvent::StreamClosed { .. }))
        .skip(1)
        .collect();
    assert!(
        after_close.is_empty(),
        "nothing after StreamClosed: {after_close:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, TransportEvent::Error { .. })),
        "the connection must not fail: {events:?}"
    );
}

#[test]
fn stop_sending_resets_the_send_half_keeps_the_read_half_and_frees_the_slot() {
    let (mut server, mut peer, id, raw) = one_slot_with_buffered_output();
    let stream = StreamId::new(raw);

    peer.stop(raw, 3);
    let mut events = Vec::new();
    drive_until(
        &mut server,
        &mut [&mut peer],
        &mut events,
        "stop",
        |events| {
            events.contains(&TransportEvent::StreamWriteStopped {
                id,
                stream_id: stream,
                error_code: 3,
            })
        },
    );
    assert_eq!(server.connections[&id].pending_write_bytes(), 0);
    await_peer_reset(&mut server, &mut peer);

    peer.write(raw, b"more");
    peer.finish(raw);
    drive_until(
        &mut server,
        &mut [&mut peer],
        &mut events,
        "FIN",
        |events| {
            events.contains(&TransportEvent::StreamClosed {
                id,
                stream_id: stream,
            })
        },
    );
    assert_eq!(stream_bytes(&events, raw), b"more");

    server.ack_stream(id, stream, 6).expect("settle");
    reuse_the_slot(&mut server, &mut peer);
}

#[test]
fn tiny_reads_are_copied_into_allocations_of_their_own_length() {
    let mut server = listening_server(QuicLimits::default());
    let (mut peer, _) = accept(&mut server, &mut [], |_| {});
    let raw = peer.open();

    let mut seen = 0;
    for round in 0..20u8 {
        peer.write(raw, &[round; 3]);
        peer.pump();
        std::thread::sleep(Duration::from_millis(2));
        for event in server.poll(now()).expect("poll") {
            if let TransportEvent::StreamData {
                id,
                stream_id,
                data,
            } = event
            {
                let len = data.len();
                seen += len;
                assert_eq!(allocation_len(data), len, "the copy is exactly sized");
                server.ack_stream(id, stream_id, len).expect("ack");
            }
        }
    }
    assert!(seen > 0);
}

#[test]
fn opens_past_peer_credit_keep_their_ids_and_a_reset_one_is_released_at_once() {
    let mut server = listening_server(QuicLimits {
        max_streams_per_connection: 3,
        max_pending_bytes_per_stream: 4_000,
        max_pending_connection_bytes: 4_000,
        control_stream_reserve_bytes: 0,
        ..QuicLimits::default()
    });
    let (mut peer, id) = accept(&mut server, &mut [], |config| {
        config.max_concurrent_bidi_streams(VarInt::from_u32(0));
    });

    let first = server.open_stream(id).expect("first");
    let second = server.open_stream(id).expect("second");
    assert!(matches!(
        server.send_stream(id, first, Bytes::from(vec![1; 4_000])),
        Err(TransportError::Full { .. })
    ));
    server.close_stream_write(id, first).expect("queued FIN");
    let second_payload = Bytes::from(vec![2; 100]);
    let Err(TransportError::Full { unsent, .. }) =
        server.send_stream(id, second, second_payload.clone())
    else {
        panic!("the stream is not admitted");
    };
    assert_eq!(unsent, second_payload);

    server.reset_stream(id, first).expect("reset pending");
    assert_eq!(server.connections[&id].pending_write_bytes(), 0);
    let mut events = server.poll(now()).expect("poll");
    assert!(!events.contains(&TransportEvent::StreamWritable {
        id,
        stream_id: second
    }));

    let third = server.open_stream(id).expect("third");
    assert_eq!(server.connections[&id].local_slots_used(), 3);
    peer.conn()
        .set_max_concurrent_streams(Dir::Bi, VarInt::from_u32(3));
    drive_until(
        &mut server,
        &mut [&mut peer],
        &mut events,
        "pending streams admitted",
        |events| {
            events.contains(&TransportEvent::StreamOpened {
                id,
                stream_id: third,
            })
        },
    );
    assert!(events.contains(&TransportEvent::StreamWritable {
        id,
        stream_id: second
    }));
    server
        .send_stream(id, second, second_payload.clone())
        .expect("resent");
    server.close_stream_write(id, second).expect("FIN");
    server
        .send_stream(id, third, Bytes::from_static(b"third"))
        .expect("third");
    server.close_stream_write(id, third).expect("FIN");

    let mut received = [Vec::new(), Vec::new()];
    let mut finished = [false, false];
    let start = Instant::now();
    while finished != [true, true] {
        assert!(start.elapsed() < Duration::from_secs(10), "{received:?}");
        peer.pump();
        std::thread::sleep(Duration::from_millis(1));
        events.extend(server.poll(now()).expect("poll"));
        peer.pump();
        for (index, stream) in [second, third].into_iter().enumerate() {
            let (data, fin) = peer.read(stream.as_u64());
            received[index].extend(data);
            finished[index] |= fin;
        }
    }
    assert_eq!((first, second, third), (1.into(), 5.into(), 9.into()));
    assert_eq!(received[0], second_payload);
    assert_eq!(received[1], b"third");
    assert!(peer_saw_reset(&mut peer, first.as_u64()));
    assert_eq!(
        peer.conn().send_stream(sid(first.as_u64())).stopped(),
        Ok(Some(VarInt::from_u32(0))),
        "the reset stream is stopped on the wire too"
    );
    assert_eq!(
        events
            .iter()
            .filter(|event| **event
                == TransportEvent::StreamClosed {
                    id,
                    stream_id: first
                })
            .count(),
        1
    );
    assert_eq!(server.connections[&id].local_slots_used(), 2);
}

/// A connected pair of transports on loopback with `limits` on both.
fn connected_pair(
    limits: QuicLimits,
) -> (QuicTransport, QuicTransport, ConnectionId, ConnectionId) {
    let mut server = listening_server(limits.clone());
    let mut client = loopback(QuicNodeConfig::generate().with_limits(limits));
    let client_id = client.dial(&peer_addr(&server)).expect("dial");
    let mut server_id = None;
    let mut client_connected = false;
    let start = Instant::now();
    while server_id.is_none() || !client_connected {
        assert!(start.elapsed() < Duration::from_secs(5), "no handshake");
        std::thread::sleep(Duration::from_millis(1));
        for event in server.poll(now()).expect("server poll") {
            if let TransportEvent::Connected { id, .. } = event {
                server_id = Some(id);
            }
        }
        client_connected |= client
            .poll(now())
            .expect("client poll")
            .iter()
            .any(|event| matches!(event, TransportEvent::Connected { .. }));
    }
    (server, client, server_id.expect("server id"), client_id)
}

#[test]
fn a_close_is_local_on_the_closing_side_and_remote_on_the_peer() {
    let (mut server, mut client, server_id, client_id) = connected_pair(QuicLimits::default());
    client.close(client_id).expect("close");

    let mut events = Vec::new();
    let mut client_events = Vec::new();
    let start = Instant::now();
    while !events.contains(&TransportEvent::Closed {
        id: server_id,
        reason: ConnectionCloseReason::Remote { code: 0 },
    }) {
        assert!(start.elapsed() < Duration::from_secs(5), "{events:?}");
        std::thread::sleep(Duration::from_millis(1));
        client_events.extend(client.poll(now()).expect("client poll"));
        events.extend(server.poll(now()).expect("server poll"));
    }
    while !client_events.contains(&TransportEvent::Closed {
        id: client_id,
        reason: ConnectionCloseReason::Local,
    }) {
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "{client_events:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
        client_events.extend(client.poll(now()).expect("client poll"));
    }
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, TransportEvent::Error { .. })),
        "{events:?}"
    );
}

const CONTROLLERS: [CongestionController; 3] = [
    CongestionController::Cubic,
    CongestionController::NewReno,
    CongestionController::Bbr,
];

/// A server mid-transfer to a raw peer: its congestion window is full and
/// more stream data is queued. What filled the window is discarded, never
/// sent, and the retry queue is short, so no burst can overflow a socket
/// buffer and drop the close behind it.
fn congested_server(
    congestion_controller: CongestionController,
) -> (QuicTransport, RawPeer, ConnectionId) {
    let mut server = listening_server(QuicLimits {
        congestion_controller,
        max_pending_datagrams: 16,
        ..QuicLimits::default()
    });
    let (peer, id) = accept(&mut server, &mut [], |transport| {
        transport.stream_receive_window(VarInt::from_u32(8 << 20));
        transport.receive_window(VarInt::from_u32(8 << 20));
    });
    server.socket().blocked = true;
    let engine = server.connections.get_mut(&id).expect("conn").engine();
    let sent_before = engine.stats().udp_tx.bytes;
    let stream = server.open_stream(id).expect("open");
    server
        .send_stream(id, stream, Bytes::from(vec![7; 4 << 20]))
        .expect("send");

    let engine = server.connections.get_mut(&id).expect("conn").engine();
    let mut paced = Instant::now();
    let mut discarded = Vec::new();
    loop {
        paced += Duration::from_secs(1);
        discarded.clear();
        if engine.poll_transmit(paced, 1, &mut discarded).is_none() {
            break;
        }
    }
    let stats = engine.stats();
    let in_flight = stats.udp_tx.bytes - sent_before;
    assert!(
        in_flight + 2 * u64::from(stats.path.current_mtu) > stats.path.cwnd,
        "{congestion_controller:?}: {in_flight} of {} bytes in flight",
        stats.path.cwnd
    );
    server.socket().clear();
    server.socket().blocked = false;
    (server, peer, id)
}

/// Pumps `peer` until its connection is lost, well before any idle timeout,
/// and returns why.
fn peer_loss(peer: &mut RawPeer) -> ConnectionError {
    let start = Instant::now();
    loop {
        peer.pump();
        let lost = peer.events.drain(..).find_map(|event| match event {
            Event::ConnectionLost { reason } => Some(reason),
            _ => None,
        });
        if let Some(reason) = lost {
            return reason;
        }
        assert!(
            start.elapsed() < Duration::from_secs(5),
            "the peer never heard of the close"
        );
        std::thread::sleep(Duration::from_millis(1));
    }
}

/// Whether the peer lost its connection to minip2p's own close.
fn is_application_close(reason: &ConnectionError) -> bool {
    matches!(reason, ConnectionError::ApplicationClosed(close)
        if close.error_code == VarInt::from_u32(0))
}

#[test]
fn dropping_a_transport_mid_transfer_closes_the_peer() {
    for controller in CONTROLLERS {
        let (server, mut peer, _) = congested_server(controller);
        drop(server);
        let reason = peer_loss(&mut peer);
        assert!(is_application_close(&reason), "{controller:?}: {reason:?}");
    }
}

/// The engine closes by itself here, without the adapter's `close`: the peer
/// stops a stream the server never opened.
#[test]
fn a_protocol_error_mid_transfer_closes_the_peer() {
    for controller in CONTROLLERS {
        let (mut server, mut peer, id) = congested_server(controller);
        let unopened = quinn_proto::StreamId::new(quinn_proto::Side::Server, Dir::Bi, 9);
        peer.stop(u64::from(unopened), 0);
        peer.service();

        let mut events = Vec::new();
        let start = Instant::now();
        while !events
            .iter()
            .any(|event| matches!(event, TransportEvent::Closed { .. }))
        {
            assert!(start.elapsed() < Duration::from_secs(5), "{events:?}");
            std::thread::sleep(Duration::from_millis(1));
            events.extend(server.poll(now()).expect("server poll"));
        }
        assert!(
            events.iter().any(|event| matches!(event,
                TransportEvent::Closed { id: closed, reason: ConnectionCloseReason::Error(_) }
                    if *closed == id)),
            "{events:?}"
        );
        let reason = peer_loss(&mut peer);
        assert!(
            matches!(&reason, ConnectionError::ConnectionClosed(close)
                if close.error_code == TransportErrorCode::STREAM_STATE_ERROR),
            "{controller:?}: {reason:?}"
        );
    }
}

#[test]
fn a_close_mid_transfer_waits_for_a_socket_that_pushes_back() {
    let (mut server, mut peer, id) = congested_server(CongestionController::Cubic);
    server.socket().blocked = true;
    while server.socket().allowance() > 0 {
        server
            .socket()
            .retain_datagram(b"queued", peer.local_addr());
    }
    server.close(id).expect("close");
    server.socket().blocked = false;
    server.poll(now()).expect("server poll");
    let reason = peer_loss(&mut peer);
    assert!(is_application_close(&reason), "{reason:?}");
}

#[test]
fn quic_datagrams_are_not_advertised() {
    let mut server = listening_server(QuicLimits::default());
    let (mut peer, _) = accept(&mut server, &mut [], |_| {});
    assert_eq!(peer.conn().datagrams().max_size(), None);
}

#[test]
fn keepalive_holds_a_live_idle_pair_and_a_dead_peer_still_times_out() {
    const IDLE_MS: u64 = 400;
    let (mut server, mut client, _, client_id) = connected_pair(QuicLimits {
        idle_timeout_ms: IDLE_MS,
        ..QuicLimits::default()
    });

    let until = Instant::now() + Duration::from_millis(4 * IDLE_MS);
    while Instant::now() < until {
        for node in [&mut server, &mut client] {
            let events = node.poll(now()).expect("poll");
            assert!(
                !events
                    .iter()
                    .any(|event| matches!(event, TransportEvent::Closed { .. })),
                "a live idle connection closed: {events:?}"
            );
        }
        std::thread::sleep(Duration::from_millis(5));
    }

    let silent_from = Instant::now();
    let mut closed = false;
    while !closed {
        assert!(
            silent_from.elapsed() < Duration::from_secs(10),
            "a dead peer never timed out"
        );
        std::thread::sleep(Duration::from_millis(5));
        closed = client
            .poll(now())
            .expect("poll")
            .contains(&TransportEvent::Closed {
                id: client_id,
                reason: ConnectionCloseReason::TimedOut,
            });
    }
}

#[test]
fn idle_polls_service_no_connection_and_traffic_services_only_its_own() {
    let mut server = listening_server(QuicLimits {
        idle_timeout_ms: 3_600_000,
        ..QuicLimits::default()
    });
    let mut peers: Vec<RawPeer> = Vec::new();
    for _ in 0..4 {
        let (peer, _) = accept(&mut server, &mut [], |_| {});
        peers.push(peer);
    }
    for _ in 0..10 {
        std::thread::sleep(Duration::from_millis(10));
        for peer in &mut peers {
            peer.pump();
        }
        server.poll(now()).expect("poll");
    }

    server.services = 0;
    for _ in 0..5 {
        assert!(server.poll(now()).expect("idle poll").is_empty());
    }
    assert_eq!(server.services, 0, "idle connections are not visited");
    assert!(
        server.next_deadline().is_some(),
        "the earliest timer still comes from the index"
    );

    let peer = &mut peers[0];
    let stream = peer.open();
    peer.write(stream, b"wake one");
    peer.service();
    await_input(&mut server);
    server.services = 0;
    let events = server.poll(now()).expect("poll");
    assert_eq!(stream_bytes(&events, stream), b"wake one");
    assert_eq!(server.services, 1, "only the connection with traffic");
}

#[test]
fn ending_a_write_side_reports_a_closing_connection_as_closed() {
    let (_server, mut client, _server_id, client_id) = connected_pair(QuicLimits::default());
    let live = client.open_stream(client_id).expect("open");
    let ended = client.open_stream(client_id).expect("open");
    client.close_stream_write(client_id, live).expect("close");
    assert!(matches!(
        client.close_stream_write(client_id, live),
        Err(TransportError::StreamCloseWriteFailed { .. })
    ));

    client.close(client_id).expect("close");
    for result in [
        client.close_stream_write(client_id, ended),
        client.send_stream(client_id, ended, Bytes::from_static(b"late")),
    ] {
        assert!(
            matches!(result, Err(TransportError::ConnectionClosed { id, .. }) if id == client_id),
            "{result:?}"
        );
    }
}
