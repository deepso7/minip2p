//! libp2p WebTransport end to end: `WebTransportClient` over the test-only
//! quinn client, against a real `QuicTransport` listener.

use std::sync::LazyLock;
use std::time::{Duration, Instant};

use minip2p_core::platform::{Clock, Now, StdClock, StdEntropy};
use minip2p_core::{Multiaddr, PeerAddr, Protocol};
use minip2p_identity::Ed25519Keypair;
use minip2p_quic::pki_types::pem::PemObject;
use minip2p_quic::pki_types::{CertificateDer, PrivateKeyDer};
use minip2p_quic::{
    QuicBindError, QuicNodeConfig, QuicTransport, WebTransportCertificateError,
    WebTransportCertificates,
};
use minip2p_swarm::{SwarmBuilder, SwarmCore, SwarmEvent};
use minip2p_tls::webtransport;
use minip2p_transport::ConnectionCloseReason;
use minip2p_transport::{
    Bytes, ConnectionEndpoint, ConnectionId, StreamId, Transport, TransportEvent,
};
use minip2p_webtransport::h3::{code, webtransport_code_to_h3};
use minip2p_webtransport::{StreamHandle, WebTransportClient};

#[path = "common/wt_client.rs"]
mod wt_client;
use wt_client::{Options, QuinnIo, Wire, WireEvent};

type Client = WebTransportClient<QuinnIo, StdEntropy>;

static EPOCH: LazyLock<Instant> = LazyLock::new(Instant::now);

/// Samples one clock for every transport in the binary.
fn now() -> Now {
    StdClock::with_epoch(*EPOCH).now()
}

/// A listener serving `quic-v1` and WebTransport on one loopback socket.
fn server() -> QuicTransport {
    let mut server = server_with(QuicNodeConfig::generate());
    server.listen_on_bound_addrs().expect("listen");
    server
}

/// `quic-v1` and WebTransport bound on one loopback socket, not listening.
fn server_with(config: QuicNodeConfig) -> QuicTransport {
    let addrs: Vec<Multiaddr> = [
        "/ip4/127.0.0.1/udp/0/quic-v1",
        "/ip4/127.0.0.1/udp/0/quic-v1/webtransport",
    ]
    .iter()
    .map(|addr| addr.parse().expect("multiaddr"))
    .collect();
    QuicTransport::bind(config, &addrs).expect("bind")
}

/// The server's WebTransport address, with its certhash and `/p2p`.
fn webtransport_addr(server: &QuicTransport) -> PeerAddr {
    server
        .local_peer_addrs()
        .expect("peer addrs")
        .into_iter()
        .find(|addr| addr.transport().is_webtransport())
        .expect("a WebTransport address")
}

fn client(options: Options) -> Client {
    WebTransportClient::new(
        QuinnIo::new(options),
        Ed25519Keypair::generate(),
        StdEntropy::new(),
    )
}

/// Both ends' events so far.
#[derive(Default)]
struct Seen {
    server: Vec<TransportEvent>,
    client: Vec<TransportEvent>,
    /// The wall clock the server is polled with, when mocked.
    server_unix: Option<u64>,
}

/// The server's sample: [`now`], with its wall clock mocked when asked.
fn server_now(unix: Option<u64>) -> Now {
    let now = now();
    unix.map_or(now, |unix| now.with_unix_seconds(unix))
}

/// Polls both until `done` accepts what they reported.
fn drive(
    server: &mut QuicTransport,
    client: &mut Client,
    seen: &mut Seen,
    what: &str,
    mut done: impl FnMut(&Seen) -> bool,
) {
    let start = Instant::now();
    while !done(seen) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out waiting for {what}; server: {:?}; client: {:?}",
            seen.server,
            seen.client
        );
        std::thread::sleep(Duration::from_millis(1));
        let server_now = server_now(seen.server_unix);
        seen.server
            .extend(server.poll(server_now).expect("server poll"));
        seen.client.extend(client.poll(now()).expect("client poll"));
    }
}

fn connected(events: &[TransportEvent]) -> Option<(ConnectionId, ConnectionEndpoint)> {
    events.iter().find_map(|event| match event {
        TransportEvent::Connected { id, endpoint } => Some((*id, (**endpoint).clone())),
        _ => None,
    })
}

fn incoming_stream(events: &[TransportEvent]) -> Option<StreamId> {
    events.iter().find_map(|event| match event {
        TransportEvent::IncomingStream { stream_id, .. } => Some(*stream_id),
        _ => None,
    })
}

/// Every byte `events` delivered on `stream`, in order.
fn stream_bytes(events: &[TransportEvent], stream: StreamId) -> Vec<u8> {
    events
        .iter()
        .filter_map(|event| match event {
            TransportEvent::StreamData {
                stream_id, data, ..
            } if *stream_id == stream => Some(data.to_vec()),
            _ => None,
        })
        .flatten()
        .collect()
}

fn remote_closed(events: &[TransportEvent], stream: StreamId) -> bool {
    events.iter().any(|event| {
        matches!(event, TransportEvent::StreamRemoteWriteClosed { stream_id, .. } if *stream_id == stream)
    })
}

/// Dials the server and drives both ends to `Connected`.
fn connect(
    server: &mut QuicTransport,
    client: &mut Client,
    seen: &mut Seen,
) -> (ConnectionEndpoint, ConnectionEndpoint) {
    client.dial(&webtransport_addr(server)).expect("dial");
    drive(server, client, seen, "both ends connected", |seen| {
        connected(&seen.server).is_some() && connected(&seen.client).is_some()
    });
    let (_, server_end) = connected(&seen.server).expect("server connected");
    let (_, client_end) = connected(&seen.client).expect("client connected");
    (server_end, client_end)
}

#[test]
fn a_client_connects_and_both_ends_agree_who_and_which_connection() {
    let mut server = server();
    let mut client = client(Options::default());
    let mut seen = Seen::default();

    let (server_end, client_end) = connect(&mut server, &mut client, &mut seen);

    assert_eq!(client_end.peer_id(), Some(&server.local_peer_id()));
    assert!(server_end.peer_id().is_some());
    assert!(server_end.token().is_some());
    assert_eq!(server_end.token(), client_end.token());
    let port = client_end
        .transport()
        .protocols()
        .get(1)
        .cloned()
        .expect("a udp port");
    assert!(server_end.transport().is_webtransport());
    assert_eq!(server_end.transport().certhashes().count(), 0);
    assert!(!server_end.transport().is_quic_transport());
    assert_ne!(server_end.transport().protocols().get(1), Some(&port));
}

#[cfg(feature = "pq")]
#[test]
fn an_h3_client_requiring_the_hybrid_group_connects_with_a_p256_certificate() {
    let mut server = server();
    let signatures = std::sync::Arc::default();
    let mut client = client(Options {
        kx_groups: Some(
            minip2p_quic::tls_kx_groups(minip2p_quic::PqKexPolicy::Require).expect("pq groups"),
        ),
        handshake_signatures: std::sync::Arc::clone(&signatures),
        ..Options::default()
    });
    let mut seen = Seen::default();

    let (_, client_end) = connect(&mut server, &mut client, &mut seen);

    assert_eq!(client_end.peer_id(), Some(&server.local_peer_id()));
    assert_eq!(
        *signatures.lock().expect("signature log"),
        [rustls::SignatureScheme::ECDSA_NISTP256_SHA256]
    );
}

#[cfg(feature = "pq")]
#[test]
fn an_h3_client_requiring_the_hybrid_group_cannot_reach_a_classical_listener() {
    let mut config = QuicNodeConfig::generate();
    config.pq_kex = minip2p_quic::PqKexPolicy::Classical;
    let mut server = server_with(config);
    server.listen_on_bound_addrs().expect("listen");
    let wire = Wire::default();
    let mut client = client(Options {
        kx_groups: Some(
            minip2p_quic::tls_kx_groups(minip2p_quic::PqKexPolicy::Require).expect("pq groups"),
        ),
        wire: wire.clone(),
        ..Options::default()
    });
    let mut seen = Seen::default();
    client.dial(&webtransport_addr(&server)).expect("dial");
    drive(
        &mut server,
        &mut client,
        &mut seen,
        "the client to give up",
        |_| {
            wire.events()
                .iter()
                .any(|event| matches!(event, WireEvent::ConnectionClosed { .. }))
        },
    );
    assert!(connected(&seen.server).is_none());
    assert!(connected(&seen.client).is_none());
}

#[test]
fn a_client_stream_echoes_with_fin() {
    echo_with(Options::default());
}

#[test]
fn a_prefix_split_across_packets_still_opens_the_stream() {
    echo_with(Options {
        split_prefix: true,
        ..Options::default()
    });
}

#[test]
fn a_noise_stream_racing_the_200_is_held_until_the_session_is_accepted() {
    echo_with(Options {
        race_noise: true,
        ..Options::default()
    });
}

/// Connects with `options`, then echoes one stream with FIN.
fn echo_with(options: Options) {
    let mut server = server();
    let mut client = client(options);
    let mut seen = Seen::default();
    connect(&mut server, &mut client, &mut seen);
    let (client_conn, _) = connected(&seen.client).expect("client connected");
    let (server_conn, _) = connected(&seen.server).expect("server connected");

    let stream = client.open_stream(client_conn).expect("open");
    client
        .send_stream(client_conn, stream, Bytes::from_static(b"hello"))
        .expect("send");
    client.close_stream_write(client_conn, stream).expect("fin");
    drive(&mut server, &mut client, &mut seen, "the request", |seen| {
        incoming_stream(&seen.server).is_some_and(|s| remote_closed(&seen.server, s))
    });
    let inbound = incoming_stream(&seen.server).expect("incoming");
    assert_eq!(stream_bytes(&seen.server, inbound), b"hello");
    server.ack_stream(server_conn, inbound, 5).expect("ack");

    server
        .send_stream(server_conn, inbound, Bytes::from_static(b"hello"))
        .expect("echo");
    server
        .close_stream_write(server_conn, inbound)
        .expect("fin");
    drive(&mut server, &mut client, &mut seen, "the echo", |seen| {
        seen.client.iter().any(|event| {
            matches!(event, TransportEvent::StreamClosed { stream_id, .. } if *stream_id == stream)
        })
    });
    assert_eq!(stream_bytes(&seen.client, stream), b"hello");
    assert!(remote_closed(&seen.client, stream));
}

#[test]
fn a_server_stream_reaches_the_client_without_its_prefix() {
    let mut server = server();
    let mut client = client(Options::default());
    let mut seen = Seen::default();
    connect(&mut server, &mut client, &mut seen);
    let (server_conn, _) = connected(&seen.server).expect("server connected");

    let stream = server.open_stream(server_conn).expect("open");
    server
        .send_stream(server_conn, stream, Bytes::from_static(b"from the server"))
        .expect("send");
    server.close_stream_write(server_conn, stream).expect("fin");
    drive(
        &mut server,
        &mut client,
        &mut seen,
        "the server stream",
        |seen| incoming_stream(&seen.client).is_some_and(|s| remote_closed(&seen.client, s)),
    );
    let inbound = incoming_stream(&seen.client).expect("incoming");
    assert_eq!(stream_bytes(&seen.client, inbound), b"from the server");
}

/// Dials the address `target` makes of the server's WebTransport address,
/// and drives until the client's connection closes. Returns why, after
/// checking neither end reported it connected.
fn failed_dial(target: impl FnOnce(PeerAddr) -> PeerAddr) -> String {
    failed_dial_on(server(), Options::default(), target)
}

/// [`failed_dial`] against `server`, from a client with `options`.
fn failed_dial_on(
    mut server: QuicTransport,
    options: Options,
    target: impl FnOnce(PeerAddr) -> PeerAddr,
) -> String {
    let mut client = client(options);
    let mut seen = Seen::default();
    client
        .dial(&target(webtransport_addr(&server)))
        .expect("dial");
    drive(
        &mut server,
        &mut client,
        &mut seen,
        "the client to fail",
        |seen| {
            seen.client
                .iter()
                .any(|event| matches!(event, TransportEvent::Closed { .. }))
        },
    );
    for _ in 0..20 {
        std::thread::sleep(Duration::from_millis(2));
        seen.server.extend(server.poll(now()).expect("server poll"));
    }
    assert_eq!(connected(&seen.client), None);
    assert_eq!(connected(&seen.server), None, "{:?}", seen.server);
    seen.client
        .iter()
        .find_map(|event| match event {
            TransportEvent::Closed {
                reason: ConnectionCloseReason::Error(reason),
                ..
            } => Some(reason.clone()),
            _ => None,
        })
        .expect("closed with an error")
}

#[test]
fn a_dialed_certhash_the_server_does_not_list_fails_the_client() {
    let reason = failed_dial(|addr| {
        let (mut transport, peer) = addr.into_parts();
        transport.push(Protocol::Certhash(minip2p_tls::webtransport::certhash(
            b"some other certificate",
        )));
        PeerAddr::new(transport, peer).expect("peer addr")
    });
    assert!(reason.contains("certhash"), "{reason}");
}

#[test]
fn a_wrong_peer_id_fails_the_client() {
    let reason = failed_dial(|addr| {
        PeerAddr::new(
            addr.transport().clone(),
            Ed25519Keypair::generate().peer_id(),
        )
        .expect("peer addr")
    });
    assert!(reason.contains("Noise"), "{reason}");
}

#[test]
fn identify_and_ping_run_over_webtransport() {
    let server_key = Ed25519Keypair::generate();
    let client_key = Ed25519Keypair::generate();
    let mut transport = server_with(QuicNodeConfig::new(server_key.clone()));
    let addr = webtransport_addr(&transport);
    transport.listen_on_bound_addrs().expect("listen");
    let mut server: SwarmCore<QuicTransport, StdEntropy> = SwarmBuilder::new(&server_key)
        .build_core(transport, StdEntropy::new())
        .expect("server swarm");
    let mut client: SwarmCore<Client, StdEntropy> = SwarmBuilder::new(&client_key)
        .build_core(
            WebTransportClient::new(
                QuinnIo::new(Options::default()),
                client_key.clone(),
                StdEntropy::new(),
            ),
            StdEntropy::new(),
        )
        .expect("client swarm");

    client.dial(&addr).expect("dial");
    let mut server_events = Vec::new();
    let mut client_events = Vec::new();
    let mut pinged = false;
    let start = Instant::now();
    loop {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "server: {server_events:?}; client: {client_events:?}"
        );
        std::thread::sleep(Duration::from_millis(1));
        let now = now();
        server_events.extend(server.poll(now).expect("server poll"));
        client_events.extend(client.poll(now).expect("client poll"));
        let identified = |events: &[SwarmEvent], peer: &minip2p_core::PeerId| {
            events.iter().any(|event| {
                matches!(event, SwarmEvent::IdentifyReceived { peer_id, .. } if peer_id == peer)
            })
        };
        if !pinged
            && identified(&client_events, &server_key.peer_id())
            && identified(&server_events, &client_key.peer_id())
        {
            client
                .ping(&server_key.peer_id(), now.monotonic_ms)
                .expect("client ping");
            server
                .ping(&client_key.peer_id(), now.monotonic_ms)
                .expect("server ping");
            pinged = true;
        }
        let measured = |events: &[SwarmEvent]| {
            events
                .iter()
                .any(|event| matches!(event, SwarmEvent::PingRttMeasured { .. }))
        };
        if measured(&client_events) && measured(&server_events) {
            break;
        }
    }
}

#[test]
fn local_addresses_report_the_bound_shapes_and_relisten_ignores_certhashes() {
    let mut transport = server_with(QuicNodeConfig::generate());
    let addrs = transport.local_addresses();
    assert_eq!(addrs.len(), 2, "{addrs:?}");
    assert!(addrs[0].is_quic_transport());
    assert!(addrs[1].is_webtransport());
    assert_eq!(addrs[1].certhashes().count(), 2);
    assert_eq!(
        addrs[1].without_certhashes().protocols()[..3],
        addrs[0].protocols()[..]
    );

    assert_eq!(transport.listen(&addrs[1]), Ok(addrs[1].clone()));
    let mut stale = addrs[1].without_certhashes();
    stale.push(Protocol::Certhash(minip2p_tls::webtransport::certhash(
        b"an older certificate",
    )));
    assert_eq!(transport.listen(&stale), Ok(addrs[1].clone()));

    let only: Multiaddr = "/ip4/127.0.0.1/udp/0/quic-v1/webtransport"
        .parse()
        .expect("multiaddr");
    let webtransport_only = QuicTransport::bind(QuicNodeConfig::generate(), &[only]).expect("bind");
    let addrs = webtransport_only.local_addresses();
    assert_eq!(addrs.len(), 1, "{addrs:?}");
    assert!(addrs[0].is_webtransport());
}

/// The HTTP/3 code that carries minip2p's stream code 0.
fn wt_zero() -> u64 {
    webtransport_code_to_h3(0)
}

fn closed(events: &[TransportEvent]) -> Option<ConnectionCloseReason> {
    events.iter().find_map(|event| match event {
        TransportEvent::Closed { reason, .. } => Some(reason.clone()),
        _ => None,
    })
}

fn has_error(events: &[TransportEvent]) -> bool {
    events
        .iter()
        .any(|event| matches!(event, TransportEvent::Error { .. }))
}

/// Polls both ends until both report `Closed`.
fn drive_until_closed(server: &mut QuicTransport, client: &mut Client, seen: &mut Seen) {
    drive(server, client, seen, "both ends closed", |seen| {
        closed(&seen.server).is_some() && closed(&seen.client).is_some()
    });
}

/// Polls both ends until the test client saw QUIC close.
fn drive_until_quic_closed(
    server: &mut QuicTransport,
    client: &mut Client,
    seen: &mut Seen,
    wire: &Wire,
) {
    drive(server, client, seen, "QUIC to close", |_| {
        wire.events()
            .iter()
            .any(|event| matches!(event, WireEvent::ConnectionClosed { .. }))
    });
}

/// A connected server and client whose test client logs the wire.
fn connected_pair() -> (QuicTransport, Client, Seen, Wire) {
    let wire = Wire::default();
    let mut server = server();
    let mut client = client(Options {
        wire: wire.clone(),
        ..Options::default()
    });
    let mut seen = Seen::default();
    connect(&mut server, &mut client, &mut seen);
    (server, client, seen, wire)
}

#[test]
fn a_server_close_sends_the_capsule_before_closing_quic_without_error() {
    let (mut server, mut client, mut seen, wire) = connected_pair();
    let (server_conn, _) = connected(&seen.server).expect("server connected");

    server.close(server_conn).expect("close");
    drive_until_closed(&mut server, &mut client, &mut seen);
    drive_until_quic_closed(&mut server, &mut client, &mut seen, &wire);

    let events = wire.events();
    let capsule = events
        .iter()
        .position(|event| *event == WireEvent::CloseCapsule { code: 0 })
        .unwrap_or_else(|| panic!("no close capsule: {events:?}"));
    let quic_closed = events
        .iter()
        .position(|event| matches!(event, WireEvent::ConnectionClosed { .. }))
        .unwrap_or_else(|| panic!("QUIC never closed: {events:?}"));
    assert!(capsule < quic_closed, "{events:?}");
    assert_eq!(
        events[quic_closed],
        WireEvent::ConnectionClosed {
            code: Some(code::H3_NO_ERROR)
        }
    );
    assert_eq!(closed(&seen.server), Some(ConnectionCloseReason::Local));
    assert_eq!(
        closed(&seen.client),
        Some(ConnectionCloseReason::Remote { code: 0 })
    );
    assert!(!has_error(&seen.server) && !has_error(&seen.client));
}

/// Chrome FINs CONNECT and acknowledges our capsule and FIN in its network
/// stack, before the page's `closed` settles; a QUIC close in that window
/// rejects `closed` with "Connection lost". So after our close, QUIC stays
/// open for the whole Closing phase (at least 500 ms) even though the
/// client already ended the session.
#[test]
fn a_server_close_keeps_quic_open_for_the_closing_phase() {
    let (mut server, mut client, mut seen, wire) = connected_pair();
    let (server_conn, _) = connected(&seen.server).expect("server connected");

    let start = Instant::now();
    server.close(server_conn).expect("close");
    drive_until_quic_closed(&mut server, &mut client, &mut seen, &wire);

    assert!(
        start.elapsed() >= Duration::from_millis(500),
        "QUIC closed {:?} after a local close",
        start.elapsed()
    );
    assert_eq!(
        closed(&seen.client),
        Some(ConnectionCloseReason::Remote { code: 0 })
    );
}

#[test]
fn a_client_close_is_orderly_on_the_server() {
    let (mut server, mut client, mut seen, wire) = connected_pair();
    let (client_conn, _) = connected(&seen.client).expect("client connected");

    client.close(client_conn).expect("close");
    drive_until_closed(&mut server, &mut client, &mut seen);
    drive_until_quic_closed(&mut server, &mut client, &mut seen, &wire);

    assert_eq!(
        closed(&seen.server),
        Some(ConnectionCloseReason::Remote { code: 0 })
    );
    assert!(!has_error(&seen.server));
    let events = wire.events();
    let ended = events
        .iter()
        .position(|event| *event == WireEvent::ConnectEnded)
        .unwrap_or_else(|| panic!("the server never ended CONNECT: {events:?}"));
    assert_eq!(
        events.get(ended + 1..).and_then(|rest| rest.last()),
        Some(&WireEvent::ConnectionClosed {
            code: Some(code::H3_NO_ERROR)
        }),
        "{events:?}"
    );
}

#[test]
fn a_new_browser_stream_during_closing_is_refused_without_events() {
    let (mut server, mut client, mut seen, wire) = connected_pair();
    let (server_conn, _) = connected(&seen.server).expect("server connected");
    let (client_conn, _) = connected(&seen.client).expect("client connected");
    let before = seen.server.len();

    let stream = client.open_stream(client_conn).expect("open");
    client
        .send_stream(client_conn, stream, Bytes::from_static(b"too late"))
        .expect("send");
    seen.client.extend(client.poll(now()).expect("client poll"));
    std::thread::sleep(Duration::from_millis(5));
    server.close(server_conn).expect("close");
    drive_until_closed(&mut server, &mut client, &mut seen);

    let after: Vec<_> = seen.server[before..]
        .iter()
        .filter(|event| !matches!(event, TransportEvent::Closed { .. }))
        .collect();
    assert!(after.is_empty(), "{after:?}");
    assert!(
        wire.events()
            .contains(&WireEvent::StopSending { code: wt_zero() }),
        "{:?}",
        wire.events()
    );
}

#[test]
fn a_wrong_path_gets_its_404_before_the_connection_closes() {
    let wire = Wire::default();
    let mut server = server();
    let mut client = client(Options {
        path: Some("/somewhere-else".into()),
        wire: wire.clone(),
        ..Options::default()
    });
    let mut seen = Seen::default();
    client.dial(&webtransport_addr(&server)).expect("dial");
    drive_until_quic_closed(&mut server, &mut client, &mut seen, &wire);

    let events = wire.events();
    assert_eq!(
        events.first(),
        Some(&WireEvent::Status("404".into())),
        "{events:?}"
    );
    assert!(events.contains(&WireEvent::ConnectionClosed {
        code: Some(code::H3_NO_ERROR)
    }));
    assert_eq!(connected(&seen.server), None);
}

#[test]
fn a_server_reset_carries_the_webtransport_code() {
    let (mut server, mut client, mut seen, wire) = connected_pair();
    let (server_conn, _) = connected(&seen.server).expect("server connected");

    let stream = server.open_stream(server_conn).expect("open");
    server
        .send_stream(server_conn, stream, Bytes::from_static(b"x"))
        .expect("send");
    drive(&mut server, &mut client, &mut seen, "the stream", |seen| {
        incoming_stream(&seen.client).is_some()
    });
    let inbound = incoming_stream(&seen.client).expect("incoming");
    server.reset_stream(server_conn, stream).expect("reset");
    drive(&mut server, &mut client, &mut seen, "the reset", |seen| {
        let events = wire.events();
        events.contains(&WireEvent::Reset { code: wt_zero() })
            && events.contains(&WireEvent::StopSending { code: wt_zero() })
            && write_stopped(&seen.client, inbound).is_some()
    });
    assert_eq!(write_stopped(&seen.client, inbound), Some(0));
}

/// Opens a client stream the server has seen, returning both ids.
fn client_stream(
    server: &mut QuicTransport,
    client: &mut Client,
    seen: &mut Seen,
) -> (StreamId, StreamId) {
    let (client_conn, _) = connected(&seen.client).expect("client connected");
    let stream = client.open_stream(client_conn).expect("open");
    client
        .send_stream(client_conn, stream, Bytes::from_static(b"x"))
        .expect("send");
    drive(server, client, seen, "the stream", |seen| {
        incoming_stream(&seen.server).is_some()
    });
    (stream, incoming_stream(&seen.server).expect("incoming"))
}

fn write_stopped(events: &[TransportEvent], stream: StreamId) -> Option<u64> {
    events.iter().find_map(|event| match event {
        TransportEvent::StreamWriteStopped {
            stream_id,
            error_code,
            ..
        } if *stream_id == stream => Some(*error_code),
        _ => None,
    })
}

#[test]
fn a_client_reset_stops_the_server_with_webtransport_code_zero() {
    let (mut server, mut client, mut seen, _wire) = connected_pair();
    let (client_conn, _) = connected(&seen.client).expect("client connected");
    let (stream, inbound) = client_stream(&mut server, &mut client, &mut seen);

    client.reset_stream(client_conn, stream).expect("reset");
    drive(&mut server, &mut client, &mut seen, "the stop", |seen| {
        write_stopped(&seen.server, inbound).is_some()
    });
    assert_eq!(write_stopped(&seen.server, inbound), Some(0));
}

#[test]
fn a_stop_code_outside_the_webtransport_range_passes_through() {
    let (mut server, mut client, mut seen, _wire) = connected_pair();
    let (stream, inbound) = client_stream(&mut server, &mut client, &mut seen);

    client
        .io_mut()
        .stop_raw(StreamHandle(stream.as_u64()), code::H3_REQUEST_CANCELLED);
    drive(&mut server, &mut client, &mut seen, "the stop", |seen| {
        write_stopped(&seen.server, inbound).is_some()
    });
    assert_eq!(
        write_stopped(&seen.server, inbound),
        Some(code::H3_REQUEST_CANCELLED)
    );
}

/// The certhash of `key`'s certificate for `period`.
fn certhash_of(key: &Ed25519Keypair, period: u64) -> minip2p_core::Multihash {
    let (der, _) = webtransport::webtransport_certificate(key, period).expect("certificate");
    webtransport::certhash(&der)
}

/// The certhashes a transport advertises on its WebTransport address.
fn advertised(transport: &QuicTransport) -> Vec<minip2p_core::Multihash> {
    webtransport_addr(transport)
        .transport()
        .certhashes()
        .copied()
        .collect()
}

fn listening(events: &[TransportEvent]) -> Vec<Multiaddr> {
    events
        .iter()
        .filter_map(|event| match event {
            TransportEvent::Listening { addr } => Some(addr.clone()),
            _ => None,
        })
        .collect()
}

/// A listener on `key` whose wall clock reads `unix`.
fn server_at(key: &Ed25519Keypair, unix: u64) -> QuicTransport {
    let mut server = server_with(QuicNodeConfig::new(key.clone()));
    server.listen_on_bound_addrs().expect("listen");
    server.poll(server_now(Some(unix))).expect("poll");
    server
}

#[test]
fn a_period_boundary_rotates_the_certificate_and_keeps_live_connections() {
    let key = Ed25519Keypair::generate();
    let k = 2_000;
    let boundary = (k + 1) * webtransport::PERIOD_SECS;
    let mut server = server_at(&key, boundary - 5);
    assert_eq!(
        advertised(&server),
        [certhash_of(&key, k), certhash_of(&key, k + 1)]
    );
    let before = server_now(Some(boundary - 5));
    let deadline = server.next_deadline().expect("a rotation deadline");
    assert!(deadline <= before.deadline_after(5_000), "{deadline:?}");
    let old_addr = webtransport_addr(&server);
    let revision = server.local_addresses_revision();

    let mut live = client(Options::default());
    let mut seen = Seen {
        server_unix: Some(boundary - 5),
        ..Seen::default()
    };
    connect(&mut server, &mut live, &mut seen);
    let (client_conn, _) = connected(&seen.client).expect("client connected");

    seen.server.clear();
    seen.server_unix = Some(boundary);
    seen.server
        .extend(server.poll(server_now(Some(boundary))).expect("poll"));
    let new_hashes = [certhash_of(&key, k + 1), certhash_of(&key, k + 2)];
    assert_eq!(advertised(&server), new_hashes);
    assert_ne!(server.local_addresses_revision(), revision);
    assert_eq!(
        listening(&seen.server),
        [webtransport_addr(&server).transport().clone()]
    );
    let later = server.poll(server_now(Some(boundary + 1))).expect("poll");
    assert!(listening(&later).is_empty(), "{later:?}");

    let stream = live.open_stream(client_conn).expect("open");
    live.send_stream(client_conn, stream, Bytes::from_static(b"after"))
        .expect("send");
    drive(
        &mut server,
        &mut live,
        &mut seen,
        "a stream after rotation",
        |seen| incoming_stream(&seen.server).is_some(),
    );

    let mut late = client(Options::default());
    let mut late_seen = Seen {
        server_unix: Some(boundary + 1),
        ..Seen::default()
    };
    late.dial(&old_addr).expect("dial");
    drive(
        &mut server,
        &mut late,
        &mut late_seen,
        "an old-period dial",
        |seen| connected(&seen.client).is_some(),
    );
}

#[test]
fn clock_jumps_and_restarts_yield_the_current_periods_hashes() {
    let key = Ed25519Keypair::generate();
    let k = 2_000;
    let mut server = server_at(&key, k * webtransport::PERIOD_SECS + 10);

    for period in [k + 5, k + 2] {
        let unix = period * webtransport::PERIOD_SECS + 100;
        let events = server.poll(server_now(Some(unix))).expect("poll");
        let expected = [certhash_of(&key, period), certhash_of(&key, period + 1)];
        assert_eq!(advertised(&server), expected);
        assert_eq!(listening(&events).len(), 1, "{events:?}");
    }

    let boundary = (k + 3) * webtransport::PERIOD_SECS;
    server.poll(server_now(Some(boundary))).expect("poll");
    let restarted = server_at(&key, boundary);
    assert_eq!(advertised(&restarted), advertised(&server));
}

/// A fixture certificate chain from `tests/fixtures/ca/`.
fn pem_certs(pem: &[u8]) -> Vec<CertificateDer<'static>> {
    CertificateDer::pem_slice_iter(pem)
        .collect::<Result<_, _>>()
        .expect("fixture certificates")
}

fn pem_key(pem: &[u8]) -> PrivateKeyDer<'static> {
    PrivateKeyDer::from_pem_slice(pem).expect("fixture key")
}

const LOCALHOST: &[u8] = include_bytes!("fixtures/ca/localhost.pem");
/// A `localhost` leaf plus the intermediate that signed it, as a full chain.
const CHAIN: &[u8] = include_bytes!("fixtures/ca/chain.pem");
const CHAIN_KEY: &[u8] = include_bytes!("fixtures/ca/chain.key");

/// A node presenting `chain` and `key` to WebTransport clients.
fn provided(chain: &[u8], key: &[u8]) -> QuicNodeConfig {
    QuicNodeConfig::generate().with_webtransport_certificates(WebTransportCertificates::Provided {
        chain: pem_certs(chain),
        key: pem_key(key),
    })
}

/// A dual-socket listener serving the fixture `localhost` chain, whose
/// leaf only reaches the root through the intermediate it also sends.
fn ca_server() -> QuicTransport {
    let mut server = server_with(provided(CHAIN, CHAIN_KEY));
    server.listen_on_bound_addrs().expect("listen");
    server
}

/// A client verifying with WebPKI against `root`, as `server_name`.
fn webpki(root: &[u8], server_name: &str) -> Options {
    let mut roots = rustls::RootCertStore::empty();
    for cert in pem_certs(root) {
        roots.add(cert).expect("root");
    }
    Options {
        roots: Some(std::sync::Arc::new(roots)),
        server_name: Some(server_name.into()),
        ..Options::default()
    }
}

const CA: &[u8] = include_bytes!("fixtures/ca/ca.pem");

#[test]
fn a_ca_signed_certificate_serves_webpki_clients_and_libp2p_keeps_its_own() {
    let mut server = ca_server();
    let addr = webtransport_addr(&server);
    assert_eq!(addr.transport().certhashes().count(), 0, "{addr}");

    let mut client = client(webpki(CA, "localhost"));
    let mut seen = Seen::default();
    let (_, client_end) = connect(&mut server, &mut client, &mut seen);
    assert_eq!(client_end.peer_id(), Some(&server.local_peer_id()));

    let mut peer = QuicTransport::bind(
        QuicNodeConfig::generate(),
        &["/ip4/127.0.0.1/udp/0/quic-v1".parse().expect("multiaddr")],
    )
    .expect("bind");
    let quic = server
        .local_peer_addrs()
        .expect("peer addrs")
        .into_iter()
        .find(|addr| addr.transport().is_quic_transport())
        .expect("a quic-v1 address");
    peer.dial(&quic).expect("dial");
    let start = Instant::now();
    let mut peer_events = Vec::new();
    while connected(&peer_events).is_none() {
        assert!(start.elapsed() < Duration::from_secs(10), "{peer_events:?}");
        std::thread::sleep(Duration::from_millis(1));
        server.poll(now()).expect("server poll");
        peer_events.extend(peer.poll(now()).expect("peer poll"));
    }
}

#[test]
fn a_ca_signed_certificate_fails_an_untrusted_root_or_another_name() {
    let other_ca = include_bytes!("fixtures/ca/other-ca.pem");
    for (options, expected) in [
        (webpki(other_ca, "localhost"), "UnknownIssuer"),
        (webpki(CA, "example.com"), "not valid for name"),
    ] {
        let reason = failed_dial_on(ca_server(), options, |addr| addr);
        assert!(reason.contains(expected), "{reason}");
    }
}

/// Why binding a WebTransport socket with `chain` and `key` fails.
fn bind_error(chain: &[u8], key: &[u8]) -> String {
    let addr: Multiaddr = "/ip4/127.0.0.1/udp/0/quic-v1/webtransport"
        .parse()
        .expect("multiaddr");
    let error = QuicTransport::bind(provided(chain, key), &[addr])
        .err()
        .expect("a bind error");
    match error {
        QuicBindError::WebTransportCertificate(reason) => reason,
        other => format!("not a certificate error: {other}"),
    }
}

#[test]
fn an_expired_leaf_or_a_mismatched_key_fails_at_bind() {
    let expired = include_bytes!("fixtures/ca/expired.pem");
    let expired_key = include_bytes!("fixtures/ca/expired.key");
    let reason = bind_error(expired, expired_key);
    assert!(reason.contains("expired at 2021-01-01"), "{reason}");
    let reason = bind_error(LOCALHOST, expired_key);
    assert!(reason.contains("does not match"), "{reason}");
}

#[test]
fn a_provided_certificate_never_rotates() {
    let mut server = ca_server();
    let boundary = 2_001 * webtransport::PERIOD_SECS;
    server.poll(server_now(Some(boundary - 5))).expect("poll");
    let addrs = server.local_addresses();
    let revision = server.local_addresses_revision();
    assert_eq!(server.next_deadline(), None);

    for unix in [boundary, boundary + 365 * 24 * 60 * 60] {
        let events = server.poll(server_now(Some(unix))).expect("poll");
        assert!(listening(&events).is_empty(), "{events:?}");
        assert_eq!(server.local_addresses(), addrs);
        assert_eq!(server.local_addresses_revision(), revision);
        assert_eq!(server.next_deadline(), None);
    }

    let webtransport = addrs
        .iter()
        .find(|addr| addr.is_webtransport())
        .expect("a WebTransport address");
    assert_eq!(webtransport.certhashes().count(), 0);
    assert_eq!(server.listen(webtransport), Ok(webtransport.clone()));
}

const LOCALHOST_KEY: &[u8] = include_bytes!("fixtures/ca/localhost.key");

/// `addr` pinned to the first certificate in `chain`: a dial succeeds only
/// if TLS presents that leaf and Noise lists its hash.
fn pinned_to(chain: &[u8], addr: PeerAddr) -> PeerAddr {
    let leaf = pem_certs(chain).remove(0);
    let (mut transport, peer) = addr.into_parts();
    transport.push(Protocol::Certhash(webtransport::certhash(&leaf)));
    PeerAddr::new(transport, peer).expect("peer addr")
}

/// Dials `addr` from a fresh client with `options` and drives until both
/// ends connect.
fn dial_ok(server: &mut QuicTransport, options: Options, addr: &PeerAddr) {
    let mut client = client(options);
    let mut seen = Seen::default();
    client.dial(addr).expect("dial");
    drive(server, &mut client, &mut seen, "a dial", |seen| {
        connected(&seen.server).is_some() && connected(&seen.client).is_some()
    });
}

#[test]
fn a_replaced_certificate_serves_new_handshakes_and_keeps_live_connections() {
    let mut server = ca_server();
    let addr = webtransport_addr(&server);
    let revision = server.local_addresses_revision();
    let mut live = client(webpki(CA, "localhost"));
    let mut seen = Seen::default();
    connect(&mut server, &mut live, &mut seen);
    let (live_conn, _) = connected(&seen.client).expect("client connected");

    server
        .replace_webtransport_certificate(pem_certs(LOCALHOST), pem_key(LOCALHOST_KEY))
        .expect("replace");
    assert_eq!(webtransport_addr(&server), addr);
    assert_eq!(server.local_addresses_revision(), revision);

    seen.server.clear();
    let stream = live.open_stream(live_conn).expect("open");
    live.send_stream(live_conn, stream, Bytes::from_static(b"after"))
        .expect("send");
    drive(
        &mut server,
        &mut live,
        &mut seen,
        "a stream after the swap",
        |seen| incoming_stream(&seen.server).is_some(),
    );
    assert!(listening(&seen.server).is_empty(), "{:?}", seen.server);

    dial_ok(
        &mut server,
        Options::default(),
        &pinned_to(LOCALHOST, addr.clone()),
    );
    dial_ok(&mut server, webpki(CA, "localhost"), &addr);
    server
        .replace_webtransport_certificate(pem_certs(LOCALHOST), pem_key(LOCALHOST_KEY))
        .expect("reload the same leaf");
    dial_ok(
        &mut server,
        Options::default(),
        &pinned_to(CHAIN, pinned_to(LOCALHOST, addr.clone())),
    );
    let reason = failed_dial_on(server, Options::default(), |addr| pinned_to(CHAIN, addr));
    assert!(reason.contains("no dialed certhash"), "{reason}");
}

#[test]
fn a_rejected_replacement_keeps_the_current_certificate() {
    let mut server = ca_server();
    let expired = include_bytes!("fixtures/ca/expired.pem");
    let expired_key = include_bytes!("fixtures/ca/expired.key");
    for (chain, key, expected) in [
        (&expired[..], &expired_key[..], "expired at 2021-01-01"),
        (LOCALHOST, &expired_key[..], "does not match"),
    ] {
        match server.replace_webtransport_certificate(pem_certs(chain), pem_key(key)) {
            Err(WebTransportCertificateError::Invalid(reason)) => {
                assert!(reason.contains(expected), "{reason}");
            }
            other => panic!("expected an invalid certificate, got {other:?}"),
        }
    }
    let addr = webtransport_addr(&server);
    dial_ok(&mut server, Options::default(), &pinned_to(CHAIN, addr));

    assert_eq!(
        server_with(QuicNodeConfig::generate())
            .replace_webtransport_certificate(pem_certs(LOCALHOST), pem_key(LOCALHOST_KEY)),
        Err(WebTransportCertificateError::NotProvided)
    );
}
