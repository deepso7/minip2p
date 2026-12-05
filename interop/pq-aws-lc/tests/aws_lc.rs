//! `X25519MLKEM768` between `minip2p-quic` and rustls's AWS-LC provider, in
//! both directions: in-memory TLS 1.3, then real QUIC against
//! `QuicTransport`.

use std::time::{Duration, Instant};

use minip2p_core::platform::{Clock, StdClock};
use minip2p_identity::Ed25519Keypair;
use minip2p_pq_aws_lc_interop::{
    InMemory, LIBP2P, RawPeer, aws_lc_hybrid_only, client_config, group_names, handshake, minip2p,
    server_config,
};
use minip2p_quic::{PqKexPolicy, QuicNodeConfig, QuicTransport};
use minip2p_transport::{Transport, TransportEvent};
use rustls::NamedGroup;

fn assert_hybrid(result: InMemory) {
    assert_eq!(result.client_group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(result.server_group, Some(NamedGroup::X25519MLKEM768));
    assert_eq!(
        result.client_export, result.server_export,
        "both ends derived the same secrets"
    );
}

#[test]
fn the_minip2p_require_groups_are_the_hybrid_group_alone() {
    assert_eq!(
        group_names(&minip2p_quic::tls_kx_groups(PqKexPolicy::Require).expect("pq kx groups")),
        [NamedGroup::X25519MLKEM768]
    );
}

#[test]
fn a_minip2p_client_and_an_aws_lc_server_agree() {
    for policy in [PqKexPolicy::Require, PqKexPolicy::Prefer] {
        let result = handshake(
            client_config(minip2p(policy), LIBP2P),
            server_config(aws_lc_hybrid_only(), &Ed25519Keypair::generate(), LIBP2P),
        )
        .expect("handshake");
        assert_hybrid(result);
    }
}

#[test]
fn an_aws_lc_client_and_a_minip2p_server_agree() {
    for policy in [PqKexPolicy::Require, PqKexPolicy::Prefer] {
        let result = handshake(
            client_config(aws_lc_hybrid_only(), LIBP2P),
            server_config(minip2p(policy), &Ed25519Keypair::generate(), LIBP2P),
        )
        .expect("handshake");
        assert_hybrid(result);
    }
}

#[test]
fn aws_lc_defaults_and_minip2p_prefer_pick_the_hybrid_group() {
    assert_hybrid(
        handshake(
            client_config(rustls::crypto::aws_lc_rs::default_provider(), LIBP2P),
            server_config(
                minip2p(PqKexPolicy::Prefer),
                &Ed25519Keypair::generate(),
                LIBP2P,
            ),
        )
        .expect("handshake"),
    );
    assert_hybrid(
        handshake(
            client_config(minip2p(PqKexPolicy::Prefer), LIBP2P),
            server_config(
                rustls::crypto::aws_lc_rs::default_provider(),
                &Ed25519Keypair::generate(),
                LIBP2P,
            ),
        )
        .expect("handshake"),
    );
}

fn transport() -> QuicTransport {
    let mut config = QuicNodeConfig::generate();
    config.pq_kex = PqKexPolicy::Require;
    let addr = "/ip4/127.0.0.1/udp/0/quic-v1".parse().expect("multiaddr");
    QuicTransport::bind(config, &[addr]).expect("bind")
}

/// Polls `transport` and `peer` until `done`, failing after ten seconds.
fn drive(
    transport: &mut QuicTransport,
    peer: &mut RawPeer,
    mut done: impl FnMut(&[TransportEvent], &RawPeer) -> bool,
) -> Vec<TransportEvent> {
    let mut clock = StdClock::new();
    let mut events = Vec::new();
    let start = Instant::now();
    while !done(&events, peer) {
        assert!(
            start.elapsed() < Duration::from_secs(10),
            "timed out: {events:?}, peer lost: {:?}",
            peer.lost
        );
        events.extend(transport.poll(clock.now()).expect("poll"));
        peer.pump();
        std::thread::sleep(Duration::from_millis(1));
    }
    events
}

#[test]
fn an_aws_lc_quic_client_reaches_a_require_listener() {
    let mut listener = transport();
    listener.listen_on_bound_addrs().expect("listen");
    let addr = listener
        .local_peer_addrs()
        .expect("addrs")
        .into_iter()
        .next()
        .expect("addr");
    let port = match addr.transport().protocols().get(1) {
        Some(minip2p_core::Protocol::Udp(port)) => *port,
        other => panic!("not a udp address: {other:?}"),
    };
    let mut client = RawPeer::bind(None);
    client.connect(
        ([127, 0, 0, 1], port).into(),
        client_config(aws_lc_hybrid_only(), LIBP2P),
    );
    let events = drive(&mut listener, &mut client, |events, client| {
        client.connected
            && events
                .iter()
                .any(|event| matches!(event, TransportEvent::Connected { .. }))
    });
    assert!(client.lost.is_none(), "{events:?}");
}

#[test]
fn a_require_dialer_reaches_an_aws_lc_quic_server() {
    let keypair = Ed25519Keypair::generate();
    let mut server = RawPeer::bind(Some(server_config(aws_lc_hybrid_only(), &keypair, LIBP2P)));
    let mut dialer = transport();
    let target = format!(
        "/ip4/127.0.0.1/udp/{}/quic-v1/p2p/{}",
        server.local_addr().port(),
        keypair.peer_id()
    )
    .parse()
    .expect("peer addr");
    let id = dialer.dial(&target).expect("dial");
    drive(&mut dialer, &mut server, |events, _| {
        events
            .iter()
            .any(|event| matches!(event, TransportEvent::Connected { id: c, .. } if *c == id))
    });
}
