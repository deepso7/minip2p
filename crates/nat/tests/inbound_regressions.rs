//! Focused inbound circuit and post-promotion DCUtR regressions.

mod common;

use common::*;
use minip2p_swarm::ConnectionCloseReason;

use minip2p_core::{Multiaddr, Protocol};
use minip2p_core::{PeerAddr, PeerId};
use minip2p_nat::{
    DCUTR_PROTOCOL_ID, Deadline, MAX_PUNCH_CANDIDATES, NatConfig, NatEvent, Path, STOP_PROTOCOL_ID,
};
use minip2p_swarm::SwarmEvent;
use minip2p_transport::{Bytes, ConnectionId, StreamId};

const STOP_STREAM: u64 = 40;

fn inbound_harness(mut config: NatConfig) -> Harness {
    config.reservation_policy = minip2p_nat::ReservationPolicy::Never;
    config.relays.push(
        PeerAddr::new(maddr(RELAY_TRANSPORT_ADDR), peer(b"relay-peer"))
            .expect("valid configured relay"),
    );
    Harness::without_relay(config)
}

fn inbound_stop_stream(h: &mut Harness, stream: StreamId, t: u64) {
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: ConnectionId::new(1),
            peer_id: h.relay,
            stream_id: stream,
            protocol_id: STOP_PROTOCOL_ID.into(),
            initiated_locally: false,
        },
        false,
        at(t),
    );
}

fn drive_to_relayed(h: &mut Harness) -> (ConnectionId, Vec<Out>) {
    let stop = StreamId::new(STOP_STREAM);
    inbound_stop_stream(h, stop, 0);
    let target = h.target;
    h.stream_data(stop, stop_connect(&target), at(10));
    let promotion = drain_actions(&mut h.agent);
    let conn = complete_promotion(&mut h.agent, &target, &promotion, at(11));
    let events = drain_events(&mut h.agent);
    assert!(matches!(
        events.as_slice(),
        [NatEvent::InboundPathEstablished {
            path: Path::Relayed { .. },
            ..
        }]
    ));
    (conn, drain_actions(&mut h.agent))
}

fn open_dcutr(h: &mut Harness, conn: ConnectionId, actions: &[Out]) -> StreamId {
    let stream = opened_stream(actions);
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            protocol_id: DCUTR_PROTOCOL_ID.into(),
            initiated_locally: true,
        },
        false,
        at(13),
    );
    stream
}

#[test]
fn silent_inbound_dcutr_exchange_times_out_and_starts_the_next_round() {
    let mut h = inbound_harness(NatConfig {
        dcutr_exchange_timeout_ms: 5,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);

    h.agent.handle_tick(at(18));

    let actions = drain_actions(&mut h.agent);
    assert!(has_reset_for(&actions, stream));
    assert!(!h.agent.owns_stream(conn, stream));
    assert_ne!(
        opened_stream(&actions),
        stream,
        "a fresh round opens a fresh stream"
    );
}

#[test]
fn failed_inbound_dcutr_open_ends_coordination_without_losing_the_relayed_path() {
    let mut h = inbound_harness(NatConfig::default());
    h.agent.swarm.refuse_opens = Some("DCUtR unavailable".into());
    let (_, actions) = drive_to_relayed(&mut h);

    assert!(matches!(
        actions.as_slice(),
        [Out::OpenStream { protocol_id, opened: None, .. }] if protocol_id == DCUTR_PROTOCOL_ID
    ));
    assert!(drain_actions(&mut h.agent).is_empty());
    assert!(drain_events(&mut h.agent).is_empty());
    assert!(h.agent.is_idle());
}

#[test]
fn early_closed_inbound_dcutr_exchange_resets_the_stream_and_starts_the_next_round() {
    let mut h = inbound_harness(NatConfig::default());
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);

    h.agent.handle_event(
        &SwarmEvent::StreamClosed {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
        },
        false,
        at(14),
    );

    let actions = drain_actions(&mut h.agent);
    assert!(has_reset_for(&actions, stream));
    assert!(!h.agent.owns_stream(conn, stream));
    assert_ne!(
        opened_stream(&actions),
        stream,
        "a fresh round opens a fresh stream"
    );
}

fn answer_dcutr_at(h: &mut Harness, conn: ConnectionId, stream: StreamId, addrs: &[&str], t: u64) {
    let reply_addrs: Vec<_> = addrs.iter().map(|addr| maddr(addr)).collect();
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_connect_reply(&reply_addrs)),
        },
        false,
        at(t),
    );
}

#[test]
fn direct_connection_before_circuit_handshake_does_not_downgrade_the_path() {
    let mut h = inbound_harness(NatConfig::default());
    let stop = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stop, 0);
    let target = h.target;
    h.stream_data(stop, stop_connect(&target), at(10));
    let conn = promoted_circuit(&drain_actions(&mut h.agent));

    h.target_connected(at(12));
    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: conn,
            peer_id: target,
            outbound: true,
        },
        true,
        at(13),
    );

    let events = drain_events(&mut h.agent);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, NatEvent::InboundDirectUpgrade { .. }))
    );
    assert!(!events.iter().any(|event| matches!(
        event,
        NatEvent::InboundPathEstablished {
            path: Path::Relayed { .. },
            ..
        }
    )));
}

#[test]
fn blast_schedule_starts_at_half_measured_rtt_and_respects_deadline() {
    let mut h = inbound_harness(NatConfig {
        blast_interval_ms: 100,
        punch_deadline_ms: 250,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);
    answer_dcutr_at(&mut h, conn, stream, &["/ip4/8.8.8.8/udp/4001/quic-v1"], 20);
    drain_actions(&mut h.agent);

    for (time, expected) in [(23, 0), (24, 1), (123, 0), (124, 1), (224, 1), (274, 0)] {
        h.agent.handle_tick(at(time));
        assert_eq!(
            blast_count(&drain_actions(&mut h.agent)),
            expected,
            "t={time}"
        );
    }
}

#[test]
fn rtt_is_timed_from_when_a_held_connect_is_fully_written() {
    let mut h = inbound_harness(NatConfig {
        punch_deadline_ms: 250,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    h.agent.swarm.full_sends = true;
    let stream = open_dcutr(&mut h, conn, &actions);
    h.agent.swarm.full_sends = false;
    drain_actions(&mut h.agent);

    h.agent.handle_event(
        &SwarmEvent::StreamWritable {
            peer_id: h.target,
            conn_id: conn,
            stream_id: stream,
        },
        false,
        at(1_013),
    );
    answer_dcutr_at(
        &mut h,
        conn,
        stream,
        &["/ip4/8.8.8.8/udp/4001/quic-v1"],
        1_020,
    );
    drain_actions(&mut h.agent);
    h.agent.handle_tick(at(1_023));
    assert_eq!(blast_count(&drain_actions(&mut h.agent)), 0);
    h.agent.handle_tick(at(1_024));
    assert_eq!(blast_count(&drain_actions(&mut h.agent)), 1);
}

#[test]
fn the_holder_runs_three_rounds_each_with_a_fresh_rtt() {
    let mut h = inbound_harness(NatConfig {
        punch_deadline_ms: 250,
        blast_interval_ms: 1_000,
        ..NatConfig::default()
    });
    let (conn, mut actions) = drive_to_relayed(&mut h);
    let mut opened_at = 13;
    let mut streams = Vec::new();
    for round in 1..=3u64 {
        let stream = opened_stream(&actions);
        assert!(!streams.contains(&stream), "round {round} reuses a stream");
        streams.push(stream);
        h.agent.handle_event(
            &SwarmEvent::StreamReady {
                conn_id: conn,
                peer_id: h.target,
                stream_id: stream,
                protocol_id: DCUTR_PROTOCOL_ID.into(),
                initiated_locally: true,
            },
            false,
            at(opened_at),
        );
        drain_actions(&mut h.agent);

        let rtt = 100 * round;
        let replied_at = opened_at + rtt;
        answer_dcutr_at(
            &mut h,
            conn,
            stream,
            &["/ip4/8.8.8.8/udp/4001/quic-v1"],
            replied_at,
        );
        drain_actions(&mut h.agent);
        let first_blast = replied_at + rtt / 2;
        h.agent.handle_tick(at(first_blast - 1));
        assert_eq!(
            blast_count(&drain_actions(&mut h.agent)),
            0,
            "round {round}"
        );
        h.agent.handle_tick(at(first_blast));
        assert_eq!(
            blast_count(&drain_actions(&mut h.agent)),
            1,
            "round {round}"
        );

        opened_at = first_blast + 250;
        h.agent.handle_tick(at(opened_at));
        actions = drain_actions(&mut h.agent);
    }
    assert!(
        !actions
            .iter()
            .any(|out| matches!(out, Out::OpenStream { .. })),
        "no fourth round"
    );
    assert!(h.agent.is_idle());
}

#[test]
fn zero_rtt_opens_udp_mapping_before_notifying_dialer() {
    let mut h = inbound_harness(NatConfig::default());
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);

    answer_dcutr_at(&mut h, conn, stream, &["/ip4/8.8.8.8/udp/4001/quic-v1"], 13);
    let actions = drain_actions(&mut h.agent);

    assert_eq!(blast_count(&actions), 1);
    assert_eq!(send_stream_count(&actions), 1, "SYNC");
    h.agent.handle_tick(at(13));
    assert_eq!(blast_count(&drain_actions(&mut h.agent)), 0);
}

#[test]
fn measured_rtt_delay_cannot_consume_the_punch_window() {
    let mut h = inbound_harness(NatConfig {
        punch_deadline_ms: 3_000,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);

    answer_dcutr_at(
        &mut h,
        conn,
        stream,
        &["/ip4/8.8.8.8/udp/4001/quic-v1"],
        6_014,
    );
    drain_actions(&mut h.agent);
    h.agent.handle_tick(at(9_014));
    assert_eq!(blast_count(&drain_actions(&mut h.agent)), 0);
    h.agent.handle_tick(at(9_015));
    assert_eq!(blast_count(&drain_actions(&mut h.agent)), 1);
}

#[test]
fn zero_blast_interval_is_clamped_to_one_millisecond() {
    let mut h = inbound_harness(NatConfig {
        blast_interval_ms: 0,
        punch_deadline_ms: 10,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);
    answer_dcutr_at(&mut h, conn, stream, &["/ip4/8.8.8.8/udp/4001/quic-v1"], 20);
    drain_actions(&mut h.agent);
    h.agent.handle_tick(at(26));
    assert_eq!(blast_count(&drain_actions(&mut h.agent)), 3);
}

#[test]
fn peer_supplied_punch_targets_must_be_global_unicast_quic_ips() {
    let mut h = inbound_harness(NatConfig::default());
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);
    answer_dcutr_at(
        &mut h,
        conn,
        stream,
        &[
            "/ip4/10.0.0.1/udp/4001/quic-v1",
            "/ip4/8.8.8.8/udp/4001/quic-v1",
            "/ip4/8.8.4.4/tcp/4001",
        ],
        20,
    );
    drain_actions(&mut h.agent);
    h.agent.handle_tick(at(24));
    let targets = blast_targets(drain_actions(&mut h.agent));
    assert_eq!(targets, vec![maddr("/ip4/8.8.8.8/udp/4001/quic-v1")]);
}

#[test]
fn allowed_private_punch_targets_are_still_unicast_quic_ips() {
    let mut h = inbound_harness(NatConfig {
        allow_private_punch_targets: true,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);
    answer_dcutr_at(
        &mut h,
        conn,
        stream,
        &[
            "/ip4/127.0.0.1/udp/4001/quic-v1",
            "/ip4/10.0.0.1/udp/4001/quic-v1",
            "/ip4/10.0.0.1/tcp/4001",
            "/dns4/localhost/udp/4001/quic-v1",
            "/ip4/255.255.255.255/udp/4001/quic-v1",
            "/ip6/ff02::1/udp/4001/quic-v1",
            "/ip6/::ffff:255.255.255.255/udp/4001/quic-v1",
            "/ip6/::ffff:224.0.0.1/udp/4001/quic-v1",
            "/ip6/::ffff:10.0.0.2/udp/4001/quic-v1",
        ],
        20,
    );
    drain_actions(&mut h.agent);
    h.agent.handle_tick(at(24));
    let targets = blast_targets(drain_actions(&mut h.agent));
    assert_eq!(
        targets,
        vec![
            maddr("/ip4/127.0.0.1/udp/4001/quic-v1"),
            maddr("/ip4/10.0.0.1/udp/4001/quic-v1"),
            maddr("/ip6/::ffff:10.0.0.2/udp/4001/quic-v1"),
        ]
    );
}

#[test]
fn punch_targets_keep_a_terminal_peer_id_and_drop_a_foreign_one() {
    let mut h = inbound_harness(NatConfig {
        allow_private_punch_targets: true,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);
    let remote = format!("/ip4/10.0.0.1/udp/4001/quic-v1/p2p/{}", h.target);
    let foreign = format!(
        "/ip4/10.0.0.2/udp/4001/quic-v1/p2p/{}",
        peer(b"somebody-else")
    );
    answer_dcutr_at(&mut h, conn, stream, &[&remote, &foreign], 20);
    drain_actions(&mut h.agent);
    h.agent.handle_tick(at(24));
    let targets = blast_targets(drain_actions(&mut h.agent));
    assert_eq!(targets, vec![maddr("/ip4/10.0.0.1/udp/4001/quic-v1")]);
}

#[test]
fn dcutr_connect_advertises_trusted_observation_but_not_tcp_listener() {
    let mut h = inbound_harness(NatConfig::default());
    h.agent
        .set_listen_addrs(&[maddr("/ip4/192.0.2.1/tcp/4001"), maddr(LISTEN_ADDR)]);
    let relay = h.relay;
    identify_observed(&mut h.agent, &relay, &maddr(OUR_OBSERVED_ADDR), at(0));
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    let connect = sent_data_on(&drain_actions(&mut h.agent), stream);
    let addrs = dcutr_obs_addrs(&connect);
    assert!(addrs.contains(&maddr(LISTEN_ADDR)));
    assert!(addrs.contains(&maddr(OUR_OBSERVED_ADDR)));
    assert!(!addrs.contains(&maddr("/ip4/192.0.2.1/tcp/4001")));
}

#[test]
fn relay_disconnect_before_stop_acceptance_drops_the_circuit() {
    let mut h = inbound_harness(NatConfig::default());
    let stop = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stop, 0);

    h.agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            conn_id: ConnectionId::new(1),
            peer_id: h.relay,
            reason: ConnectionCloseReason::Local,
        },
        false,
        at(1),
    );

    assert!(!h.agent.owns_stream(ConnectionId::new(1), stop));
    assert!(drain_events(&mut h.agent).is_empty());
}

#[test]
fn tcp_only_source_still_gets_the_relayed_path() {
    let mut h = inbound_harness(NatConfig::default());
    h.agent
        .set_listen_addrs(&[maddr("/ip4/192.0.2.1/tcp/4001")]);

    let (_, actions) = drive_to_relayed(&mut h);

    assert!(actions.iter().any(|action| matches!(
        action,
        Out::OpenStream { protocol_id, .. } if protocol_id == DCUTR_PROTOCOL_ID
    )));
}

#[test]
fn inbound_direct_replacement_after_the_circuit_finished_reports_the_upgrade() {
    let mut h = inbound_harness(NatConfig {
        force_relay: true,
        ..NatConfig::default()
    });
    let (circuit, _) = drive_to_relayed(&mut h);
    assert!(h.agent.is_idle(), "inbound handling finished at Relayed");

    let target = h.target;
    h.agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: target,
            old: circuit,
            new: ConnectionId::new(50),
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: false,
        },
        false,
        at(20),
    );
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::InboundDirectUpgrade { peer, .. }] if *peer == target
    ));
}

#[test]
fn circuit_replacement_through_another_relay_is_not_an_upgrade() {
    let relay_b = peer(b"relay-b");
    let mut config = NatConfig {
        force_relay: true,
        ..NatConfig::default()
    };
    config.relays.push(
        PeerAddr::new(maddr("/ip4/203.0.113.2/udp/4001/quic-v1"), relay_b)
            .expect("valid second relay"),
    );
    let mut h = inbound_harness(config);
    let (circuit_a, _) = drive_to_relayed(&mut h);
    let target = h.target;

    let stop = StreamId::new(STOP_STREAM + 10);
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: ConnectionId::new(3),
            peer_id: relay_b,
            stream_id: stop,
            protocol_id: STOP_PROTOCOL_ID.into(),
            initiated_locally: false,
        },
        false,
        at(20),
    );
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: ConnectionId::new(3),
            peer_id: relay_b,
            stream_id: stop,
            data: Bytes::from(stop_connect(&target)),
        },
        false,
        at(21),
    );
    let circuit_b = promoted_circuit(&drain_actions(&mut h.agent));
    h.agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: target,
            old: circuit_a,
            new: circuit_b,
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        true,
        at(23),
    );
    assert!(
        !drain_events(&mut h.agent).iter().any(|event| matches!(
            event,
            NatEvent::InboundDirectUpgrade { .. } | NatEvent::PathUpgraded { .. }
        )),
        "a relay-to-relay hand-over is not an upgrade"
    );
}

#[test]
fn inbound_circuit_replacing_a_direct_connection_announces_its_path() {
    let mut h = inbound_harness(NatConfig::default());
    let target = h.target;
    let direct = ConnectionId::new(9);
    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: direct,
            peer_id: target,
            outbound: true,
        },
        false,
        at(0),
    );
    let stop = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stop, 1);
    h.stream_data(stop, stop_connect(&target), at(10));
    let circuit = promoted_circuit(&drain_actions(&mut h.agent));

    h.agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: target,
            old: direct,
            new: circuit,
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        true,
        at(12),
    );
    assert!(
        drain_events(&mut h.agent).iter().any(|event| matches!(
            event,
            NatEvent::InboundPathEstablished {
                path: Path::Relayed { .. },
                ..
            }
        )),
        "the retired direct connection must not make the circuit look redundant"
    );
}

#[test]
fn inbound_dcutr_is_not_opened_once_a_direct_connection_replaced_the_circuit() {
    let mut h = inbound_harness(NatConfig::default());
    let stop = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stop, 0);
    let target = h.target;
    h.stream_data(stop, stop_connect(&target), at(10));
    let circuit = promoted_circuit(&drain_actions(&mut h.agent));
    h.agent.swarm.connect(&target, ConnectionId::new(7));
    h.agent.deliver_late(
        &SwarmEvent::ConnectionEstablished {
            peer_id: target,
            conn_id: circuit,
            outbound: true,
        },
        true,
        at(11),
    );

    let actions = drain_actions(&mut h.agent);
    assert!(
        !actions.iter().any(|a| matches!(a, Out::OpenStream { .. })),
        "no DCUtR stream on the replacement: {actions:?}"
    );
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::InboundPathEstablished {
            path: Path::Relayed { .. },
            ..
        }]
    ));
    assert!(h.agent.is_idle());
}

/// The UDP port of a punch target.
fn udp_port(addr: &Multiaddr) -> Option<u16> {
    addr.protocols().iter().find_map(|protocol| match protocol {
        Protocol::Udp(port) => Some(*port),
        _ => None,
    })
}

/// A CONNECT naming hundreds of global addresses (some on port 0 or a
/// privileged port) gets at most the cap's worth of blasts, never at
/// those ports.
#[test]
fn a_flood_of_peer_punch_targets_is_capped() {
    let mut h = inbound_harness(NatConfig::default());
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);
    let mut addrs = vec![
        "/ip4/9.9.9.9/udp/0/quic-v1".to_string(),
        "/ip4/9.9.9.10/udp/443/quic-v1".to_string(),
    ];
    addrs.extend((0..250).map(|i| {
        format!(
            "/ip4/8.8.{}.{}/udp/{}/quic-v1",
            i / 200,
            i % 200 + 1,
            4000 + i
        )
    }));
    let addrs: Vec<&str> = addrs.iter().map(String::as_str).collect();
    answer_dcutr_at(&mut h, conn, stream, &addrs, 20);
    drain_actions(&mut h.agent);
    h.agent.handle_tick(at(24));
    let mut targets: Vec<Multiaddr> = drain_actions(&mut h.agent)
        .into_iter()
        .filter_map(|action| match action {
            Out::SendRandomUdp { target, .. } => Some(target),
            _ => None,
        })
        .collect();
    targets.sort();
    targets.dedup();
    assert!(!targets.is_empty());
    assert!(targets.len() <= MAX_PUNCH_CANDIDATES, "{targets:?}");
    assert!(
        targets
            .iter()
            .all(|target| udp_port(target).is_some_and(|port| port >= 1024)),
        "{targets:?}"
    );
}

/// What we advertise in a CONNECT is capped the same way.
#[test]
fn our_advertised_punch_candidates_are_capped() {
    let mut h = inbound_harness(NatConfig::default());
    let mut listen: Vec<Multiaddr> = (0..20)
        .map(|i| {
            maddr(&format!(
                "/ip4/203.0.113.{}/udp/{}/quic-v1",
                i + 1,
                5000 + i
            ))
        })
        .collect();
    listen.push(maddr("/ip4/203.0.113.99/udp/80/quic-v1"));
    h.agent.set_listen_addrs(&listen);
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    let connect = sent_data_on(&drain_actions(&mut h.agent), stream);
    let addrs = dcutr_obs_addrs(&connect);
    assert!(!addrs.is_empty());
    assert!(addrs.len() <= MAX_PUNCH_CANDIDATES, "{addrs:?}");
    assert!(
        addrs
            .iter()
            .all(|addr| udp_port(addr).is_some_and(|port| port >= 1024)),
        "{addrs:?}"
    );
}

/// LAN listeners filling the cap do not crowd out our observed public
/// mapping, the one address a peer behind another NAT can reach.
#[test]
fn observed_mappings_survive_the_punch_candidate_cap() {
    let mut h = inbound_harness(NatConfig::default());
    let listen: Vec<Multiaddr> = (0..10)
        .map(|i| {
            maddr(&format!(
                "/ip4/192.168.1.{}/udp/{}/quic-v1",
                i + 1,
                5000 + i
            ))
        })
        .collect();
    h.agent.set_listen_addrs(&listen);
    let relay = h.relay;
    identify_observed(&mut h.agent, &relay, &maddr(OUR_OBSERVED_ADDR), at(0));
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    let addrs = dcutr_obs_addrs(&sent_data_on(&drain_actions(&mut h.agent), stream));
    assert!(addrs.contains(&maddr(OUR_OBSERVED_ADDR)), "{addrs:?}");
}

/// Names do not count against an IP family's quota: a concrete IPv6
/// listener listed after several DNS ones is still advertised.
#[test]
fn named_listen_addresses_do_not_crowd_out_concrete_punch_candidates() {
    let mut h = inbound_harness(NatConfig::default());
    let mut listen: Vec<Multiaddr> = (0..6)
        .map(|i| maddr(&format!("/dns6/host{i}.example/udp/{}/quic-v1", 5000 + i)))
        .collect();
    let concrete = maddr("/ip6/2001:4860:4860::8888/udp/4001/quic-v1");
    listen.push(concrete.clone());
    h.agent.set_listen_addrs(&listen);
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    let addrs = dcutr_obs_addrs(&sent_data_on(&drain_actions(&mut h.agent), stream));
    assert!(addrs.contains(&concrete), "{addrs:?}");
}

#[test]
fn no_blast_leaves_after_the_upgrade_budget() {
    let mut h = inbound_harness(NatConfig {
        upgrade_timeout_ms: 500,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);

    answer_dcutr_at(
        &mut h,
        conn,
        stream,
        &["/ip4/8.8.8.8/udp/4001/quic-v1"],
        413,
    );
    drain_actions(&mut h.agent);
    h.agent.handle_tick(at(700));
    assert_eq!(blast_count(&drain_actions(&mut h.agent)), 0);
    assert!(h.agent.is_idle());
}

#[test]
fn a_reply_after_the_exchange_budget_starts_the_next_round_instead() {
    let mut h = inbound_harness(NatConfig {
        dcutr_exchange_timeout_ms: 5,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);

    answer_dcutr_at(
        &mut h,
        conn,
        stream,
        &["/ip4/8.8.8.8/udp/4001/quic-v1"],
        100,
    );
    let actions = drain_actions(&mut h.agent);
    assert!(has_reset_for(&actions, stream));
    assert_eq!(send_stream_count(&actions), 0, "no SYNC");
    assert_eq!(blast_count(&actions), 0);
    assert_ne!(opened_stream(&actions), stream);
}

#[test]
fn a_reply_after_the_upgrade_budget_ends_coordination() {
    let mut h = inbound_harness(NatConfig {
        upgrade_timeout_ms: 50,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);

    answer_dcutr_at(
        &mut h,
        conn,
        stream,
        &["/ip4/8.8.8.8/udp/4001/quic-v1"],
        100,
    );
    let actions = drain_actions(&mut h.agent);
    assert_eq!(send_stream_count(&actions), 0, "no SYNC");
    assert_eq!(blast_count(&actions), 0);
    assert!(h.agent.is_idle());
}

/// Upgrade budget for the passive-attribution tests: Relayed at t=11, so the
/// deadline is t=1_011. One round answered at t=20 (7 ms RTT) blasts from
/// t=24 and its punch window ends at t=124.
fn passive_budget() -> NatConfig {
    NatConfig {
        upgrade_timeout_ms: 1_000,
        punch_deadline_ms: 100,
        ..NatConfig::default()
    }
}
const PASSIVE_DEADLINE: u64 = 1_011;

/// Drives an inbound circuit through one completed DCUtR round and returns
/// the circuit.
fn complete_a_round(h: &mut Harness) -> ConnectionId {
    let (circuit, actions) = drive_to_relayed(h);
    let stream = open_dcutr(h, circuit, &actions);
    answer_dcutr_at(h, circuit, stream, &["/ip4/8.8.8.8/udp/4001/quic-v1"], 20);
    drain_actions(&mut h.agent);
    circuit
}

/// The source dials us: `new` replaces `old`.
fn replace(h: &mut Harness, old: ConnectionId, new: ConnectionId, is_circuit: bool, t: u64) {
    replace_dialed(h, old, new, is_circuit, false, t);
}

fn replace_dialed(
    h: &mut Harness,
    old: ConnectionId,
    new: ConnectionId,
    is_circuit: bool,
    new_outbound: bool,
    t: u64,
) {
    let target = h.target;
    h.agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: target,
            old,
            new,
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound,
        },
        is_circuit,
        at(t),
    );
}

fn upgrade_count(events: &[NatEvent]) -> usize {
    events
        .iter()
        .filter(|event| {
            matches!(
                event,
                NatEvent::InboundDirectUpgrade { .. } | NatEvent::PathUpgraded { .. }
            )
        })
        .count()
}

/// Both of the dialer's punches land: the second replaces the first after
/// this side's punch window ended. Both are punches, announced once.
#[test]
fn a_second_inbound_punch_replacing_the_first_is_punched() {
    let mut h = inbound_harness(passive_budget());
    let circuit = complete_a_round(&mut h);
    let (a, b) = (ConnectionId::new(70), ConnectionId::new(71));

    replace(&mut h, circuit, a, false, 30);
    assert!(h.agent.is_punched(a));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::InboundDirectUpgrade { old_conn_id, new_conn_id, .. }]
            if *old_conn_id == circuit && *new_conn_id == a
    ));

    h.agent.handle_tick(at(200));
    replace(&mut h, a, b, false, 500);
    assert!(h.agent.is_punched(b));
    assert_eq!(upgrade_count(&drain_events(&mut h.agent)), 0);
    let actions = drain_actions(&mut h.agent);
    assert!(
        !actions
            .iter()
            .any(|out| matches!(out, Out::OpenStream { .. } | Out::SendRandomUdp { .. })),
        "no DCUtR round or blast after the upgrade: {actions:?}"
    );
}

/// The same two punches, handed over buffered: the swarm already holds the
/// second when the first's replacement reaches NAT.
#[test]
fn a_buffered_second_inbound_punch_is_punched() {
    let mut h = inbound_harness(passive_budget());
    let circuit = complete_a_round(&mut h);
    let (a, b) = (ConnectionId::new(70), ConnectionId::new(71));
    let target = h.target;
    h.agent.swarm.connect(&target, b);
    for (old, new) in [(circuit, a), (a, b)] {
        h.agent.deliver_late(
            &SwarmEvent::ConnectionReplaced {
                peer_id: target,
                old,
                new,
                old_path: minip2p_core::Path::Direct,
                new_path: minip2p_core::Path::Direct,
                new_outbound: false,
            },
            false,
            at(30),
        );
        assert!(h.agent.is_punched(new));
    }
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::InboundDirectUpgrade { old_conn_id, new_conn_id, .. }]
            if *old_conn_id == circuit && *new_conn_id == a
    ));
}

/// The source closes the circuit as soon as its punch lands, and that close
/// can reach us before the punched connection does. The punch still counts,
/// once, while its window is open.
#[test]
fn a_punch_landing_after_the_source_closed_the_circuit_reports_the_upgrade() {
    for (t, outbound, reported) in [
        (30, false, true),
        (PASSIVE_DEADLINE - 1, false, true),
        (PASSIVE_DEADLINE, false, false),
        (30, true, false),
    ] {
        let mut h = inbound_harness(passive_budget());
        let circuit = complete_a_round(&mut h);
        drain_events(&mut h.agent);
        let (a, b) = (ConnectionId::new(70), ConnectionId::new(71));

        close_target(&mut h, circuit, 30);
        assert_eq!(upgrade_count(&drain_events(&mut h.agent)), 0);
        establish(&mut h, a, outbound, t);
        assert_eq!(h.agent.is_punched(a), reported);
        let events = drain_events(&mut h.agent);
        assert_eq!(upgrade_count(&events), usize::from(reported), "{events:?}");
        if reported {
            assert!(matches!(
                events.as_slice(),
                [NatEvent::InboundDirectUpgrade { peer, old_conn_id, new_conn_id }]
                    if *peer == h.target && *old_conn_id == circuit && *new_conn_id == a
            ));
        }

        close_target(&mut h, a, t);
        establish(&mut h, b, false, t);
        assert_eq!(upgrade_count(&drain_events(&mut h.agent)), 0);
    }
}

/// A second circuit replaces the first and closes before a round of its own.
/// The first one's punch still upgrades the peer, off the second circuit.
#[test]
fn a_punch_upgrades_a_later_circuit_that_closed_without_a_round() {
    let mut h = inbound_harness(passive_budget());
    let first = complete_a_round(&mut h);
    let second = replace_with_new_circuit(&mut h, first, 22);
    drain_events(&mut h.agent);

    close_target(&mut h, second, 30);
    let punch = ConnectionId::new(70);
    establish(&mut h, punch, false, 31);
    let events = drain_events(&mut h.agent);
    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::InboundDirectUpgrade { old_conn_id, new_conn_id, .. }]
                if *old_conn_id == second && *new_conn_id == punch
        ),
        "{events:?}"
    );
}

/// Once the peer is back on another circuit, the closed one is history: the
/// punch upgrades the current circuit, and only that is reported.
#[test]
fn a_closed_circuit_is_forgotten_once_the_peer_reconnects() {
    let mut h = inbound_harness(passive_budget());
    let first = complete_a_round(&mut h);
    close_target(&mut h, first, 22);
    let second = promote_new_circuit(&mut h, 23);
    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            peer_id: h.target,
            conn_id: second,
            outbound: false,
        },
        true,
        at(24),
    );
    drain_events(&mut h.agent);

    let (a, b) = (ConnectionId::new(70), ConnectionId::new(71));
    replace(&mut h, second, a, false, 30);
    let events = drain_events(&mut h.agent);
    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::InboundDirectUpgrade { old_conn_id, new_conn_id, .. }]
                if *old_conn_id == second && *new_conn_id == a
        ),
        "{events:?}"
    );
    close_target(&mut h, a, 40);
    establish(&mut h, b, false, 41);
    assert_eq!(upgrade_count(&drain_events(&mut h.agent)), 0);
}

/// An attempt of ours to the same peer settles on the punch too, without
/// hiding the inbound circuit's upgrade.
#[test]
fn an_attempt_taking_the_punch_does_not_hide_the_inbound_upgrade() {
    let mut h = inbound_harness(passive_budget());
    let circuit = complete_a_round(&mut h);
    close_target(&mut h, circuit, 30);
    let id = h.start(NO_RELAY, at(30));
    drain_events(&mut h.agent);

    establish(&mut h, ConnectionId::new(70), false, 31);
    let events = drain_events(&mut h.agent);
    assert!(
        matches!(
            events.as_slice(),
            [
                NatEvent::PathEstablished { connect_id, path: Path::Punched, .. },
                NatEvent::InboundDirectUpgrade { old_conn_id, .. },
            ] if *connect_id == id && *old_conn_id == circuit
        ),
        "{events:?}"
    );
}

/// The relay bridges the target to us once more; returns the new circuit,
/// not established yet.
fn promote_new_circuit(h: &mut Harness, t: u64) -> ConnectionId {
    let stop = StreamId::new(STOP_STREAM + 1);
    inbound_stop_stream(h, stop, t);
    h.stream_data(stop, stop_connect(&h.target.clone()), at(t));
    promoted_circuit(&drain_actions(&mut h.agent))
}

/// A new circuit from the target replaces `old`.
fn replace_with_new_circuit(h: &mut Harness, old: ConnectionId, t: u64) -> ConnectionId {
    let new = promote_new_circuit(h, t);
    replace(h, old, new, true, t);
    new
}

/// The target's current connection closes, leaving it disconnected.
fn close_target(h: &mut Harness, conn_id: ConnectionId, t: u64) {
    h.agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            peer_id: h.target,
            conn_id,
            reason: ConnectionCloseReason::Local,
        },
        conn_id.is_circuit(),
        at(t),
    );
}

/// A direct connection to the disconnected target establishes.
fn establish(h: &mut Harness, conn_id: ConnectionId, outbound: bool, t: u64) {
    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            peer_id: h.target,
            conn_id,
            outbound,
        },
        false,
        at(t),
    );
}

/// Attribution ends at the upgrade deadline, which the agent schedules; the
/// surviving punch keeps its path.
#[test]
fn passive_attribution_ends_at_the_upgrade_deadline() {
    let mut h = inbound_harness(passive_budget());
    let circuit = complete_a_round(&mut h);
    let a = ConnectionId::new(70);
    replace(&mut h, circuit, a, false, 30);
    drain_events(&mut h.agent);
    drain_actions(&mut h.agent);

    assert_eq!(
        h.agent.next_deadline(at(30)),
        Some(Deadline::from_millis(PASSIVE_DEADLINE))
    );
    assert!(!h.agent.is_idle());
    h.agent.handle_tick(at(PASSIVE_DEADLINE));
    assert!(h.agent.is_idle());
    assert!(h.agent.is_punched(a));
}

/// A replacement just inside the budget is a punch; one at the deadline is
/// not, whether or not a tick ended attribution first.
#[test]
fn passive_attribution_cuts_off_exactly_at_the_deadline() {
    for (t, ticked, punched) in [
        (PASSIVE_DEADLINE - 1, false, true),
        (PASSIVE_DEADLINE, false, false),
        (PASSIVE_DEADLINE, true, false),
    ] {
        let mut h = inbound_harness(passive_budget());
        let circuit = complete_a_round(&mut h);
        let (a, b) = (ConnectionId::new(70), ConnectionId::new(71));
        replace(&mut h, circuit, a, false, 30);
        if ticked {
            h.agent.handle_tick(at(t));
        }
        replace(&mut h, a, b, false, t);
        assert_eq!(h.agent.is_punched(b), punched, "t={t} ticked={ticked}");
    }
}

/// Passive attribution claims only what nothing else explains, from the
/// source, over a direct connection.
#[test]
fn passive_attribution_leaves_other_connections_alone() {
    let mut h = inbound_harness(passive_budget());
    let circuit = complete_a_round(&mut h);
    let a = ConnectionId::new(70);
    replace(&mut h, circuit, a, false, 30);

    let other = ConnectionId::new(80);
    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: other,
            peer_id: peer(b"someone-else"),
            outbound: false,
        },
        false,
        at(40),
    );
    assert!(!h.agent.is_punched(other));

    let circuit_again = ConnectionId::new(TEST_CIRCUIT_ID + 1);
    replace(&mut h, a, circuit_again, true, 50);
    assert!(!h.agent.is_punched(circuit_again));
}

/// A connection an outbound attempt dialed keeps the Direct path it
/// recorded, even while an inbound machine is passive.
#[test]
fn passive_attribution_keeps_an_outbound_direct_path() {
    let mut h = inbound_harness(passive_budget());
    let circuit = complete_a_round(&mut h);
    let a = ConnectionId::new(70);
    replace(&mut h, circuit, a, false, 30);
    drain_events(&mut h.agent);

    h.agent.swarm.disconnect(&h.target.clone());
    let id = h.start(NO_RELAY, at(40));
    let dialed = ConnectionId::new(71);
    replace_dialed(&mut h, a, dialed, false, true, 50);
    assert!(!h.agent.is_punched(dialed));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::PathEstablished { connect_id, path: Path::Direct, .. }] if *connect_id == id
    ));
}

/// A direct connection before any DCUtR round completed is not a punch this
/// side asked for: no passive state, so its replacement is plain Direct.
#[test]
fn a_direct_connection_before_any_round_creates_no_passive_state() {
    let mut h = inbound_harness(passive_budget());
    let (circuit, _) = drive_to_relayed(&mut h);
    let (a, b) = (ConnectionId::new(70), ConnectionId::new(71));
    replace(&mut h, circuit, a, false, 30);
    drain_events(&mut h.agent);
    drain_actions(&mut h.agent);
    assert!(h.agent.is_idle());

    replace(&mut h, a, b, false, 40);
    assert!(!h.agent.is_punched(b));
}

/// The first punch lands while a later round's exchange is in flight: that
/// round ends there, and a second punch is still attributed.
#[test]
fn a_punch_during_a_later_round_still_turns_passive() {
    let mut h = inbound_harness(passive_budget());
    let circuit = complete_a_round(&mut h);
    h.agent.handle_tick(at(124));
    opened_stream(&drain_actions(&mut h.agent));
    let (a, b) = (ConnectionId::new(70), ConnectionId::new(71));

    replace(&mut h, circuit, a, false, 130);
    replace(&mut h, a, b, false, 140);
    assert!(h.agent.is_punched(b));
    assert_eq!(upgrade_count(&drain_events(&mut h.agent)), 1);
}

/// Drains the agent's actions and reports every blast among them as failed
/// to send, as a driver whose transport rejects each datagram would, then
/// returns the actions and the events that produced.
fn fail_blasts(h: &mut Harness) -> (Vec<Out>, Vec<NatEvent>) {
    let actions = drain_actions(&mut h.agent);
    for out in &actions {
        if let Out::SendRandomUdp {
            peer,
            attempt,
            target,
            ..
        } = out
        {
            h.agent.punch_send_failed(
                *peer,
                *attempt,
                target.clone(),
                "network unreachable".into(),
            );
        }
    }
    let events = drain_events(&mut h.agent);
    (actions, events)
}

/// Runs the inbound circuit opened by `actions` through every DCUtR round
/// with each blast failing, and returns the punch-send failures reported.
fn run_failing_rounds(
    h: &mut Harness,
    conn: ConnectionId,
    mut actions: Vec<Out>,
    mut t: u64,
) -> Vec<NatEvent> {
    let mut reported = Vec::new();
    for _ in 1..=3u32 {
        let stream = opened_stream(&actions);
        h.agent.handle_event(
            &SwarmEvent::StreamReady {
                conn_id: conn,
                peer_id: h.target,
                stream_id: stream,
                protocol_id: DCUTR_PROTOCOL_ID.into(),
                initiated_locally: true,
            },
            false,
            at(t),
        );
        drain_actions(&mut h.agent);
        answer_dcutr_at(
            h,
            conn,
            stream,
            &[
                "/ip4/8.8.8.8/udp/4001/quic-v1",
                "/ip4/8.8.4.4/udp/4001/quic-v1",
            ],
            t,
        );
        let mut blasts = 0;
        for tick in [None, Some(t + 100), Some(t + 250)] {
            if let Some(tick) = tick {
                h.agent.handle_tick(at(tick));
            }
            let (out, events) = fail_blasts(h);
            blasts += blast_count(&out);
            reported.extend(events);
            actions = out;
        }
        assert!(blasts >= 6);
        t += 250;
    }
    reported
}

fn rounds_reported(events: &[NatEvent], source: PeerId) -> Vec<u32> {
    let rounds: Vec<u32> = events
        .iter()
        .filter_map(|event| match event {
            NatEvent::InboundHolePunchSendFailed {
                peer,
                attempt,
                target,
                ..
            } if *peer == source
                && *target == maddr("/ip4/8.8.8.8/udp/4001/quic-v1")
                && event.connect_id().is_none() =>
            {
                Some(*attempt)
            }
            _ => None,
        })
        .collect();
    assert_eq!(rounds.len(), events.len(), "{events:?}");
    rounds
}

#[test]
fn punch_send_failures_are_reported_once_per_inbound_round() {
    let mut h = inbound_harness(NatConfig {
        punch_deadline_ms: 250,
        blast_interval_ms: 100,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);

    let events = run_failing_rounds(&mut h, conn, actions, 13);

    assert_eq!(rounds_reported(&events, h.target), [1, 2, 3]);
    assert!(h.agent.is_idle());
}

/// A circuit from the same source that replaces one still punching reports
/// its own first round.
#[test]
fn a_replacement_circuit_from_the_same_source_reports_its_own_rounds() {
    let mut h = inbound_harness(NatConfig {
        punch_deadline_ms: 250,
        blast_interval_ms: 100,
        ..NatConfig::default()
    });
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);
    answer_dcutr_at(&mut h, conn, stream, &["/ip4/8.8.8.8/udp/4001/quic-v1"], 13);
    let (_, events) = fail_blasts(&mut h);
    assert_eq!(rounds_reported(&events, h.target), [1]);

    let stop = StreamId::new(STOP_STREAM + 1);
    inbound_stop_stream(&mut h, stop, 20);
    let target = h.target;
    h.stream_data(stop, stop_connect(&target), at(20));
    let promotion = drain_actions(&mut h.agent);
    let second = promoted_circuit(&promotion);
    replace(&mut h, conn, second, true, 21);
    drain_events(&mut h.agent);
    let actions = drain_actions(&mut h.agent);
    let stream = opened_stream(&actions);
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: second,
            peer_id: h.target,
            stream_id: stream,
            protocol_id: DCUTR_PROTOCOL_ID.into(),
            initiated_locally: true,
        },
        false,
        at(22),
    );
    drain_actions(&mut h.agent);
    answer_dcutr_at(
        &mut h,
        second,
        stream,
        &["/ip4/8.8.8.8/udp/4001/quic-v1"],
        22,
    );
    let (_, events) = fail_blasts(&mut h);

    assert_eq!(rounds_reported(&events, h.target), [1]);
}

/// After queueing SYNC, the holder half-closes its write side with a FIN
/// rather than resetting the stream, so the peer reads SYNC instead of a
/// stream reset. The stream stays owned until terminal close so nothing leaks
/// to the application.
#[test]
fn inbound_dcutr_half_closes_after_sync_instead_of_resetting() {
    let mut h = inbound_harness(NatConfig::default());
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);

    answer_dcutr_at(&mut h, conn, stream, &["/ip4/8.8.8.8/udp/4001/quic-v1"], 20);
    let actions = drain_actions(&mut h.agent);
    assert!(refused_with_fin(&actions, stream), "{actions:?}");
    assert!(h.agent.owns_stream(conn, stream));

    assert!(h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from_static(b"trailing"),
        },
        false,
        at(21),
    ));
    assert!(drain_actions(&mut h.agent).is_empty());

    assert!(h.agent.handle_event(
        &SwarmEvent::StreamClosed {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
        },
        false,
        at(22),
    ));
    assert!(!h.agent.owns_stream(conn, stream));
}

/// When the circuit stream refuses SYNC as Full, the deferred FIN waits
/// behind the held SYNC and both flush in order once the stream becomes
/// writable, instead of being discarded by a stream reset.
#[test]
fn a_held_dcutr_sync_is_flushed_before_closing_the_stream() {
    let mut h = inbound_harness(NatConfig::default());
    let (conn, actions) = drive_to_relayed(&mut h);
    let stream = open_dcutr(&mut h, conn, &actions);
    drain_actions(&mut h.agent);

    h.agent.swarm.full_sends = true;
    answer_dcutr_at(&mut h, conn, stream, &["/ip4/8.8.8.8/udp/4001/quic-v1"], 20);
    h.agent.swarm.full_sends = false;
    let first = drain_actions(&mut h.agent);
    assert!(
        !has_reset_for(&first, stream),
        "held SYNC was discarded by a reset: {first:?}"
    );
    assert!(
        !first
            .iter()
            .any(|action| matches!(action, Out::CloseStreamWrite { stream_id, .. } if *stream_id == stream)),
        "FIN must wait behind the held SYNC: {first:?}"
    );

    assert!(h.agent.handle_event(
        &SwarmEvent::StreamWritable {
            peer_id: h.target,
            conn_id: conn,
            stream_id: stream,
        },
        false,
        at(21),
    ));
    let flushed = drain_actions(&mut h.agent);
    assert!(refused_with_fin(&flushed, stream), "{flushed:?}");
    assert_eq!(sent_data_on(&flushed, stream), dcutr_sync());
}
