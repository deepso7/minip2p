//! Focused lifecycle and stream-ownership regressions for Relayed-before-DCUtR.

mod common;

use common::*;
use minip2p_swarm::ConnectionCloseReason;

use minip2p_core::{ConnectId, Multiaddr, PeerAddr};
use minip2p_nat::{
    ConnectLegs, Deadline, MAX_PUNCH_CANDIDATES, NatConfig, NatEvent, Path, PromoteError,
    UpgradeStop,
};
use minip2p_relay::Status;
use minip2p_swarm::SwarmEvent;
use minip2p_transport::{Bytes, ConnectionId, StreamId};

fn drive_to_bridged(h: &mut Harness) -> (ConnectId, StreamId, Vec<Out>) {
    drive_to_bridged_with(h, RACE)
}

fn drive_to_bridged_with(h: &mut Harness, legs: ConnectLegs) -> (ConnectId, StreamId, Vec<Out>) {
    let id = h.start(legs, at(0));
    drain_actions(&mut h.agent);
    h.agent.handle_tick(at(200));
    drain_actions(&mut h.agent);
    h.relay_session_ready(at(210));
    let actions = drain_actions(&mut h.agent);
    let stream = opened_stream(&actions);
    h.stream_ready(stream, at(220));
    drain_actions(&mut h.agent);
    h.stream_data(stream, hop_status(Status::Ok), at(300));
    let promotion = drain_actions(&mut h.agent);
    (id, stream, promotion)
}

fn drive_to_relayed(h: &mut Harness) -> (ConnectId, ConnectionId) {
    drive_to_relayed_with(h, RACE)
}

fn drive_to_relayed_with(h: &mut Harness, legs: ConnectLegs) -> (ConnectId, ConnectionId) {
    let (id, _, promotion) = drive_to_bridged_with(h, legs);
    let target = h.target;
    let conn = complete_promotion(&mut h.agent, &target, &promotion, at(301));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::PathEstablished { connect_id, path: Path::Relayed { .. }, .. }]
            if *connect_id == id
    ));
    (id, conn)
}

fn open_inbound_dcutr(h: &mut Harness, conn: ConnectionId, stream: StreamId) {
    open_inbound_dcutr_at(h, conn, stream, 310);
}

fn open_inbound_dcutr_at(h: &mut Harness, conn: ConnectionId, stream: StreamId, t: u64) {
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            protocol_id: minip2p_nat::DCUTR_PROTOCOL_ID.into(),
            initiated_locally: false,
        },
        false,
        at(t),
    );
    assert!(h.agent.owns_stream(conn, stream));
}

#[test]
fn promotion_that_loses_to_a_direct_connection_waits_for_its_event() {
    let mut h = Harness::with_relay(NatConfig::default());
    h.agent
        .swarm
        .promote_results
        .push_back(Err(PromoteError::PeerAlreadyDirect));
    let (id, _, promotion) = drive_to_bridged(&mut h);
    assert!(promotion.iter().any(|action| matches!(
        action,
        Out::PromoteBridge {
            result: Err(PromoteError::PeerAlreadyDirect),
            ..
        }
    )));
    assert!(drain_events(&mut h.agent).is_empty());

    h.target_connected(at(302));

    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::PathEstablished { connect_id, path: Path::Direct, .. }]
            if *connect_id == id
    ));
}

#[test]
fn circuit_dialer_filters_peer_supplied_punch_targets() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    open_inbound_dcutr(&mut h, conn, stream);
    let global = maddr("/ip4/9.9.9.9/udp/4002/quic-v1");
    let suffixed_target = maddr(&format!("/ip4/8.8.8.8/udp/4002/quic-v1/p2p/{}", h.target));
    let suffixed_duplicate = maddr(&format!("/ip4/9.9.9.9/udp/4002/quic-v1/p2p/{}", h.target));
    let suffixed_foreign = maddr(&format!(
        "/ip4/1.1.1.1/udp/4002/quic-v1/p2p/{}",
        peer(b"somebody-else")
    ));
    let non_terminal_p2p = maddr(&format!("/ip4/4.2.2.2/udp/4002/p2p/{}/quic-v1", h.target));
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_connect_reply(&[
                maddr("/ip4/10.0.0.7/udp/4002/quic-v1"),
                maddr("/dns4/attacker.invalid/udp/4002/quic-v1"),
                maddr("/ip4/192.0.2.7/udp/4002/quic-v1"),
                global.clone(),
                suffixed_duplicate,
                suffixed_target,
                suffixed_foreign,
                non_terminal_p2p,
            ])),
        },
        false,
        at(311),
    );
    drain_actions(&mut h.agent);
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_sync()),
        },
        false,
        at(312),
    );

    let dials: Vec<Multiaddr> = drain_actions(&mut h.agent)
        .into_iter()
        .filter_map(|action| match action {
            Out::Dial { addr, .. } if addr.peer_id() == &h.target => Some(addr.transport().clone()),
            _ => None,
        })
        .collect();
    assert_eq!(dials, vec![global, maddr("/ip4/8.8.8.8/udp/4002/quic-v1")]);
}

/// A CONNECT naming hundreds of global addresses produces at most the cap's
/// worth of punch dials.
#[test]
fn circuit_dialer_caps_peer_supplied_punch_targets() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    open_inbound_dcutr(&mut h, conn, stream);
    let addrs: Vec<Multiaddr> = (0..250)
        .map(|i| {
            maddr(&format!(
                "/ip4/9.9.{}.{}/udp/{}/quic-v1",
                i / 200,
                i % 200 + 1,
                4000 + i
            ))
        })
        .collect();
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_connect_reply(&addrs)),
        },
        false,
        at(311),
    );
    drain_actions(&mut h.agent);
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_sync()),
        },
        false,
        at(312),
    );

    let dials = drain_actions(&mut h.agent)
        .into_iter()
        .filter(|action| matches!(action, Out::Dial { addr, .. } if addr.peer_id() == &h.target))
        .count();
    assert!(
        (1..=MAX_PUNCH_CANDIDATES).contains(&dials),
        "{dials} punch dials"
    );
}

#[test]
fn punch_dial_failed_event_does_not_emit_connect_failed() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    open_inbound_dcutr(&mut h, conn, stream);
    let punch = maddr("/ip4/9.9.9.9/udp/4002/quic-v1");
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_connect_reply(std::slice::from_ref(&punch))),
        },
        false,
        at(311),
    );
    drain_actions(&mut h.agent);
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_sync()),
        },
        false,
        at(312),
    );
    let actions = drain_actions(&mut h.agent);
    let punch_conn = dial_conn_for(&actions, &h.target);
    drain_events(&mut h.agent);

    let punch_addr = PeerAddr::new(punch, h.target).expect("punch addr");
    assert!(h.agent.handle_event(
        &SwarmEvent::DialFailed {
            conn_id: punch_conn,
            addr: punch_addr,
            reason: "punch refused".into(),
        },
        false,
        at(314)
    ));
    let events = drain_events(&mut h.agent);
    assert!(
        events
            .iter()
            .all(|event| !matches!(event, NatEvent::ConnectFailed { .. })),
        "punch DialFailed is governed by the window; got {events:?}"
    );
}

#[test]
fn foreign_streams_do_not_mutate_an_active_dcutr_exchange() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, conn) = drive_to_relayed(&mut h);
    let owned = StreamId::new(90);
    open_inbound_dcutr(&mut h, conn, owned);
    let foreign = StreamId::new(91);

    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: foreign,
            data: Bytes::from_static(b"foreign"),
        },
        false,
        at(311),
    );

    assert!(drain_actions(&mut h.agent).is_empty());
    assert!(drain_events(&mut h.agent).is_empty());
    assert!(h.agent.owns_stream(conn, owned));
}

#[test]
fn cancelling_an_active_dcutr_resets_it_and_closes_the_circuit() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    open_inbound_dcutr(&mut h, conn, stream);

    h.agent.cancel(id, at(311));

    let actions = drain_actions(&mut h.agent);
    assert!(has_reset_for(&actions, stream));
    assert!(
        actions
            .iter()
            .any(|action| matches!(action, Out::CloseConnection { conn_id } if *conn_id == conn))
    );
    assert!(!h.agent.owns_stream(conn, stream));
    assert!(drain_events(&mut h.agent).is_empty());
}

#[test]
fn promoted_circuit_closed_before_fallback_fails_the_leg() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);

    h.agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            conn_id: conn,
            peer_id: h.target,
            reason: ConnectionCloseReason::Local,
        },
        true,
        at(400),
    );

    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::ConnectFailed {
            connect_id,
            error: minip2p_nat::NatError::DialFailed(reason),
            ..
        }] if *connect_id == id && reason == "promoted circuit closed"
    ));
}

#[test]
fn cancel_of_a_provisional_leg_closes_the_circuit() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);

    h.agent.cancel(id, at(400));

    assert!(
        drain_actions(&mut h.agent)
            .iter()
            .any(|action| matches!(action, Out::CloseConnection { conn_id } if *conn_id == conn))
    );
    assert!(drain_events(&mut h.agent).is_empty());
}

#[test]
fn cancel_retires_a_parked_relay_dial() {
    let named = PeerAddr::new(
        maddr("/dns4/relay.example/udp/4001/quic-v1"),
        peer(b"relay-peer"),
    )
    .expect("valid named relay addr");
    let mut h = Harness::without_relay(NatConfig {
        relays: vec![named],
        reservation_policy: minip2p_nat::ReservationPolicy::Never,
        ..NatConfig::default()
    });
    h.agent.swarm.park_named = true;
    let id = h.start(RELAY_NOW, at(0));
    let token = dial_token_for(&drain_actions(&mut h.agent), &h.relay);

    h.agent.cancel(id, at(1));
    assert!(
        !h.agent.deferred_dial_wanted(token, at(2)),
        "a cancelled attempt no longer wants its parked dial"
    );
    h.agent.dial_result(token, Ok(ConnectionId::new(2)), at(3));
    assert!(drain_actions(&mut h.agent).is_empty());
    assert!(drain_events(&mut h.agent).is_empty());
}

#[test]
fn cancel_closes_an_in_flight_relay_dial() {
    let mut h = Harness::with_relay(NatConfig::default());
    let id = h.start(RELAY_NOW, at(0));
    let conn = dial_conn_for(&drain_actions(&mut h.agent), &h.relay);

    h.agent.cancel(id, at(2));
    assert!(
        drain_actions(&mut h.agent)
            .iter()
            .any(|action| matches!(action, Out::CloseConnection { conn_id } if *conn_id == conn))
    );

    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: conn,
            peer_id: h.relay,
            outbound: true,
        },
        false,
        at(3),
    );
    assert!(drain_events(&mut h.agent).is_empty());
}

#[test]
fn cancel_closes_an_in_flight_punch_dial() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    let actions = drive_dcutr_through_sync(&mut h, conn, StreamId::new(90));
    let punch_conn = dial_conn_for(&actions, &h.target);

    h.agent.cancel(id, at(314));
    let after = drain_actions(&mut h.agent);
    assert!(after.iter().any(
        |action| matches!(action, Out::CloseConnection { conn_id } if *conn_id == punch_conn)
    ));
    assert!(
        after
            .iter()
            .any(|action| matches!(action, Out::CloseConnection { conn_id } if *conn_id == conn))
    );

    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: punch_conn,
            peer_id: h.target,
            outbound: true,
        },
        false,
        at(315),
    );
    assert!(
        drain_events(&mut h.agent).is_empty(),
        "a punch must not connect the target after Cancelled"
    );
}

#[test]
fn fallback_closes_an_in_flight_punch_dial() {
    let mut h = Harness::with_relay(NatConfig {
        punch_deadline_ms: 250,
        ..NatConfig::default()
    });
    let (id, conn) = drive_to_relayed(&mut h);
    drive_round_at(&mut h, conn, StreamId::new(88), 310);
    h.agent.handle_tick(at(562));
    drive_round_at(&mut h, conn, StreamId::new(89), 600);
    h.agent.handle_tick(at(852));
    let actions = drive_round_at(&mut h, conn, StreamId::new(90), 900);
    let punch_conn = dial_conn_for(&actions, &h.target);
    drain_events(&mut h.agent);

    h.agent.handle_tick(at(1_152));
    let after = drain_actions(&mut h.agent);
    assert!(after.iter().any(
        |action| matches!(action, Out::CloseConnection { conn_id } if *conn_id == punch_conn)
    ));
    assert!(
        after
            .iter()
            .all(|action| !matches!(action, Out::CloseConnection { conn_id } if *conn_id == conn)),
        "fallback must keep the provisional relay circuit"
    );
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [
            NatEvent::HolePunchFailed { connect_id, .. },
            NatEvent::FellBackToRelay { connect_id: fallback_id, .. }
        ] if *connect_id == id && *fallback_id == id
    ));

    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: punch_conn,
            peer_id: h.target,
            outbound: true,
        },
        false,
        at(1_153),
    );
    assert!(
        drain_events(&mut h.agent).is_empty(),
        "a punch must not connect the target after FellBackToRelay"
    );

    h.agent.cancel(id, at(1_154));
    assert!(
        drain_actions(&mut h.agent)
            .iter()
            .all(|action| !matches!(action, Out::CloseConnection { conn_id } if *conn_id == conn)),
        "settled cancel after FellBackToRelay must stay a no-op"
    );
}

#[test]
fn incomplete_dcutr_close_fails_and_resets_the_exchange() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    open_inbound_dcutr(&mut h, conn, stream);

    h.agent.handle_event(
        &SwarmEvent::StreamClosed {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
        },
        false,
        at(311),
    );

    assert!(has_reset_for(&drain_actions(&mut h.agent), stream));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::HolePunchFailed { connect_id, attempt: 1, .. }] if *connect_id == id
    ));
    assert!(!h.agent.is_idle());
}

fn drive_dcutr_through_sync(h: &mut Harness, conn: ConnectionId, stream: StreamId) -> Vec<Out> {
    drive_round_at(h, conn, stream, 310)
}

/// One holder round on `stream`: the stream opens at `t`, CONNECT arrives
/// at `t + 1` and SYNC at `t + 2`. Returns what the agent did on SYNC.
fn drive_round_at(h: &mut Harness, conn: ConnectionId, stream: StreamId, t: u64) -> Vec<Out> {
    drive_round_to(
        h,
        conn,
        stream,
        t,
        &[maddr("/ip4/9.9.9.9/udp/4002/quic-v1")],
    )
}

/// [`drive_round_at`] with the remote offering `addrs` to punch.
fn drive_round_to(
    h: &mut Harness,
    conn: ConnectionId,
    stream: StreamId,
    t: u64,
    addrs: &[Multiaddr],
) -> Vec<Out> {
    open_inbound_dcutr_at(h, conn, stream, t);
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_connect_reply(addrs)),
        },
        false,
        at(t + 1),
    );
    drain_actions(&mut h.agent);
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_sync()),
        },
        false,
        at(t + 2),
    );
    drain_actions(&mut h.agent)
}

#[test]
fn sync_resets_the_completed_dcutr_control_stream() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    assert!(has_reset_for(
        &drive_dcutr_through_sync(&mut h, conn, stream),
        stream
    ));
}

#[test]
fn the_holder_runs_three_rounds_and_each_failed_round_cancels_its_dials() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);

    let first = drive_round_at(&mut h, conn, StreamId::new(90), 310);
    let first_dial = dial_conn_for(&first, &h.target);
    h.agent.handle_tick(at(3_312));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::HolePunchFailed { attempt: 1, .. }]
    ));
    assert!(
        drain_actions(&mut h.agent)
            .iter()
            .any(|out| matches!(out, Out::CloseConnection { conn_id } if *conn_id == first_dial))
    );

    let second = drive_round_at(&mut h, conn, StreamId::new(91), 3_400);
    assert_eq!(dial_count_for(&second, &h.target), 1);
    h.agent.handle_tick(at(6_402));
    drive_round_at(&mut h, conn, StreamId::new(92), 6_500);
    h.agent.handle_tick(at(9_502));

    let events = drain_events(&mut h.agent);
    assert!(
        matches!(
            events.as_slice(),
            [
                NatEvent::HolePunchFailed { attempt: 2, .. },
                NatEvent::HolePunchFailed { attempt: 3, .. },
                NatEvent::FellBackToRelay {
                    connect_id,
                    reason: UpgradeStop::PunchFailed { rounds: 3 },
                    ..
                }
            ] if *connect_id == id
        ),
        "{events:?}"
    );
    assert!(
        drain_actions(&mut h.agent)
            .iter()
            .all(|out| !matches!(out, Out::CloseConnection { conn_id } if *conn_id == conn))
    );

    let fourth = StreamId::new(93);
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: conn,
            peer_id: h.target,
            stream_id: fourth,
            protocol_id: minip2p_nat::DCUTR_PROTOCOL_ID.into(),
            initiated_locally: false,
        },
        false,
        at(9_600),
    );
    assert!(has_reset_for(&drain_actions(&mut h.agent), fourth));
}

#[test]
fn empty_filtered_dcutr_targets_fail_permanently() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    open_inbound_dcutr(&mut h, conn, stream);
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_connect_reply(&[maddr(
                "/ip4/10.0.0.7/udp/4002/quic-v1",
            )])),
        },
        false,
        at(311),
    );
    drain_actions(&mut h.agent);

    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_sync()),
        },
        false,
        at(312),
    );

    assert!(has_reset_for(&drain_actions(&mut h.agent), stream));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::HolePunchFailed { connect_id, reason, .. }] if *connect_id == id
            && reason == "no dialable remote addresses in DCUtR CONNECT"
    ));
}

#[test]
fn established_during_punch_window_is_direct_dialed_unless_punch_conn() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    let actions = drive_dcutr_through_sync(&mut h, conn, stream);
    assert_ne!(dial_conn_for(&actions, &h.target), ConnectionId::new(99));
    drain_events(&mut h.agent);

    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: ConnectionId::new(99),
            peer_id: h.target,
            outbound: true,
        },
        false,
        at(314),
    );
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::PathUpgraded {
            connect_id,
            to: Path::Direct,
            ..
        }] if *connect_id == id
    ));
}

#[test]
fn punch_conn_established_during_window_is_direct_punched() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    let actions = drive_dcutr_through_sync(&mut h, conn, stream);
    let punch_conn = dial_conn_for(&actions, &h.target);
    drain_events(&mut h.agent);

    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: punch_conn,
            peer_id: h.target,
            outbound: true,
        },
        false,
        at(314),
    );
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::PathUpgraded {
            connect_id,
            to: Path::Punched,
            ..
        }] if *connect_id == id
    ));
}

/// Both punch dials land in one batch: the first settles the attempt, and
/// the second, already the swarm's connection, replaces it. The survivor is
/// a punch too.
#[test]
fn a_second_punch_replacing_the_first_is_punched() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, circuit) = drive_to_relayed(&mut h);
    let actions = drive_round_to(
        &mut h,
        circuit,
        StreamId::new(90),
        310,
        &[
            maddr("/ip4/9.9.9.9/udp/4002/quic-v1"),
            maddr("/ip4/9.9.9.8/udp/4002/quic-v1"),
        ],
    );
    let punches: Vec<_> = actions
        .iter()
        .filter_map(|out| match out {
            Out::Dial {
                conn: Some(conn), ..
            } => Some(*conn),
            _ => None,
        })
        .collect();
    let [first, second] = punches[..] else {
        panic!("expected two punch dials, got {punches:?}");
    };

    let target = h.target;
    h.agent.swarm.connect(&target, second);
    for (old, new) in [(circuit, first), (first, second)] {
        drain_events(&mut h.agent);
        h.agent.deliver_late(
            &SwarmEvent::ConnectionReplaced {
                peer_id: h.target,
                old,
                new,
                old_path: minip2p_core::Path::Direct,
                new_path: minip2p_core::Path::Direct,
                new_outbound: true,
            },
            false,
            at(314),
        );
    }
    assert!(h.agent.is_punched(second), "the surviving punch is Punched");
    assert!(
        !drain_events(&mut h.agent).iter().any(|event| matches!(
            event,
            NatEvent::PathUpgraded { .. } | NatEvent::InboundDirectUpgrade { .. }
        )),
        "punch to punch is no upgrade"
    );
}

/// The last round's punch lands after its window closed and the attempt
/// fell back to relay. It replaces the circuit with no machine to claim it,
/// and the upgrade is still reported as a punch, once, against the attempt.
#[test]
fn an_unclaimed_punch_replacing_the_circuit_upgrades_to_punched() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, circuit) = drive_to_relayed(&mut h);
    drive_round_at(&mut h, circuit, StreamId::new(90), 310);
    h.agent.handle_tick(at(3_312));
    drive_round_at(&mut h, circuit, StreamId::new(91), 3_400);
    h.agent.handle_tick(at(6_402));
    let last = drive_round_at(&mut h, circuit, StreamId::new(92), 6_500);
    let punch = dial_conn_for(&last, &h.target);
    let target = h.target;
    h.agent.swarm.connect(&target, punch);
    h.agent.handle_tick(at(9_502));
    assert!(matches!(
        drain_events(&mut h.agent).last(),
        Some(NatEvent::FellBackToRelay { connect_id, .. }) if *connect_id == id
    ));

    h.agent.deliver_late(
        &SwarmEvent::ConnectionReplaced {
            peer_id: target,
            old: circuit,
            new: punch,
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        false,
        at(9_510),
    );
    let events = drain_events(&mut h.agent);
    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::PathUpgraded {
                connect_id,
                to: Path::Punched,
                old_conn_id,
                new_conn_id,
                ..
            }] if *connect_id == id && *old_conn_id == circuit && *new_conn_id == punch
        ),
        "{events:?}"
    );
    assert!(h.agent.is_punched(punch));
}

/// One attempt's punch lands while a second attempt to the same peer is
/// still acquiring its relay. The second attempt would take any other direct
/// connection as its own, but this one is the first attempt's punch: it is
/// Punched for both, whatever order the attempts see it in.
#[test]
fn a_punch_landing_during_another_attempts_relay_leg_is_punched() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (first, circuit) = drive_to_relayed(&mut h);
    let second = h.start(RELAY_NOW, at(305));
    assert!(
        has_hop_open(&drain_actions(&mut h.agent)),
        "the second attempt is acquiring its relay"
    );
    let actions = drive_dcutr_through_sync(&mut h, circuit, StreamId::new(90));
    let punch = dial_conn_for(&actions, &h.target);
    drain_events(&mut h.agent);

    replace_target(&mut h, circuit, punch, 314);
    assert!(h.agent.is_punched(punch));
    let events = drain_events(&mut h.agent);
    assert!(
        matches!(
            events.as_slice(),
            [
                NatEvent::PathUpgraded { connect_id: upgraded, to: Path::Punched, .. },
                NatEvent::PathEstablished { connect_id: established, path: Path::Punched, .. },
            ] if *upgraded == first && *established == second
        ),
        "{events:?}"
    );
}

/// Hands the target's connection `old` over to the direct connection `new`.
fn replace_target(h: &mut Harness, old: ConnectionId, new: ConnectionId, t: u64) {
    h.agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: h.target,
            old,
            new,
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        new.is_circuit(),
        at(t),
    );
}

#[test]
fn direct_replacement_of_the_provisional_circuit_upgrades_once() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, circuit) = drive_to_relayed(&mut h);

    replace_target(&mut h, circuit, ConnectionId::new(50), 400);
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::PathUpgraded {
            connect_id,
            from: Path::Relayed { .. },
            to: Path::Direct,
            ..
        }] if *connect_id == id
    ));
    assert!(
        !h.agent.is_punched(ConnectionId::new(50)),
        "the replacement keeps no path record of the circuit's"
    );

    h.agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            peer_id: h.target,
            conn_id: circuit,
            reason: ConnectionCloseReason::Local,
        },
        false,
        at(410),
    );
    assert!(drain_events(&mut h.agent).is_empty());
}

#[test]
fn direct_replacement_after_the_attempt_ended_reports_against_its_path_record() {
    let mut h = Harness::with_relay(NatConfig {
        force_relay: true,
        ..NatConfig::default()
    });
    let id = h.start(RELAY_NOW, at(0));
    drain_actions(&mut h.agent);
    h.relay_session_ready(at(10));
    let stream = opened_stream(&drain_actions(&mut h.agent));
    h.stream_ready(stream, at(20));
    drain_actions(&mut h.agent);
    h.stream_data(stream, hop_status(Status::Ok), at(30));
    let promotion = drain_actions(&mut h.agent);
    let target = h.target;
    let circuit = complete_promotion(&mut h.agent, &target, &promotion, at(31));
    drain_events(&mut h.agent);
    assert!(h.agent.is_idle(), "a forced relay attempt ends at Relayed");

    replace_target(&mut h, circuit, ConnectionId::new(50), 400);
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::PathUpgraded { connect_id, to: Path::Direct, .. }] if *connect_id == id
    ));
}

#[test]
fn direct_replacement_during_dcutr_never_resets_the_retired_stream_by_peer() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, circuit) = drive_to_relayed(&mut h);
    let dcutr = StreamId::new(3);
    open_inbound_dcutr(&mut h, circuit, dcutr);
    drain_actions(&mut h.agent);

    replace_target(&mut h, circuit, ConnectionId::new(50), 400);
    assert!(
        !drain_actions(&mut h.agent).iter().any(|action| matches!(
            action,
            Out::ResetStream { stream_id, .. } if *stream_id == dcutr
        )),
        "the DCUtR stream ended with the circuit; a reset by peer could hit the new connection"
    );
    assert!(!h.agent.owns_stream(circuit, dcutr));
}

#[test]
fn circuit_replacing_the_promoted_circuit_keeps_the_attempt_alive() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, circuit) = drive_to_relayed(&mut h);
    let other_circuit = ConnectionId::new(TEST_CIRCUIT_ID + 1);

    replace_target(&mut h, circuit, other_circuit, 400);
    assert!(
        drain_events(&mut h.agent).is_empty(),
        "a relay-to-relay hand-over neither fails nor settles the attempt"
    );
    assert!(
        !h.agent.is_idle(),
        "the attempt still owns the relayed path"
    );

    replace_target(&mut h, other_circuit, ConnectionId::new(50), 500);
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::PathUpgraded { connect_id, to: Path::Direct, .. }] if *connect_id == id
    ));
}

#[test]
fn circuit_promoted_by_another_attempt_settles_the_displaced_one_as_relayed() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (first, circuit) = drive_to_relayed(&mut h);

    let second = h.start(RELAY_NOW, at(310));
    let actions = drain_actions(&mut h.agent);
    let stream = opened_stream(&actions);
    h.stream_ready(stream, at(312));
    drain_actions(&mut h.agent);
    h.stream_data(stream, hop_status(Status::Ok), at(313));
    let other_circuit = promoted_circuit(&drain_actions(&mut h.agent));
    replace_target(&mut h, circuit, other_circuit, 315);
    drain_actions(&mut h.agent);
    let events = drain_events(&mut h.agent);
    assert!(
        events.iter().any(|event| matches!(
            event,
            NatEvent::FellBackToRelay { connect_id, .. } if *connect_id == first
        )),
        "the displaced attempt ends on its relayed path: {events:?}"
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, NatEvent::ConnectFailed { .. })),
        "the peer stays connected, so no attempt fails: {events:?}"
    );

    h.agent.cancel(first, at(320));
    assert!(
        !drain_actions(&mut h.agent).iter().any(|action| matches!(
            action,
            Out::CloseConnection { conn_id } if *conn_id == other_circuit
        )),
        "cancelling the first attempt must not close the second attempt's circuit"
    );

    h.agent.cancel(second, at(321));
    assert!(drain_actions(&mut h.agent).iter().any(|action| matches!(
        action,
        Out::CloseConnection { conn_id } if *conn_id == other_circuit
    )));
}

#[test]
fn circuit_promoted_by_an_inbound_circuit_is_not_adopted_by_the_attempt() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (first, circuit) = drive_to_relayed(&mut h);

    let stop = StreamId::new(40);
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: ConnectionId::new(1),
            peer_id: h.relay,
            stream_id: stop,
            protocol_id: minip2p_nat::STOP_PROTOCOL_ID.into(),
            initiated_locally: false,
        },
        false,
        at(310),
    );
    let target = h.target;
    h.stream_data(stop, stop_connect(&target), at(311));
    let inbound_circuit = promoted_circuit(&drain_actions(&mut h.agent));
    replace_target(&mut h, circuit, inbound_circuit, 313);
    drain_actions(&mut h.agent);
    assert!(
        drain_events(&mut h.agent).iter().any(|event| matches!(
            event,
            NatEvent::FellBackToRelay { connect_id, .. } if *connect_id == first
        )),
        "the displaced attempt ends on its relayed path"
    );

    h.agent.cancel(first, at(320));
    assert!(
        !drain_actions(&mut h.agent).iter().any(|action| matches!(
            action,
            Out::CloseConnection { conn_id } if *conn_id == inbound_circuit
        )),
        "cancelling the attempt must not close the inbound circuit"
    );
}

#[test]
fn a_remote_that_never_starts_dcutr_settles_relayed_after_the_start_timeout() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);

    h.agent.handle_tick(at(10_300));
    assert!(drain_events(&mut h.agent).is_empty());
    h.agent.handle_tick(at(10_301));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::FellBackToRelay {
            connect_id,
            reason: UpgradeStop::StartTimeout { budget_ms: 10_000 },
            ..
        }] if *connect_id == id
    ));
    assert!(
        drain_actions(&mut h.agent)
            .iter()
            .all(|out| !matches!(out, Out::CloseConnection { conn_id } if *conn_id == conn)),
        "the Relayed path stays"
    );
    assert!(h.agent.is_idle());
}

#[test]
fn a_remote_without_dcutr_settles_relayed_once_identified() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    h.agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: h.target,
            conn_id: conn,
            protocols: vec!["/ipfs/ping/1.0.0".into()],
        },
        true,
        at(320),
    );
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::FellBackToRelay {
            connect_id,
            reason: UpgradeStop::Unsupported,
            ..
        }] if *connect_id == id
    ));
    assert!(
        drain_actions(&mut h.agent)
            .iter()
            .all(|out| !matches!(out, Out::CloseConnection { conn_id } if *conn_id == conn)),
        "the Relayed path stays"
    );
    assert!(h.agent.is_idle());
}

#[test]
fn a_stalled_exchange_settles_relayed_with_its_round() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    open_inbound_dcutr_at(&mut h, conn, StreamId::new(90), 1_000);

    h.agent.handle_tick(at(10_999));
    assert!(drain_events(&mut h.agent).is_empty());
    h.agent.handle_tick(at(11_000));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::FellBackToRelay {
            connect_id,
            reason: UpgradeStop::ExchangeTimeout { round: 1, budget_ms: 10_000 },
            ..
        }] if *connect_id == id
    ));
}

#[test]
fn an_exchange_finishing_near_its_deadline_keeps_its_punch_window() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    open_inbound_dcutr_at(&mut h, conn, stream, 1_000);
    for (data, t) in [
        (
            dcutr_connect_reply(&[maddr("/ip4/9.9.9.9/udp/4002/quic-v1")]),
            10_900,
        ),
        (dcutr_sync(), 10_950),
    ] {
        h.agent.handle_event(
            &SwarmEvent::StreamData {
                conn_id: conn,
                peer_id: h.target,
                stream_id: stream,
                data: Bytes::from(data),
            },
            false,
            at(t),
        );
    }
    drain_actions(&mut h.agent);

    h.agent.handle_tick(at(11_500));
    assert!(drain_events(&mut h.agent).is_empty());
    h.agent.handle_tick(at(13_950));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::HolePunchFailed { attempt: 1, .. }]
    ));
}

#[test]
fn a_dcutr_stream_arriving_after_the_start_budget_settles_relayed() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);

    let stream = StreamId::new(90);
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            protocol_id: minip2p_nat::DCUTR_PROTOCOL_ID.into(),
            initiated_locally: false,
        },
        false,
        at(10_400),
    );
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::FellBackToRelay {
            connect_id,
            reason: UpgradeStop::StartTimeout { .. },
            ..
        }] if *connect_id == id
    ));
    assert!(has_reset_for(&drain_actions(&mut h.agent), stream));
}

#[test]
fn a_sync_arriving_after_the_exchange_budget_dials_nothing() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    let actions = drive_round_at(&mut h, conn, StreamId::new(90), 1_000);
    drain_events(&mut h.agent);
    assert_eq!(dial_count_for(&actions, &h.target), 1);

    let stream = StreamId::new(91);
    open_inbound_dcutr_at(&mut h, conn, stream, 2_000);
    drain_events(&mut h.agent);
    for (data, t) in [
        (
            dcutr_connect_reply(&[maddr("/ip4/9.9.9.9/udp/4002/quic-v1")]),
            2_001,
        ),
        (dcutr_sync(), 12_100),
    ] {
        h.agent.handle_event(
            &SwarmEvent::StreamData {
                conn_id: conn,
                peer_id: h.target,
                stream_id: stream,
                data: Bytes::from(data),
            },
            false,
            at(t),
        );
    }
    assert_eq!(dial_count_for(&drain_actions(&mut h.agent), &h.target), 0);
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::FellBackToRelay {
            connect_id,
            reason: UpgradeStop::ExchangeTimeout { round: 2, .. },
            ..
        }] if *connect_id == id
    ));
}

#[test]
fn settling_drops_the_attempts_undrained_outcomes() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    h.agent.handle_tick(at(10_301));
    h.agent.settled(id, Some(conn), at(10_302));
    assert!(
        drain_events(&mut h.agent)
            .iter()
            .all(|event| event.connect_id() != Some(id))
    );
}

#[test]
fn the_whole_upgrade_is_bounded() {
    let mut h = Harness::with_relay(NatConfig {
        upgrade_timeout_ms: 5_000,
        ..NatConfig::default()
    });
    let (id, conn) = drive_to_relayed(&mut h);
    drive_round_at(&mut h, conn, StreamId::new(90), 4_000);
    drain_events(&mut h.agent);

    h.agent.handle_tick(at(5_301));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::FellBackToRelay {
            connect_id,
            reason: UpgradeStop::UpgradeTimeout { budget_ms: 5_000 },
            ..
        }] if *connect_id == id
    ));
}

#[test]
fn an_exchange_the_attempt_deadline_cuts_short_settles_with_the_upgrade_timeout() {
    let mut h = Harness::with_relay(NatConfig::default());
    let legs = ConnectLegs {
        deadline_ms: Some(5_000),
        ..RACE
    };
    let (id, conn) = drive_to_relayed_with(&mut h, legs);
    open_inbound_dcutr_at(&mut h, conn, StreamId::new(90), 1_000);

    h.agent.handle_tick(at(4_999));
    assert!(drain_events(&mut h.agent).is_empty());
    h.agent.handle_tick(at(5_000));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::FellBackToRelay {
            connect_id,
            reason: UpgradeStop::UpgradeTimeout { budget_ms: 4_699 },
            ..
        }] if *connect_id == id
    ));
}

#[test]
fn no_attempt_event_follows_the_engine_settling() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    let actions = drive_round_at(&mut h, conn, StreamId::new(90), 310);
    let punch_conn = dial_conn_for(&actions, &h.target);
    drain_events(&mut h.agent);

    h.agent.settled(id, Some(conn), at(400));
    let actions = drain_actions(&mut h.agent);
    assert!(
        actions
            .iter()
            .all(|out| !matches!(out, Out::CloseConnection { conn_id } if *conn_id == conn)),
        "the kept connection stays open"
    );
    assert!(
        actions
            .iter()
            .any(|out| matches!(out, Out::CloseConnection { conn_id } if *conn_id == punch_conn)),
        "the attempt's punch dial is dropped"
    );

    h.agent.handle_tick(at(60_000));
    h.agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            peer_id: h.target,
            conn_id: conn,
            reason: ConnectionCloseReason::Local,
        },
        true,
        at(60_001),
    );
    assert!(
        drain_events(&mut h.agent)
            .iter()
            .all(|event| event.connect_id() != Some(id))
    );
    assert!(h.agent.is_idle());
}

#[test]
fn settling_clears_what_the_attempt_held() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, conn) = drive_to_relayed(&mut h);
    let stream = StreamId::new(90);
    open_inbound_dcutr(&mut h, conn, stream);
    h.agent.swarm.full_sends = true;
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: conn,
            peer_id: h.target,
            stream_id: stream,
            data: Bytes::from(dcutr_connect_reply(&[maddr(
                "/ip4/9.9.9.9/udp/4002/quic-v1",
            )])),
        },
        false,
        at(311),
    );
    h.agent.swarm.full_sends = false;
    drain_actions(&mut h.agent);
    drain_events(&mut h.agent);
    assert!(!h.agent.is_idle());

    h.agent.settled(id, Some(conn), at(320));
    assert!(has_reset_for(&drain_actions(&mut h.agent), stream));
    assert!(
        h.agent.is_idle(),
        "nothing stays held for a settled attempt"
    );
}

/// The dialer's upgrade deadline in these tests: Relayed at t=301 with the
/// default 20 s upgrade budget.
const UPGRADE_DEADLINE: u64 = 20_301;

/// The target dials us: its direct connection `new` replaces `old`.
fn inbound_replaces(h: &mut Harness, old: ConnectionId, new: ConnectionId, t: u64) {
    h.agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: h.target,
            old,
            new,
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: false,
        },
        false,
        at(t),
    );
}

fn upgrade_count(events: &[NatEvent]) -> usize {
    events
        .iter()
        .filter(|event| {
            matches!(
                event,
                NatEvent::PathUpgraded { .. } | NatEvent::InboundDirectUpgrade { .. }
            )
        })
        .count()
}

/// The holder's own dial wins the simultaneous open before ours: after SYNC
/// its inbound connection is the punch.
#[test]
fn an_inbound_punch_after_sync_upgrades_to_punched() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (id, circuit) = drive_to_relayed(&mut h);
    drive_dcutr_through_sync(&mut h, circuit, StreamId::new(90));
    drain_events(&mut h.agent);

    let inbound = ConnectionId::new(77);
    inbound_replaces(&mut h, circuit, inbound, 314);
    assert!(h.agent.is_punched(inbound));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::PathUpgraded {
            connect_id,
            from: Path::Relayed { .. },
            to: Path::Punched,
            ..
        }] if *connect_id == id
    ));
}

/// Our punch upgrades first, then the holder's inbound punch wins the
/// simultaneous-dial tie-break after the round's 3 s punch window: still a
/// punch, and no second upgrade.
#[test]
fn an_inbound_punch_replacing_our_punch_before_the_upgrade_deadline_is_punched() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, circuit) = drive_to_relayed(&mut h);
    let actions = drive_dcutr_through_sync(&mut h, circuit, StreamId::new(90));
    let punch = dial_conn_for(&actions, &h.target);
    replace_target(&mut h, circuit, punch, 314);
    assert_eq!(upgrade_count(&drain_events(&mut h.agent)), 1);

    h.agent.handle_tick(at(5_000));
    let inbound = ConnectionId::new(77);
    inbound_replaces(&mut h, punch, inbound, 5_000);
    assert!(h.agent.is_punched(inbound));
    assert_eq!(upgrade_count(&drain_events(&mut h.agent)), 0);
}

/// The holder's punch and a second punch land in one batch: the swarm is
/// already past both when NAT reads them, so only the events say who
/// dialed. The second is our punch or another inbound one.
#[test]
fn buffered_punches_after_an_inbound_one_are_punched() {
    for ours in [true, false] {
        let mut h = Harness::with_relay(NatConfig::default());
        let (id, circuit) = drive_to_relayed(&mut h);
        let actions = drive_dcutr_through_sync(&mut h, circuit, StreamId::new(90));
        drain_events(&mut h.agent);
        let a = ConnectionId::new(77);
        let b = if ours {
            dial_conn_for(&actions, &h.target)
        } else {
            ConnectionId::new(78)
        };
        let target = h.target;
        h.agent.swarm.connect(&target, b);
        for (old, new, new_outbound) in [(circuit, a, false), (a, b, ours)] {
            h.agent.deliver_late(
                &SwarmEvent::ConnectionReplaced {
                    peer_id: target,
                    old,
                    new,
                    old_path: minip2p_core::Path::Direct,
                    new_path: minip2p_core::Path::Direct,
                    new_outbound,
                },
                false,
                at(314),
            );
            assert!(h.agent.is_punched(new), "ours={ours} new={new:?}");
        }
        let events = drain_events(&mut h.agent);
        assert!(
            matches!(
                events.as_slice(),
                [NatEvent::PathUpgraded { connect_id, to: Path::Punched, new_conn_id, .. }]
                    if *connect_id == id && *new_conn_id == a
            ),
            "ours={ours}: {events:?}"
        );
    }
}

/// The holder's CONNECT offered nothing we can dial, so we dial nothing;
/// it still got our candidates and may dial us.
#[test]
fn an_inbound_punch_after_a_sync_with_nothing_to_dial_is_punched() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, circuit) = drive_to_relayed(&mut h);
    let actions = drive_round_to(
        &mut h,
        circuit,
        StreamId::new(90),
        310,
        &[maddr("/ip4/10.0.0.7/udp/4002/quic-v1")],
    );
    assert_eq!(dial_count_for(&actions, &h.target), 0);
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::HolePunchFailed { .. }]
    ));

    let inbound = ConnectionId::new(77);
    inbound_replaces(&mut h, circuit, inbound, 400);
    assert!(h.agent.is_punched(inbound));
}

/// After our punch upgraded, the window runs to the upgrade deadline, which
/// the agent schedules; the last punch keeps its path once it closes.
#[test]
fn the_dialers_punch_window_ends_at_the_upgrade_deadline() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, circuit) = drive_to_relayed(&mut h);
    let actions = drive_dcutr_through_sync(&mut h, circuit, StreamId::new(90));
    let punch = dial_conn_for(&actions, &h.target);
    replace_target(&mut h, circuit, punch, 314);
    drain_events(&mut h.agent);
    drain_actions(&mut h.agent);

    assert_eq!(
        h.agent.next_deadline(at(314)),
        Some(Deadline::from_millis(UPGRADE_DEADLINE))
    );
    let inbound = ConnectionId::new(77);
    inbound_replaces(&mut h, punch, inbound, UPGRADE_DEADLINE - 1);
    assert!(h.agent.is_punched(inbound));
    assert!(!h.agent.is_idle());
    h.agent.handle_tick(at(UPGRADE_DEADLINE));
    assert!(h.agent.is_idle());
    assert!(h.agent.is_punched(inbound));
}

/// An inbound replacement at the upgrade deadline is no punch, whether or
/// not a tick ended the window first.
#[test]
fn the_dialers_punch_window_cuts_off_exactly_at_the_deadline() {
    for ticked in [false, true] {
        let mut h = Harness::with_relay(NatConfig::default());
        let (_, circuit) = drive_to_relayed(&mut h);
        let actions = drive_dcutr_through_sync(&mut h, circuit, StreamId::new(90));
        let punch = dial_conn_for(&actions, &h.target);
        replace_target(&mut h, circuit, punch, 314);
        if ticked {
            h.agent.handle_tick(at(UPGRADE_DEADLINE));
        }
        let inbound = ConnectionId::new(77);
        inbound_replaces(&mut h, punch, inbound, UPGRADE_DEADLINE);
        assert!(!h.agent.is_punched(inbound), "ticked={ticked}");
    }
}

/// How an attempt that armed its punch window can end without a direct
/// upgrade.
#[derive(Clone, Copy, Debug)]
enum Exit {
    Cancel,
    SettledNone,
    SettledOnCircuit,
    FellBackToRelay,
    Failed,
}

/// Every exit without a direct upgrade closes the attempt's punch window at
/// once.
#[test]
fn ending_an_attempt_without_an_upgrade_closes_its_punch_window() {
    for exit in [
        Exit::Cancel,
        Exit::SettledNone,
        Exit::SettledOnCircuit,
        Exit::FellBackToRelay,
        Exit::Failed,
    ] {
        let mut h = Harness::with_relay(NatConfig::default());
        let (id, circuit) = drive_to_relayed(&mut h);
        let nothing_to_dial = [maddr("/ip4/10.0.0.7/udp/4002/quic-v1")];
        drive_round_to(&mut h, circuit, StreamId::new(90), 310, &nothing_to_dial);
        let t = match exit {
            Exit::Cancel => {
                h.agent.cancel(id, at(400));
                400
            }
            Exit::SettledNone => {
                h.agent.settled(id, None, at(400));
                400
            }
            Exit::SettledOnCircuit => {
                h.agent.settled(id, Some(circuit), at(400));
                400
            }
            Exit::FellBackToRelay => {
                drive_round_to(&mut h, circuit, StreamId::new(91), 400, &nothing_to_dial);
                drive_round_to(&mut h, circuit, StreamId::new(92), 500, &nothing_to_dial);
                assert!(matches!(
                    drain_events(&mut h.agent).last(),
                    Some(NatEvent::FellBackToRelay { .. })
                ));
                600
            }
            Exit::Failed => {
                h.agent.handle_event(
                    &SwarmEvent::ConnectionClosed {
                        peer_id: h.target,
                        conn_id: circuit,
                        reason: ConnectionCloseReason::Local,
                    },
                    true,
                    at(400),
                );
                assert!(matches!(
                    drain_events(&mut h.agent).last(),
                    Some(NatEvent::ConnectFailed { .. })
                ));
                400
            }
        };
        drain_events(&mut h.agent);
        drain_actions(&mut h.agent);
        assert!(h.agent.is_idle(), "{exit:?}");

        let inbound = ConnectionId::new(77);
        h.agent.handle_event(
            &SwarmEvent::ConnectionEstablished {
                peer_id: h.target,
                conn_id: inbound,
                outbound: false,
            },
            false,
            at(t + 1),
        );
        assert!(!h.agent.is_punched(inbound), "{exit:?}");
    }
}

/// An engine-dialed direct candidate landing inside our punch window is
/// ours, Direct; so is an outbound connection no attempt claims.
#[test]
fn outbound_connections_inside_the_dialers_punch_window_stay_direct() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, circuit) = drive_to_relayed(&mut h);
    drive_round_to(
        &mut h,
        circuit,
        StreamId::new(90),
        310,
        &[maddr("/ip4/10.0.0.7/udp/4002/quic-v1")],
    );
    let candidate = ConnectionId::new(50);
    replace_target(&mut h, circuit, candidate, 400);
    assert!(!h.agent.is_punched(candidate));

    let unclaimed = ConnectionId::new(51);
    replace_target(&mut h, candidate, unclaimed, 500);
    assert!(!h.agent.is_punched(unclaimed));

    let mut h = Harness::with_relay(NatConfig::default());
    let (id, circuit) = drive_to_relayed(&mut h);
    drive_round_to(
        &mut h,
        circuit,
        StreamId::new(90),
        310,
        &[maddr("/ip4/10.0.0.7/udp/4002/quic-v1")],
    );
    let direct = ConnectionId::new(52);
    h.agent.settled(id, Some(direct), at(400));
    let inbound = ConnectionId::new(77);
    inbound_replaces(&mut h, direct, inbound, 401);
    assert!(h.agent.is_punched(inbound));
}

/// Before SYNC no window is open: an inbound direct connection is Direct.
/// Nor does a window cover another peer, or a circuit.
#[test]
fn the_dialers_punch_window_covers_only_the_targets_direct_connections_after_sync() {
    let mut h = Harness::with_relay(NatConfig::default());
    let (_, circuit) = drive_to_relayed(&mut h);
    let early = ConnectionId::new(77);
    inbound_replaces(&mut h, circuit, early, 305);
    assert!(!h.agent.is_punched(early));
    drain_actions(&mut h.agent);
    drain_events(&mut h.agent);
    assert!(
        h.agent.is_idle(),
        "an early inbound connection opens no window"
    );

    let mut h = Harness::with_relay(NatConfig::default());
    let (_, circuit) = drive_to_relayed(&mut h);
    drive_round_to(
        &mut h,
        circuit,
        StreamId::new(90),
        310,
        &[maddr("/ip4/10.0.0.7/udp/4002/quic-v1")],
    );
    let other = ConnectionId::new(80);
    h.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            peer_id: peer(b"someone-else"),
            conn_id: other,
            outbound: false,
        },
        false,
        at(400),
    );
    assert!(!h.agent.is_punched(other));
    let circuit_again = ConnectionId::new(TEST_CIRCUIT_ID + 1);
    h.agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: h.target,
            old: circuit,
            new: circuit_again,
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: false,
        },
        true,
        at(410),
    );
    assert!(!h.agent.is_punched(circuit_again));
}
