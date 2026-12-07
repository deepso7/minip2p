//! Scripted responder-side tests: inbound STOP circuits, the DCUtR
//! responder exchange, and the UDP blast schedule.

mod common;

use common::*;

use minip2p_core::PeerAddr;
use minip2p_nat::{
    AUTONAT_PROTOCOL_ID, DCUTR_PROTOCOL_ID, HOP_PROTOCOL_ID, NatConfig, NatEvent, Path,
    STOP_PROTOCOL_ID,
};
use minip2p_relay::Status;
use minip2p_swarm::SwarmEvent;
use minip2p_transport::{Bytes, StreamId};

const STOP_STREAM: u64 = 40;

/// Inbound STOP is accepted only from a relay explicitly configured by the
/// application. The scripted responder tests use the harness's relay peer.
fn inbound_harness(mut config: NatConfig) -> Harness {
    config.reservation_policy = minip2p_nat::ReservationPolicy::Never;
    config.relays.push(
        PeerAddr::new(maddr(RELAY_TRANSPORT_ADDR), peer(b"relay-peer"))
            .expect("valid configured relay"),
    );
    Harness::without_relay(config)
}

/// Delivers an inbound STOP `StreamReady` (relay-initiated) to the agent.
fn inbound_stop_stream(h: &mut Harness, stream: StreamId, t: u64) {
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: minip2p_transport::ConnectionId::new(1),
            peer_id: h.relay,
            stream_id: stream,
            protocol_id: STOP_PROTOCOL_ID.to_string(),
            initiated_locally: false,
        },
        false,
        at(t),
    );
}

#[test]
fn force_relay_promotes_immediately_after_stop_acceptance() {
    let mut h = inbound_harness(NatConfig {
        force_relay: true,
        ..NatConfig::default()
    });
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);
    let target = h.target;
    h.stream_data(stream, stop_connect(&target), at(10));
    let actions = drain_actions(&mut h.agent);
    assert_eq!(
        send_stream_count(&actions),
        1,
        "only STOP STATUS:OK is sent"
    );
    assert!(actions.iter().any(|action| matches!(
        action,
        Out::PromoteBridge {
            role: minip2p_nat::BridgeRole::Responder,
            ..
        }
    )));
    complete_promotion(&mut h.agent, &target, &actions, at(11));
    drain_events(&mut h.agent);
    assert!(h.agent.is_idle());
}

#[test]
fn default_inbound_promotes_immediately_after_stop_acceptance() {
    let mut h = inbound_harness(NatConfig::default());
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);
    let target = h.target;

    h.stream_data(stream, stop_connect(&target), at(10));

    let actions = drain_actions(&mut h.agent);
    assert_eq!(send_stream_count(&actions), 1, "STATUS:OK must be sent");
    assert!(
        !actions.iter().any(|action| matches!(
            action,
            Out::OpenStream { protocol_id, .. } if protocol_id == DCUTR_PROTOCOL_ID
        )),
        "DCUtR must wait until the promoted circuit is connected"
    );
    assert!(actions.iter().any(|action| matches!(
        action,
        Out::PromoteBridge {
            role: minip2p_nat::BridgeRole::Responder,
            stream_id,
            remote_peer,
            ..
        } if *stream_id == stream && remote_peer == &target
    )));
}

#[test]
fn dcutr_off_holder_settles_on_the_inbound_circuit() {
    let config = NatConfig {
        dcutr: false,
        ..NatConfig::default()
    };
    let past_budgets = config.upgrade_timeout_ms.max(config.dcutr_start_timeout_ms) + 1;
    let mut h = inbound_harness(config);
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);
    let target = h.target;
    h.stream_data(stream, stop_connect(&target), at(10));
    let promotion = drain_actions(&mut h.agent);
    complete_promotion(&mut h.agent, &target, &promotion, at(11));

    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::InboundPathEstablished {
            path: Path::Relayed { .. },
            ..
        }]
    ));
    assert_eq!(h.agent.next_deadline(at(11)), None, "no upgrade deadline");

    h.agent.handle_tick(at(11 + past_budgets));
    let actions = drain_actions(&mut h.agent);
    assert!(
        !actions.iter().any(|action| matches!(
            action,
            Out::OpenStream { protocol_id, .. } if protocol_id == DCUTR_PROTOCOL_ID
        )),
        "no DCUtR stream: {actions:?}"
    );
    assert_eq!(blast_count(&actions), 0, "no punch");
    assert_eq!(dial_count_for(&actions, &target), 0, "no punch dial");
    assert!(drain_events(&mut h.agent).is_empty());
    assert!(h.agent.is_idle());
}

#[test]
fn a_stop_status_refused_as_full_rides_the_promotion() {
    let mut h = inbound_harness(NatConfig::default());
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);
    let target = h.target;

    h.agent.swarm.full_sends = true;
    h.stream_data(stream, stop_connect(&target), at(10));

    let actions = drain_actions(&mut h.agent);
    let status = sent_data_on(&actions, stream);
    assert!(actions.iter().any(|action| matches!(
        action,
        Out::PromoteBridge { unsent_data, .. } if *unsent_data == status
    )));
}

#[test]
fn inbound_relay_path_opens_dcutr_after_the_circuit_is_connected() {
    let mut h = inbound_harness(NatConfig::default());
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);
    let target = h.target;
    h.stream_data(stream, stop_connect(&target), at(10));
    let promotion = drain_actions(&mut h.agent);

    complete_promotion(&mut h.agent, &target, &promotion, at(11));

    let actions = drain_actions(&mut h.agent);
    assert!(actions.iter().any(|action| matches!(
        action,
        Out::OpenStream { peer, protocol_id, .. }
            if peer == &target && protocol_id == DCUTR_PROTOCOL_ID
    )));
    assert!(matches!(
        drain_events(&mut h.agent).as_slice(),
        [NatEvent::InboundPathEstablished {
            path: Path::Relayed { .. },
            ..
        }]
    ));
}

#[test]
fn force_relay_preserves_bytes_coalesced_behind_stop_connect() {
    let mut h = inbound_harness(NatConfig {
        force_relay: true,
        ..NatConfig::default()
    });
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);

    let application_data = b"first circuit transport bytes".to_vec();
    let mut coalesced = stop_connect(&h.target);
    coalesced.extend_from_slice(&application_data);
    h.stream_data(stream, coalesced, at(10));

    let actions = drain_actions(&mut h.agent);
    assert_eq!(send_stream_count(&actions), 1, "STOP STATUS:OK is sent");
    assert_eq!(promoted_pending_data(&actions), application_data);
}

#[test]
fn stalled_inbound_circuit_handshake_is_closed_at_its_deadline() {
    let mut h = inbound_harness(NatConfig {
        force_relay: true,
        circuit_handshake_timeout_ms: 5,
        ..NatConfig::default()
    });
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);
    let target = h.target;
    h.stream_data(stream, stop_connect(&target), at(10));
    let conn_id = promoted_circuit(&drain_actions(&mut h.agent));

    h.agent.handle_tick(at(16));
    assert!(
        drain_actions(&mut h.agent)
            .iter()
            .any(|action| matches!(action, Out::CloseConnection { conn_id: id } if *id == conn_id))
    );
    assert!(h.agent.is_idle());
}

#[test]
fn established_inbound_circuit_disarms_its_handshake_deadline() {
    let mut h = inbound_harness(NatConfig {
        force_relay: true,
        circuit_handshake_timeout_ms: 5,
        ..NatConfig::default()
    });
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);
    let target = h.target;
    h.stream_data(stream, stop_connect(&target), at(10));
    let actions = drain_actions(&mut h.agent);
    let conn_id = complete_promotion(&mut h.agent, &target, &actions, at(11));
    drain_events(&mut h.agent);
    drain_actions(&mut h.agent);

    h.agent.handle_tick(at(100));
    assert!(
        !drain_actions(&mut h.agent)
            .iter()
            .any(|action| matches!(action, Out::CloseConnection { conn_id: id } if *id == conn_id)),
        "a ready inbound circuit must not be reclaimed by its old handshake deadline"
    );
    assert!(h.agent.is_idle());
}

#[test]
fn malformed_stop_connect_tears_the_circuit_down() {
    let mut h = inbound_harness(NatConfig::default());
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);

    h.stream_data(stream, hop_status(minip2p_relay::Status::Ok), at(10));
    let actions = drain_actions(&mut h.agent);
    assert!(has_reset_for(&actions, stream));
    assert!(drain_events(&mut h.agent).is_empty());
    assert!(
        !h.agent
            .owns_stream(minip2p_transport::ConnectionId::new(1), stream)
    );
    assert!(h.agent.is_idle());
}

#[test]
fn unparsable_source_peer_id_is_rejected() {
    let mut h = inbound_harness(NatConfig::default());
    let stream = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stream, 0);

    h.stream_data(stream, stop_connect_raw(vec![0xFF, 0x00, 0x01]), at(10));
    let actions = drain_actions(&mut h.agent);
    assert_eq!(
        send_stream_count(&actions),
        1,
        "a rejection STATUS goes back to the relay"
    );
    assert!(refused_with_fin(&actions, stream), "{actions:?}");
    assert!(drain_events(&mut h.agent).is_empty());
    assert!(h.agent.is_idle());
}

#[test]
fn a_stop_past_the_circuit_limit_is_refused_until_a_slot_frees() {
    let mut h = inbound_harness(NatConfig {
        max_circuits: 2,
        ..NatConfig::default()
    });
    h.agent.swarm.circuit_slots = 1;
    let target = h.target;
    let accepted = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, accepted, 0);
    h.stream_data(accepted, stop_connect(&target), at(10));
    let actions = drain_actions(&mut h.agent);
    assert_eq!(
        stop_status(&sent_data_on(&actions, accepted)),
        Some(Status::Ok)
    );
    promoted_circuit(&actions);
    h.agent.swarm.circuit_slots = 2;

    let refused = StreamId::new(STOP_STREAM + 4);
    inbound_stop_stream(&mut h, refused, 20);
    h.stream_data(refused, stop_connect(&target), at(30));
    let actions = drain_actions(&mut h.agent);
    assert_eq!(
        stop_status(&sent_data_on(&actions, refused)),
        Some(Status::ResourceLimitExceeded)
    );
    assert!(refused_with_fin(&actions, refused), "{actions:?}");
    let conn = minip2p_transport::ConnectionId::new(1);
    assert!(h.agent.owns_stream(conn, refused));
    h.stream_data(refused, vec![1, 2, 3], at(35));
    assert!(drain_actions(&mut h.agent).is_empty());
    h.agent.handle_event(
        &SwarmEvent::StreamClosed {
            conn_id: conn,
            peer_id: h.relay,
            stream_id: refused,
        },
        false,
        at(36),
    );
    assert!(!h.agent.owns_stream(conn, refused));
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, Out::PromoteBridge { .. }))
    );

    h.agent.swarm.circuit_slots = 1;
    h.agent
        .swarm
        .promote_results
        .push_back(Err(minip2p_nat::PromoteError::Failed("gone".into())));
    for (n, at_ms) in [(8, 50), (12, 70)] {
        let again = StreamId::new(STOP_STREAM + n);
        inbound_stop_stream(&mut h, again, at_ms);
        h.stream_data(again, stop_connect(&target), at(at_ms + 10));
        let actions = drain_actions(&mut h.agent);
        assert_eq!(
            stop_status(&sent_data_on(&actions, again)),
            Some(Status::Ok),
            "STOP at {at_ms}"
        );
    }
}

#[test]
fn inbound_application_streams_are_never_claimed() {
    let mut h = inbound_harness(NatConfig::default());
    let stream = StreamId::new(STOP_STREAM);
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: minip2p_transport::ConnectionId::new(1),
            peer_id: h.relay,
            stream_id: stream,
            protocol_id: "/my-app/1.0.0".to_string(),
            initiated_locally: false,
        },
        false,
        at(0),
    );
    assert!(
        !h.agent
            .owns_stream(minip2p_transport::ConnectionId::new(1), stream)
    );
    assert!(drain_actions(&mut h.agent).is_empty());
    assert!(h.agent.is_idle());
}

#[test]
fn inbound_unserved_nat_control_streams_are_reset_owned_and_consumed() {
    let mut h = inbound_harness(NatConfig::default());

    for (offset, protocol_id) in [
        HOP_PROTOCOL_ID,
        DCUTR_PROTOCOL_ID,
        AUTONAT_PROTOCOL_ID,
        STOP_PROTOCOL_ID,
    ]
    .into_iter()
    .enumerate()
    {
        let stream = StreamId::new(STOP_STREAM + offset as u64);
        let remote = if protocol_id == STOP_PROTOCOL_ID {
            h.target
        } else {
            h.relay
        };
        let conn_id = minip2p_transport::ConnectionId::new(10 + offset as u64);
        assert!(h.agent.handle_event(
            &SwarmEvent::StreamReady {
                conn_id,
                peer_id: remote,
                stream_id: stream,
                protocol_id: protocol_id.to_string(),
                initiated_locally: false,
            },
            false,
            at(offset as u64)
        ));
        assert!(h.agent.owns_stream(conn_id, stream));
        let actions = drain_actions(&mut h.agent);
        assert!(
            has_reset_for(&actions, stream),
            "inbound {protocol_id} was not reset"
        );

        assert!(h.agent.handle_event(
            &SwarmEvent::StreamData {
                conn_id,
                peer_id: remote,
                stream_id: stream,
                data: Bytes::from_static(b"rejected control data"),
            },
            false,
            at(10 + offset as u64)
        ));
        assert!(drain_actions(&mut h.agent).is_empty());
        assert!(h.agent.handle_event(
            &SwarmEvent::StreamClosed {
                conn_id,
                peer_id: remote,
                stream_id: stream,
            },
            false,
            at(20 + offset as u64)
        ));
        assert!(!h.agent.owns_stream(conn_id, stream));
    }

    assert!(drain_events(&mut h.agent).is_empty());
    assert!(h.agent.is_idle());
}

/// The peer that dialed the circuit may drive DCUtR on it. minip2p advertises
/// `/libp2p/dcutr` on an inbound relayed connection, so a DCUtR stream opened
/// on it must reach the responder instead of being reset as unserved control.
#[test]
fn inbound_dcutr_on_a_peer_dialed_circuit_is_answered_not_reset() {
    let mut h = inbound_harness(NatConfig::default());
    let stop = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stop, 0);
    let target = h.target;
    h.stream_data(stop, stop_connect(&target), at(10));
    let promotion = drain_actions(&mut h.agent);
    let circuit = complete_promotion(&mut h.agent, &target, &promotion, at(11));
    let _ = drain_actions(&mut h.agent);
    let _ = drain_events(&mut h.agent);

    let dcutr = StreamId::new(STOP_STREAM + 90);
    assert!(h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: circuit,
            peer_id: target,
            stream_id: dcutr,
            protocol_id: DCUTR_PROTOCOL_ID.to_string(),
            initiated_locally: false,
        },
        false,
        at(20),
    ));
    let actions = drain_actions(&mut h.agent);
    assert!(
        !has_reset_for(&actions, dcutr),
        "the peer's DCUtR stream on its own circuit was reset"
    );

    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: circuit,
            peer_id: target,
            stream_id: dcutr,
            data: Bytes::from(dcutr_connect_reply(&[maddr(REMOTE_OBSERVED_ADDR)])),
        },
        false,
        at(25),
    );
    let actions = drain_actions(&mut h.agent);
    assert!(
        !sent_data_on(&actions, dcutr).is_empty(),
        "the responder sent no CONNECT reply"
    );
}

/// The responder punches on SYNC: the source's CONNECT candidates get the
/// same UDP blast schedule an initiator round opens.
#[test]
fn inbound_dcutr_responder_blasts_the_sources_candidates_on_sync() {
    let mut h = inbound_harness(NatConfig::default());
    let stop = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stop, 0);
    let target = h.target;
    h.stream_data(stop, stop_connect(&target), at(10));
    let promotion = drain_actions(&mut h.agent);
    let circuit = complete_promotion(&mut h.agent, &target, &promotion, at(11));
    let _ = drain_actions(&mut h.agent);
    let _ = drain_events(&mut h.agent);

    let dcutr = StreamId::new(STOP_STREAM + 91);
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: circuit,
            peer_id: target,
            stream_id: dcutr,
            protocol_id: DCUTR_PROTOCOL_ID.to_string(),
            initiated_locally: false,
        },
        false,
        at(20),
    );
    let _ = drain_actions(&mut h.agent);

    let remote = maddr(REMOTE_OBSERVED_ADDR);
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: circuit,
            peer_id: target,
            stream_id: dcutr,
            data: Bytes::from(dcutr_connect_reply(core::slice::from_ref(&remote))),
        },
        false,
        at(25),
    );
    let _ = drain_actions(&mut h.agent);

    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: circuit,
            peer_id: target,
            stream_id: dcutr,
            data: Bytes::from(dcutr_sync()),
        },
        false,
        at(30),
    );
    let actions = drain_actions(&mut h.agent);
    assert_eq!(
        blast_targets(actions),
        vec![remote],
        "SYNC did not open a punch window at the source's candidate"
    );
}

/// Past the upgrade deadline there is no round left to answer, so a DCUtR
/// stream the source opens is reset like any unserved control stream rather
/// than being owned by a circuit that is already finishing.
#[test]
fn inbound_dcutr_after_the_upgrade_deadline_is_reset() {
    let mut h = inbound_harness(NatConfig::default());
    let stop = StreamId::new(STOP_STREAM);
    inbound_stop_stream(&mut h, stop, 0);
    let target = h.target;
    h.stream_data(stop, stop_connect(&target), at(10));
    let promotion = drain_actions(&mut h.agent);
    let circuit = complete_promotion(&mut h.agent, &target, &promotion, at(11));
    let _ = drain_actions(&mut h.agent);
    let _ = drain_events(&mut h.agent);

    let late = NatConfig::default().upgrade_timeout_ms + 1_000;
    let dcutr = StreamId::new(STOP_STREAM + 92);
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: circuit,
            peer_id: target,
            stream_id: dcutr,
            protocol_id: DCUTR_PROTOCOL_ID.to_string(),
            initiated_locally: false,
        },
        false,
        at(late),
    );
    let actions = drain_actions(&mut h.agent);
    assert!(
        has_reset_for(&actions, dcutr),
        "a DCUtR stream past the upgrade deadline was not reset"
    );
}

/// Opens a promoted inbound circuit and returns it, ready for DCUtR.
fn upgrading_circuit(h: &mut Harness, stop: StreamId) -> minip2p_transport::ConnectionId {
    inbound_stop_stream(h, stop, 0);
    let target = h.target;
    h.stream_data(stop, stop_connect(&target), at(10));
    let promotion = drain_actions(&mut h.agent);
    let circuit = complete_promotion(&mut h.agent, &target, &promotion, at(11));
    let _ = drain_actions(&mut h.agent);
    let _ = drain_events(&mut h.agent);
    circuit
}

/// Delivers a source-opened DCUtR `StreamReady` on `circuit`.
fn source_dcutr_stream(
    h: &mut Harness,
    circuit: minip2p_transport::ConnectionId,
    stream: StreamId,
    t: u64,
) {
    let target = h.target;
    h.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: circuit,
            peer_id: target,
            stream_id: stream,
            protocol_id: DCUTR_PROTOCOL_ID.to_string(),
            initiated_locally: false,
        },
        false,
        at(t),
    );
}

/// Delivers `data` on a source-opened DCUtR stream.
fn source_dcutr_data(
    h: &mut Harness,
    circuit: minip2p_transport::ConnectionId,
    stream: StreamId,
    data: Vec<u8>,
    t: u64,
) {
    let target = h.target;
    h.agent.handle_event(
        &SwarmEvent::StreamData {
            conn_id: circuit,
            peer_id: target,
            stream_id: stream,
            data: Bytes::from(data),
        },
        false,
        at(t),
    );
}

/// A round whose budget ran out must not punch. An accepted stream can
/// deliver SYNC late with no tick in between, so the deadline is checked on
/// the input itself and not only when the source opens the stream. The
/// exchange budget here runs out while the overall upgrade deadline is still
/// live, so the round fails and the upgrade carries on.
#[test]
fn inbound_dcutr_responder_sync_after_the_exchange_deadline_does_not_punch() {
    let mut h = inbound_harness(NatConfig::default());
    let circuit = upgrading_circuit(&mut h, StreamId::new(STOP_STREAM));

    let dcutr = StreamId::new(STOP_STREAM + 93);
    source_dcutr_stream(&mut h, circuit, dcutr, 20);
    let remote = maddr(REMOTE_OBSERVED_ADDR);
    source_dcutr_data(
        &mut h,
        circuit,
        dcutr,
        dcutr_connect_reply(core::slice::from_ref(&remote)),
        25,
    );
    assert!(
        !sent_data_on(&drain_actions(&mut h.agent), dcutr).is_empty(),
        "the responder sent no CONNECT reply"
    );

    let late = 20 + NatConfig::default().dcutr_exchange_timeout_ms + 1;
    source_dcutr_data(&mut h, circuit, dcutr, dcutr_sync(), late);
    assert!(
        blast_targets(drain_actions(&mut h.agent)).is_empty(),
        "SYNC past the exchange deadline opened a punch window"
    );
}

/// The punch window belongs to the upgrade, not to the round that opened it:
/// the source may land its dial from any round, so a second round it starts
/// while the window is open must not cut the remaining UDP blasts short.
#[test]
fn inbound_dcutr_a_round_opened_mid_punch_keeps_the_window_blasting() {
    let mut h = inbound_harness(NatConfig::default());
    let circuit = upgrading_circuit(&mut h, StreamId::new(STOP_STREAM));

    let dcutr = StreamId::new(STOP_STREAM + 94);
    source_dcutr_stream(&mut h, circuit, dcutr, 20);
    let remote = maddr(REMOTE_OBSERVED_ADDR);
    source_dcutr_data(
        &mut h,
        circuit,
        dcutr,
        dcutr_connect_reply(core::slice::from_ref(&remote)),
        25,
    );
    let _ = drain_actions(&mut h.agent);
    source_dcutr_data(&mut h, circuit, dcutr, dcutr_sync(), 30);
    assert_eq!(
        blast_targets(drain_actions(&mut h.agent)),
        vec![remote.clone()],
        "SYNC did not open a punch window"
    );

    source_dcutr_stream(&mut h, circuit, StreamId::new(STOP_STREAM + 95), 40);
    let _ = drain_actions(&mut h.agent);

    let next_blast = 30 + NatConfig::default().blast_interval_ms;
    h.agent.handle_tick(at(next_blast));
    assert_eq!(
        blast_targets(drain_actions(&mut h.agent)),
        vec![remote],
        "the new round cut the open punch window's blasts short"
    );
}
