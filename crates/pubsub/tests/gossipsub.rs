//! Scripted no-I/O tests for the long-lived gossipsub router.

use minip2p_core::PeerId;
use minip2p_core::platform::{Deadline, Now};
use minip2p_identity::{Ed25519Keypair, Keypair};
use minip2p_pubsub::{
    ControlGraft, ControlIHave, ControlIWant, ControlMessage, ControlPrune, FrameDecode,
    GossipsubAction, GossipsubAgent, GossipsubConfig, GossipsubEvent, MESHSUB_PROTOCOL_ID_V10,
    MESHSUB_PROTOCOL_ID_V11, RawMessage, Rpc, SubOpts, decode_frame, encode_frame,
};
use minip2p_swarm::ConnectionCloseReason;
use minip2p_swarm::SwarmEvent;
use minip2p_transport::{Bytes, ConnectionId, StreamId};

fn keypair(seed: u8) -> Keypair {
    Keypair::from(Ed25519Keypair::from_secret_key_bytes([seed; 32]))
}

fn peer(seed: u8) -> PeerId {
    keypair(seed).peer_id()
}

fn agent_with(config: GossipsubConfig) -> GossipsubAgent {
    GossipsubAgent::new(keypair(1), config, 100, 7).expect("valid gossipsub config")
}

fn agent() -> GossipsubAgent {
    agent_with(GossipsubConfig::default())
}

/// Every queued action except acknowledgements, which each inbound frame
/// produces; `acks_of` checks those.
fn drain_actions(agent: &mut GossipsubAgent) -> Vec<GossipsubAction> {
    let mut actions = Vec::new();
    while let Some(action) = agent.poll_action() {
        if !matches!(action, GossipsubAction::AckStream { .. }) {
            actions.push(action);
        }
    }
    actions
}

/// Drains the queue, returning the bytes acknowledged per stream, in order.
fn acks_of(agent: &mut GossipsubAgent) -> Vec<(StreamId, usize)> {
    let mut acks = Vec::new();
    while let Some(action) = agent.poll_action() {
        if let GossipsubAction::AckStream {
            stream_id, bytes, ..
        } = action
        {
            acks.push((stream_id, bytes));
        }
    }
    acks
}

#[test]
fn inbound_bytes_are_acknowledged_once_their_frame_is_decoded() {
    let mut agent = agent();
    let remote = peer(2);
    let stream = StreamId::new(5);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    inbound_open(&mut agent, &remote, stream, 0);
    drain_actions(&mut agent);
    let frame = encode_frame(
        &Rpc {
            subscriptions: vec![SubOpts {
                subscribe: Some(true),
                topic_id: Some("room".to_string()),
            }],
            ..Rpc::default()
        }
        .encode(),
    );
    let data = |bytes: &[u8]| SwarmEvent::StreamData {
        peer_id: remote,
        conn_id: ConnectionId::new(1),
        stream_id: stream,
        data: Bytes::copy_from_slice(bytes),
    };

    let (head, tail) = frame.split_at(1);
    assert!(agent.handle_event(&data(head), 0));
    assert_eq!(acks_of(&mut agent), []);
    assert!(agent.handle_event(&data(tail), 0));
    assert_eq!(acks_of(&mut agent), [(stream, frame.len())]);

    assert!(agent.handle_event(&data(head), 0));
    assert!(agent.handle_event(
        &SwarmEvent::StreamClosed {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            stream_id: stream,
        },
        0,
    ));
    assert_eq!(acks_of(&mut agent), [(stream, head.len())]);
}

fn drain_events(agent: &mut GossipsubAgent) -> Vec<GossipsubEvent> {
    let mut events = Vec::new();
    while let Some(event) = agent.poll_event() {
        events.push(event);
    }
    events
}

fn connect(agent: &mut GossipsubAgent, peer: &PeerId, protocols: &[&str], now_ms: u64) {
    agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            peer_id: *peer,
            conn_id: ConnectionId::new(1),
            outbound: true,
        },
        now_ms,
    );
    agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: *peer,
            conn_id: ConnectionId::new(1),
            protocols: protocols.iter().map(|id| (*id).to_string()).collect(),
        },
        now_ms,
    );
}

fn make_ready(
    agent: &mut GossipsubAgent,
    peer: &PeerId,
    stream_id: StreamId,
    negotiated: &str,
    now_ms: u64,
) -> Vec<GossipsubAction> {
    let actions = drain_actions(agent);
    let (token, protocol_id) = actions
        .iter()
        .find_map(|action| match action {
            GossipsubAction::OpenStream {
                token, protocol_id, ..
            } => Some((*token, protocol_id.clone())),
            _ => None,
        })
        .expect("outbound open");
    assert!(protocol_id == MESHSUB_PROTOCOL_ID_V10 || protocol_id == MESHSUB_PROTOCOL_ID_V11);
    agent.stream_open_result(peer, token, Ok(stream_id), now_ms);
    assert!(agent.handle_event(
        &SwarmEvent::StreamReady {
            peer_id: *peer,
            conn_id: ConnectionId::new(1),
            stream_id,
            protocol_id: negotiated.to_string(),
            initiated_locally: true,
        },
        now_ms,
    ));
    drain_actions(agent)
}

fn inbound_open(agent: &mut GossipsubAgent, peer: &PeerId, stream_id: StreamId, now_ms: u64) {
    inbound_open_on(agent, peer, ConnectionId::new(1), stream_id, now_ms);
}

/// [`inbound_open`] on a specific connection, e.g. a replacement's `new`.
fn inbound_open_on(
    agent: &mut GossipsubAgent,
    peer: &PeerId,
    conn_id: ConnectionId,
    stream_id: StreamId,
    now_ms: u64,
) {
    assert!(agent.handle_event(
        &SwarmEvent::StreamReady {
            peer_id: *peer,
            conn_id,
            stream_id,
            protocol_id: MESHSUB_PROTOCOL_ID_V11.to_string(),
            initiated_locally: false,
        },
        now_ms,
    ));
}

fn inbound_rpc(
    agent: &mut GossipsubAgent,
    peer: &PeerId,
    stream_id: StreamId,
    rpc: Rpc,
    now_ms: u64,
) {
    inbound_rpc_on(agent, peer, ConnectionId::new(1), stream_id, rpc, now_ms);
}

fn inbound_rpc_on(
    agent: &mut GossipsubAgent,
    peer: &PeerId,
    conn_id: ConnectionId,
    stream_id: StreamId,
    rpc: Rpc,
    now_ms: u64,
) {
    assert!(agent.handle_event(
        &SwarmEvent::StreamData {
            peer_id: *peer,
            conn_id,
            stream_id,
            data: Bytes::from(encode_frame(&rpc.encode())),
        },
        now_ms,
    ));
}

fn remote_subscribe(
    agent: &mut GossipsubAgent,
    peer: &PeerId,
    stream_id: StreamId,
    topic: &str,
    now_ms: u64,
) {
    remote_subscribe_on(agent, peer, ConnectionId::new(1), stream_id, topic, now_ms);
}

fn remote_subscribe_on(
    agent: &mut GossipsubAgent,
    peer: &PeerId,
    conn_id: ConnectionId,
    stream_id: StreamId,
    topic: &str,
    now_ms: u64,
) {
    inbound_rpc_on(
        agent,
        peer,
        conn_id,
        stream_id,
        Rpc {
            subscriptions: vec![SubOpts {
                subscribe: Some(true),
                topic_id: Some(topic.to_string()),
            }],
            publish: Vec::new(),
            control: None,
        },
        now_ms,
    );
}

fn sent(
    actions: &[GossipsubAction],
) -> Option<(Vec<u8>, minip2p_pubsub::GossipsubToken, StreamId)> {
    actions.iter().find_map(|action| match action {
        GossipsubAction::SendStream {
            data,
            token,
            stream_id,
            ..
        } => Some((data.to_vec(), *token, *stream_id)),
        _ => None,
    })
}

fn open_for(
    actions: &[GossipsubAction],
    expected_peer: &PeerId,
) -> Option<minip2p_pubsub::GossipsubToken> {
    actions.iter().find_map(|action| match action {
        GossipsubAction::OpenStream { token, peer, .. } if peer == expected_peer => Some(*token),
        _ => None,
    })
}

fn ack_peer(agent: &mut GossipsubAgent, peer: &PeerId, actions: &[GossipsubAction], now_ms: u64) {
    let (token, stream_id) = actions
        .iter()
        .find_map(|action| match action {
            GossipsubAction::SendStream {
                token,
                peer: sent_peer,
                stream_id,
                ..
            } if sent_peer == peer => Some((*token, *stream_id)),
            _ => None,
        })
        .expect("send action for peer");
    agent.send_result(peer, stream_id, token, Ok(()), now_ms);
}

fn ack(agent: &mut GossipsubAgent, peer: &PeerId, actions: &[GossipsubAction], now_ms: u64) {
    let (_, token, stream_id) = sent(actions).expect("send action");
    agent.send_result(peer, stream_id, token, Ok(()), now_ms);
}

fn decode_rpc(frame: &[u8]) -> Rpc {
    let (payload, consumed) = match decode_frame(frame) {
        FrameDecode::Complete { payload, consumed } => Ok((payload, consumed)),
        other => Err(other),
    }
    .expect("complete frame expected");
    assert_eq!(consumed, frame.len());
    Rpc::decode(payload).expect("valid emitted RPC")
}

#[test]
fn build_time_subscribe_does_not_arm_heartbeat() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    assert_eq!(agent.next_deadline(Now::from_millis(50_000)), None);

    let remote = peer(2);
    connect(
        &mut agent,
        &remote,
        &[MESHSUB_PROTOCOL_ID_V11, MESHSUB_PROTOCOL_ID_V10],
        50_000,
    );
    assert_eq!(
        agent.next_deadline(Now::from_millis(50_000)),
        Some(Deadline::from_millis(51_000))
    );
    assert!(Deadline::from_millis(51_000).is_expired_at(Now::from_millis(51_000)));
    assert_eq!(
        agent.next_deadline(Now::from_millis(60_000)),
        Some(Deadline::from_millis(51_000))
    );
    assert!(agent.mesh_peers("room").is_empty());
}

#[test]
fn prefers_v11_but_encodes_for_the_actually_negotiated_version() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(
        &mut agent,
        &remote,
        &[MESHSUB_PROTOCOL_ID_V10, MESHSUB_PROTOCOL_ID_V11],
        1,
    );
    let open = drain_actions(&mut agent);
    assert!(open.iter().any(|action| matches!(
        action,
        GossipsubAction::OpenStream { protocol_id, .. } if protocol_id == MESHSUB_PROTOCOL_ID_V11
    )));
    let token = open
        .iter()
        .find_map(|action| match action {
            GossipsubAction::OpenStream { token, .. } => Some(*token),
            _ => None,
        })
        .unwrap();
    let stream = StreamId::new(4);
    agent.stream_open_result(&remote, token, Ok(stream), 1);
    agent.handle_event(
        &SwarmEvent::StreamReady {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            stream_id: stream,
            protocol_id: MESHSUB_PROTOCOL_ID_V10.to_string(),
            initiated_locally: true,
        },
        1,
    );
    let subscription = drain_actions(&mut agent);
    ack(&mut agent, &remote, &subscription, 1);
    drain_actions(&mut agent);

    inbound_open(&mut agent, &remote, StreamId::new(5), 2);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 2);
    drain_events(&mut agent);
    agent.handle_tick(1_001);
    let graft = drain_actions(&mut agent);
    ack(&mut agent, &remote, &graft, 1_001);
    drain_actions(&mut agent);
    agent.unsubscribe("room", 1_002);
    let unsubscribe = drain_actions(&mut agent);
    ack(&mut agent, &remote, &unsubscribe, 1_002);
    let prune = drain_actions(&mut agent);
    let rpc = decode_rpc(&sent(&prune).unwrap().0);
    assert_eq!(rpc.control.unwrap().prune[0].backoff, None);
}

#[test]
fn join_promotes_known_peer_and_sender_stays_long_lived() {
    let mut agent = agent();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    assert!(
        make_ready(
            &mut agent,
            &remote,
            StreamId::new(4),
            MESHSUB_PROTOCOL_ID_V11,
            0
        )
        .is_empty()
    );
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 0);
    drain_events(&mut agent);

    agent.subscribe("room", 1).unwrap();
    assert_eq!(agent.mesh_peers("room"), vec![remote]);
    let subscription = drain_actions(&mut agent);
    let rpc = decode_rpc(&sent(&subscription).unwrap().0);
    assert_eq!(rpc.subscriptions[0].subscribe, Some(true));
    assert!(
        !subscription
            .iter()
            .any(|action| matches!(action, GossipsubAction::CloseStreamWrite { .. }))
    );
    ack(&mut agent, &remote, &subscription, 1);
    let graft = drain_actions(&mut agent);
    assert_eq!(
        decode_rpc(&sent(&graft).unwrap().0).control.unwrap().graft[0]
            .topic_id
            .as_deref(),
        Some("room")
    );
    assert!(
        !graft
            .iter()
            .any(|action| matches!(action, GossipsubAction::OpenStream { .. }))
    );

    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            subscriptions: vec![SubOpts {
                subscribe: Some(false),
                topic_id: Some("room".to_string()),
            }],
            ..Rpc::default()
        },
        2,
    );
    assert!(
        agent.mesh_peers("room").is_empty(),
        "remote unsubscribe immediately removes its mesh membership"
    );
}

#[test]
fn a_full_send_holds_its_tail_until_writable_and_blocks_later_frames() {
    let mut agent = agent();
    let remote = peer(2);
    let stream = StreamId::new(4);
    let writable = SwarmEvent::StreamWritable {
        peer_id: remote,
        conn_id: ConnectionId::new(1),
        stream_id: stream,
    };
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    make_ready(&mut agent, &remote, stream, MESHSUB_PROTOCOL_ID_V11, 0);
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 0);
    drain_events(&mut agent);

    agent.subscribe("room", 1).unwrap();
    let (frame, token, _) = sent(&drain_actions(&mut agent)).expect("subscription frame");
    let tail = Bytes::from(frame.get(3..).expect("frame tail").to_vec());
    agent.send_full(&remote, stream, token, tail.clone());
    agent.handle_tick(1);
    assert!(sent(&drain_actions(&mut agent)).is_none());

    assert!(agent.handle_event(&writable, 2));
    let (resent, retry, resent_on) = sent(&drain_actions(&mut agent)).expect("tail resent");
    assert_eq!((resent.as_slice(), resent_on), (tail.as_ref(), stream));
    assert_ne!(retry, token);
    agent.send_result(&remote, stream, token, Ok(()), 2);
    assert!(sent(&drain_actions(&mut agent)).is_none());
    assert!(agent.handle_event(&writable, 2));
    assert!(sent(&drain_actions(&mut agent)).is_none());

    agent.send_result(&remote, stream, retry, Ok(()), 2);
    let graft = drain_actions(&mut agent);
    assert_eq!(
        decode_rpc(&sent(&graft).expect("graft").0)
            .control
            .unwrap()
            .graft[0]
            .topic_id
            .as_deref(),
        Some("room")
    );
}

#[test]
fn unknown_graft_is_ignored_without_amplification() {
    let mut agent = agent();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    assert!(
        make_ready(
            &mut agent,
            &remote,
            StreamId::new(4),
            MESHSUB_PROTOCOL_ID_V11,
            0,
        )
        .is_empty()
    );
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            control: Some(ControlMessage {
                graft: vec![ControlGraft {
                    topic_id: Some("unknown".to_string()),
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        1,
    );
    assert!(agent.mesh_peers("unknown").is_empty());
    assert!(drain_actions(&mut agent).is_empty());
}

#[test]
fn unannounced_or_excess_graft_is_pruned_immediately() {
    let config = GossipsubConfig {
        d: 1,
        d_low: 1,
        d_high: 1,
        ..GossipsubConfig::default()
    };
    let mut agent = agent_with(config);
    agent.subscribe("room", 0).unwrap();

    let first = peer(2);
    connect(&mut agent, &first, &[MESHSUB_PROTOCOL_ID_V11], 1);
    let subscription = make_ready(
        &mut agent,
        &first,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        1,
    );
    ack(&mut agent, &first, &subscription, 1);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &first, StreamId::new(5), 1);
    remote_subscribe(&mut agent, &first, StreamId::new(5), "room", 1);
    drain_events(&mut agent);
    inbound_rpc(
        &mut agent,
        &first,
        StreamId::new(5),
        Rpc {
            control: Some(ControlMessage {
                graft: vec![ControlGraft {
                    topic_id: Some("room".to_string()),
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        2,
    );
    assert_eq!(agent.mesh_peers("room"), vec![first]);

    let excess = peer(3);
    connect(&mut agent, &excess, &[MESHSUB_PROTOCOL_ID_V11], 3);
    let subscription = make_ready(
        &mut agent,
        &excess,
        StreamId::new(6),
        MESHSUB_PROTOCOL_ID_V11,
        3,
    );
    ack(&mut agent, &excess, &subscription, 3);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &excess, StreamId::new(7), 3);
    remote_subscribe(&mut agent, &excess, StreamId::new(7), "room", 3);
    drain_events(&mut agent);
    inbound_rpc(
        &mut agent,
        &excess,
        StreamId::new(7),
        Rpc {
            control: Some(ControlMessage {
                graft: vec![ControlGraft {
                    topic_id: Some("room".to_string()),
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        4,
    );
    assert_eq!(agent.mesh_peers("room"), vec![first]);
    let prune = drain_actions(&mut agent);
    let control = decode_rpc(&sent(&prune).unwrap().0).control.unwrap();
    assert_eq!(control.prune.len(), 1);

    let unannounced = peer(4);
    connect(&mut agent, &unannounced, &[MESHSUB_PROTOCOL_ID_V11], 5);
    let subscription = make_ready(
        &mut agent,
        &unannounced,
        StreamId::new(8),
        MESHSUB_PROTOCOL_ID_V11,
        5,
    );
    ack(&mut agent, &unannounced, &subscription, 5);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &unannounced, StreamId::new(9), 5);
    inbound_rpc(
        &mut agent,
        &unannounced,
        StreamId::new(9),
        Rpc {
            control: Some(ControlMessage {
                graft: vec![ControlGraft {
                    topic_id: Some("room".to_string()),
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        6,
    );
    let prune = drain_actions(&mut agent);
    assert_eq!(
        decode_rpc(&sent(&prune).unwrap().0)
            .control
            .unwrap()
            .prune
            .len(),
        1
    );
}

#[test]
fn new_remote_subscriptions_graft_and_relay_before_heartbeat() {
    let mut agent = agent_with(GossipsubConfig {
        d: 2,
        d_low: 2,
        d_high: 4,
        heartbeat_interval_ms: 100_000,
        ..GossipsubConfig::default()
    });
    agent.subscribe("room", 0).unwrap();
    let first = peer(2);
    let second = peer(3);
    for (remote, outbound, inbound) in [
        (&first, StreamId::new(4), StreamId::new(5)),
        (&second, StreamId::new(6), StreamId::new(7)),
    ] {
        connect(&mut agent, remote, &[MESHSUB_PROTOCOL_ID_V11], 1);
        let subscription = make_ready(&mut agent, remote, outbound, MESHSUB_PROTOCOL_ID_V11, 1);
        ack(&mut agent, remote, &subscription, 1);
        drain_actions(&mut agent);
        inbound_open(&mut agent, remote, inbound, 1);
        remote_subscribe(&mut agent, remote, inbound, "room", 1);

        assert!(agent.mesh_peers("room").contains(remote));
        let graft = drain_actions(&mut agent);
        let control = decode_rpc(&sent(&graft).expect("eager GRAFT").0)
            .control
            .expect("control frame");
        assert_eq!(control.graft[0].topic_id.as_deref(), Some("room"));
        ack(&mut agent, remote, &graft, 1);
        drain_actions(&mut agent);
    }
    drain_events(&mut agent);

    inbound_rpc(
        &mut agent,
        &first,
        StreamId::new(5),
        Rpc {
            publish: vec![
                RawMessage::build_signed(&keypair(2), "room", b"before heartbeat".to_vec(), 1)
                    .expect("ed25519 signs"),
            ],
            ..Rpc::default()
        },
        2,
    );
    let relay = drain_actions(&mut agent);
    let (relay_peer, frame) = relay
        .iter()
        .find_map(|action| match action {
            GossipsubAction::SendStream { peer, data, .. } => Some((peer, data)),
            _ => None,
        })
        .expect("relay before first heartbeat");
    assert_eq!(relay_peer, &second);
    assert_eq!(
        decode_rpc(frame).publish[0].data.as_deref(),
        Some(&b"before heartbeat"[..])
    );
}

#[test]
fn prune_in_subscription_rpc_blocks_opportunistic_graft() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 1);
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        1,
    );
    ack(&mut agent, &remote, &subscription, 1);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(5), 1);

    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            subscriptions: vec![SubOpts {
                subscribe: Some(true),
                topic_id: Some("room".to_string()),
            }],
            control: Some(ControlMessage {
                prune: vec![ControlPrune {
                    topic_id: Some("room".to_string()),
                    peers: Vec::new(),
                    backoff: Some(120),
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        2,
    );

    assert!(agent.mesh_peers("room").is_empty());
    assert!(drain_actions(&mut agent).is_empty());
    agent.handle_tick(1_002);
    assert!(agent.mesh_peers("room").is_empty());
}

#[test]
fn heartbeat_repairs_mesh_and_received_prune_blocks_regraft() {
    let config = GossipsubConfig {
        d: 1,
        d_low: 1,
        d_high: 2,
        ..GossipsubConfig::default()
    };
    let mut agent = agent_with(config);
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 10);
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        10,
    );
    ack(&mut agent, &remote, &subscription, 10);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(5), 10);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 10);
    drain_events(&mut agent);

    agent.handle_tick(1_010);
    assert_eq!(agent.mesh_peers("room"), vec![remote]);
    let graft = drain_actions(&mut agent);
    ack(&mut agent, &remote, &graft, 1_010);
    drain_actions(&mut agent);

    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            control: Some(ControlMessage {
                prune: vec![ControlPrune {
                    topic_id: Some("room".to_string()),
                    backoff: Some(120),
                    peers: Vec::new(),
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        1_011,
    );
    assert!(agent.mesh_peers("room").is_empty());
    agent.handle_tick(2_010);
    assert!(agent.mesh_peers("room").is_empty());
}

#[test]
fn ihave_deduplicates_and_obeys_per_heartbeat_budgets() {
    let config = GossipsubConfig {
        max_ihave_messages_per_heartbeat: 1,
        max_iwant_ids_per_heartbeat: 2,
        ..GossipsubConfig::default()
    };
    let mut agent = agent_with(config);
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        0,
    );
    ack(&mut agent, &remote, &subscription, 0);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    let ihave = |ids: Vec<Vec<u8>>| Rpc {
        control: Some(ControlMessage {
            ihave: vec![ControlIHave {
                topic_id: Some("room".to_string()),
                message_ids: ids,
            }],
            ..ControlMessage::default()
        }),
        ..Rpc::default()
    };
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            control: Some(ControlMessage {
                ihave: vec![ControlIHave {
                    topic_id: Some("other".to_string()),
                    message_ids: vec![vec![0]],
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        1,
    );
    assert!(drain_actions(&mut agent).is_empty());
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        ihave(vec![vec![1], vec![1], vec![2], vec![3]]),
        1,
    );
    let want = drain_actions(&mut agent);
    let ids = &decode_rpc(&sent(&want).unwrap().0).control.unwrap().iwant[0].message_ids;
    assert_eq!(ids, &vec![vec![1], vec![2]]);
    ack(&mut agent, &remote, &want, 1);
    drain_actions(&mut agent);

    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        ihave(vec![vec![4]]),
        2,
    );
    assert!(drain_actions(&mut agent).is_empty());
}

#[test]
fn iwant_serves_cached_message_bytes() {
    let mut agent = agent();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    assert!(
        make_ready(
            &mut agent,
            &remote,
            StreamId::new(4),
            MESHSUB_PROTOCOL_ID_V11,
            0,
        )
        .is_empty()
    );
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    agent.publish("room", b"cached".to_vec(), 1).unwrap();
    assert!(drain_actions(&mut agent).is_empty(), "no topic peers");

    let mut id = agent.local_peer_id().to_bytes();
    id.extend_from_slice(&100u64.to_be_bytes());
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            control: Some(ControlMessage {
                iwant: vec![ControlIWant {
                    message_ids: vec![id],
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        2,
    );
    let served = drain_actions(&mut agent);
    let rpc = decode_rpc(&sent(&served).unwrap().0);
    assert_eq!(rpc.publish.len(), 1);
    assert_eq!(rpc.publish[0].data.as_deref(), Some(&b"cached"[..]));
}

#[test]
fn two_publishes_share_stream_and_failed_second_send_retries_in_order() {
    let mut agent = agent();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        0,
    );
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 0);
    drain_events(&mut agent);

    agent.publish("room", b"one".to_vec(), 1).unwrap();
    agent.publish("room", b"two".to_vec(), 1).unwrap();
    let first = drain_actions(&mut agent);
    assert_eq!(
        decode_rpc(&sent(&first).unwrap().0).publish[0]
            .data
            .as_deref(),
        Some(&b"one"[..])
    );
    assert!(
        !first
            .iter()
            .any(|action| matches!(action, GossipsubAction::OpenStream { .. }))
    );
    ack(&mut agent, &remote, &first, 2);
    let second = drain_actions(&mut agent);
    let (_, second_token, stream_id) = sent(&second).unwrap();
    assert_eq!(
        decode_rpc(&sent(&second).unwrap().0).publish[0]
            .data
            .as_deref(),
        Some(&b"two"[..])
    );
    agent.send_result(
        &remote,
        stream_id,
        second_token,
        Err("blocked".to_string()),
        2,
    );
    let reset = drain_actions(&mut agent);
    assert_eq!(
        reset
            .iter()
            .filter(|action| matches!(action, GossipsubAction::ResetStream { .. }))
            .count(),
        1
    );
    agent.send_result(&remote, stream_id, second_token, Ok(()), 3);
    assert!(drain_actions(&mut agent).is_empty(), "late result is stale");

    agent.handle_tick(1_000);
    let retry = make_ready(
        &mut agent,
        &remote,
        StreamId::new(8),
        MESHSUB_PROTOCOL_ID_V11,
        1_000,
    );
    assert_eq!(
        decode_rpc(&sent(&retry).unwrap().0).publish[0]
            .data
            .as_deref(),
        Some(&b"two"[..])
    );
}

/// A failed send's stream can close only after its replacement is ready
/// (delayed forwarding, or a reset that itself failed). That stale close must
/// not touch the replacement's state.
#[test]
fn stale_close_of_a_failed_stream_keeps_the_ready_replacement_sending() {
    let mut agent = agent();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        0,
    );
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 0);
    drain_events(&mut agent);

    agent.publish("room", b"one".to_vec(), 1).unwrap();
    let (_, token, stream_id) = sent(&drain_actions(&mut agent)).unwrap();
    agent.send_result(&remote, stream_id, token, Err("broken".to_string()), 1);
    drain_actions(&mut agent);
    agent.handle_tick(1_000);
    let retry = make_ready(
        &mut agent,
        &remote,
        StreamId::new(8),
        MESHSUB_PROTOCOL_ID_V11,
        1_000,
    );

    assert!(agent.handle_event(
        &SwarmEvent::StreamClosed {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            stream_id: StreamId::new(4),
        },
        1_000,
    ));
    ack(&mut agent, &remote, &retry, 1_000);
    drain_actions(&mut agent);
    agent.publish("room", b"two".to_vec(), 1_001).unwrap();
    let next = drain_actions(&mut agent);
    let (frame, _, stream_id) = sent(&next).expect("replacement stream keeps sending");
    assert_eq!(stream_id, StreamId::new(8));
    assert_eq!(
        decode_rpc(&frame).publish[0].data.as_deref(),
        Some(&b"two"[..])
    );
}

#[test]
fn stream_reopen_resyncs_an_acked_unsubscribe() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 10);
    let subscribed = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        10,
    );
    ack(&mut agent, &remote, &subscribed, 10);
    drain_actions(&mut agent);
    agent.unsubscribe("room", 11);
    let unsubscribed = drain_actions(&mut agent);
    ack(&mut agent, &remote, &unsubscribed, 11);
    drain_actions(&mut agent);
    agent.handle_event(
        &SwarmEvent::StreamClosed {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            stream_id: StreamId::new(4),
        },
        12,
    );
    agent.handle_tick(1_010);
    let resync = make_ready(
        &mut agent,
        &remote,
        StreamId::new(8),
        MESHSUB_PROTOCOL_ID_V11,
        1_010,
    );
    let rpc = decode_rpc(&sent(&resync).unwrap().0);
    assert_eq!(rpc.subscriptions.len(), 1);
    assert_eq!(rpc.subscriptions[0].subscribe, Some(false));
    assert_eq!(rpc.subscriptions[0].topic_id.as_deref(), Some("room"));
}

#[test]
fn write_stop_resets_the_outbound_stream_and_is_claimed_on_inbound() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let outbound = StreamId::new(4);
    let subscribed = make_ready(&mut agent, &remote, outbound, MESHSUB_PROTOCOL_ID_V11, 0);
    ack(&mut agent, &remote, &subscribed, 0);
    drain_actions(&mut agent);
    let inbound = StreamId::new(5);
    inbound_open(&mut agent, &remote, inbound, 0);
    drain_actions(&mut agent);

    let stopped = |stream_id| SwarmEvent::StreamWriteStopped {
        peer_id: remote,
        conn_id: ConnectionId::new(1),
        stream_id,
        error_code: 0,
    };
    assert!(agent.handle_event(&stopped(inbound), 1));
    assert!(drain_actions(&mut agent).is_empty());

    assert!(agent.handle_event(&stopped(outbound), 1));
    assert!(matches!(
        drain_actions(&mut agent).as_slice(),
        [GossipsubAction::ResetStream { peer, stream_id }] if *peer == remote && *stream_id == outbound
    ));
}

#[test]
fn disconnect_preserves_backoff_and_replacement_reannounces_subscriptions() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        0,
    );
    ack(&mut agent, &remote, &subscription, 0);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 1);
    drain_events(&mut agent);
    let graft = drain_actions(&mut agent);
    ack(&mut agent, &remote, &graft, 1);
    drain_actions(&mut agent);

    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            control: Some(ControlMessage {
                prune: vec![ControlPrune {
                    topic_id: Some("room".to_string()),
                    peers: Vec::new(),
                    backoff: Some(120),
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        2,
    );
    assert!(agent.mesh_peers("room").is_empty());

    agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            reason: ConnectionCloseReason::Local,
        },
        3,
    );
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 4);
    let reconnected = make_ready(
        &mut agent,
        &remote,
        StreamId::new(8),
        MESHSUB_PROTOCOL_ID_V11,
        4,
    );
    let rpc = decode_rpc(
        &sent(&reconnected)
            .expect("reconnect subscription snapshot")
            .0,
    );
    assert_eq!(rpc.subscriptions.len(), 1);
    assert_eq!(rpc.subscriptions[0].subscribe, Some(true));
    assert_eq!(rpc.subscriptions[0].topic_id.as_deref(), Some("room"));
    ack(&mut agent, &remote, &reconnected, 4);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(9), 4);
    remote_subscribe(&mut agent, &remote, StreamId::new(9), "room", 5);
    assert!(
        agent.mesh_peers("room").is_empty(),
        "disconnect must not erase the peer's topic backoff"
    );
    assert!(drain_actions(&mut agent).is_empty());

    agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: remote,
            old: ConnectionId::new(1),
            new: ConnectionId::new(2),
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        6,
    );
    agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: remote,
            conn_id: ConnectionId::new(2),
            protocols: vec![MESHSUB_PROTOCOL_ID_V11.to_string()],
        },
        6,
    );
    let replaced = make_ready(
        &mut agent,
        &remote,
        StreamId::new(12),
        MESHSUB_PROTOCOL_ID_V11,
        6,
    );
    let rpc = decode_rpc(
        &sent(&replaced)
            .expect("replacement subscription snapshot")
            .0,
    );
    assert_eq!(rpc.subscriptions.len(), 1);
    assert_eq!(rpc.subscriptions[0].subscribe, Some(true));
    assert_eq!(rpc.subscriptions[0].topic_id.as_deref(), Some("room"));
    ack(&mut agent, &remote, &replaced, 6);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(13), 6);
    remote_subscribe(&mut agent, &remote, StreamId::new(13), "room", 7);
    assert!(
        agent.mesh_peers("room").is_empty(),
        "replacement must rebuild peer state without erasing backoff"
    );
    assert!(drain_actions(&mut agent).is_empty());
}

#[test]
fn queued_prune_reencodes_for_v10_after_stream_reopen() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(
        &mut agent,
        &remote,
        &[MESHSUB_PROTOCOL_ID_V11, MESHSUB_PROTOCOL_ID_V10],
        0,
    );
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        0,
    );
    ack(&mut agent, &remote, &subscription, 0);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 1);
    drain_events(&mut agent);
    let graft = drain_actions(&mut agent);
    ack(&mut agent, &remote, &graft, 1);
    drain_actions(&mut agent);

    agent.unsubscribe("room", 2);
    let unsubscribe = drain_actions(&mut agent);
    ack(&mut agent, &remote, &unsubscribe, 2);
    let v11_prune = drain_actions(&mut agent);
    assert_eq!(
        decode_rpc(&sent(&v11_prune).expect("v1.1 PRUNE in flight").0)
            .control
            .expect("control frame")
            .prune[0]
            .backoff,
        Some(10)
    );

    agent.handle_event(
        &SwarmEvent::StreamClosed {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            stream_id: StreamId::new(4),
        },
        3,
    );
    agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            protocols: vec![MESHSUB_PROTOCOL_ID_V10.to_string()],
        },
        4,
    );
    let opening = drain_actions(&mut agent);
    let token = opening
        .iter()
        .find_map(|action| match action {
            GossipsubAction::OpenStream {
                token, protocol_id, ..
            } if protocol_id == MESHSUB_PROTOCOL_ID_V10 => Some(*token),
            _ => None,
        })
        .expect("reopen requests meshsub 1.0");
    let stream = StreamId::new(8);
    agent.stream_open_result(&remote, token, Ok(stream), 4);
    agent.handle_event(
        &SwarmEvent::StreamReady {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            stream_id: stream,
            protocol_id: MESHSUB_PROTOCOL_ID_V10.to_string(),
            initiated_locally: true,
        },
        4,
    );
    let resync = drain_actions(&mut agent);
    let rpc = decode_rpc(&sent(&resync).expect("unsubscribe resync").0);
    assert_eq!(rpc.subscriptions.len(), 1);
    assert_eq!(rpc.subscriptions[0].subscribe, Some(false));
    ack(&mut agent, &remote, &resync, 4);

    let v10_prune = drain_actions(&mut agent);
    let prune = &decode_rpc(&sent(&v10_prune).expect("re-encoded PRUNE").0)
        .control
        .expect("control frame")
        .prune[0];
    assert_eq!(prune.topic_id.as_deref(), Some("room"));
    assert_eq!(prune.backoff, None);
}

#[test]
fn valid_message_delivers_once_and_invalid_signature_never_delivers() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        0,
    );
    ack(&mut agent, &remote, &subscription, 0);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    let signer = keypair(9);
    let valid =
        RawMessage::build_signed(&signer, "room", b"hello".to_vec(), 1).expect("ed25519 signs");
    let mut replay_with_bad_signature = valid.clone();
    replay_with_bad_signature.signature.as_mut().unwrap()[0] ^= 1;
    replay_with_bad_signature.raw = Vec::new();
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            publish: vec![valid, replay_with_bad_signature],
            ..Rpc::default()
        },
        1,
    );
    let events = drain_events(&mut agent);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, GossipsubEvent::Message { .. }))
            .count(),
        1
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, GossipsubEvent::ProtocolViolation { .. })),
        "a known replay is discarded before signature verification"
    );

    let mut invalid =
        RawMessage::build_signed(&signer, "room", b"bad".to_vec(), 2).expect("ed25519 signs");
    invalid.signature.as_mut().unwrap()[0] ^= 1;
    invalid.raw = Vec::new();
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            publish: vec![invalid],
            ..Rpc::default()
        },
        2,
    );
    let events = drain_events(&mut agent);
    assert!(
        events
            .iter()
            .any(|event| matches!(event, GossipsubEvent::ProtocolViolation { .. }))
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, GossipsubEvent::Message { .. }))
    );
}

/// A message claiming `victim` as `from`, validly signed by `signer` over
/// its StrictSign bytes, carrying `key` in the key field.
fn impersonating_message(
    victim: &PeerId,
    signer: &Keypair,
    key: Option<Vec<u8>>,
    seqno: u64,
) -> RawMessage {
    let mut message = RawMessage {
        from: Some(victim.to_bytes()),
        data: Some(b"impersonated".to_vec()),
        seqno: Some(seqno.to_be_bytes().to_vec()),
        topic_ids: vec!["room".to_string()],
        ..RawMessage::default()
    };
    let sign_bytes = [&b"libp2p-pubsub:"[..], &message.to_wire()].concat();
    message.signature = Some(signer.sign(&sign_bytes).expect("ed25519 signs"));
    message.key = key;
    message
}

#[test]
fn signature_by_a_key_other_than_from_is_never_delivered() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        0,
    );
    ack(&mut agent, &remote, &subscription, 0);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);

    let victim = keypair(9);
    let attacker = keypair(3);
    impersonating_message(
        &attacker.peer_id(),
        &attacker,
        Some(attacker.public_key().encode_protobuf()),
        1,
    )
    .verify(false, false)
    .expect("the attacker's signature is valid for its own peer id");

    let forgeries = [
        impersonating_message(
            &victim.peer_id(),
            &attacker,
            Some(attacker.public_key().encode_protobuf()),
            1,
        ),
        impersonating_message(
            &victim.peer_id(),
            &attacker,
            Some(victim.public_key().encode_protobuf()),
            2,
        ),
        impersonating_message(&victim.peer_id(), &attacker, None, 3),
    ];
    let count = forgeries.len();
    for (index, forged) in forgeries.into_iter().enumerate() {
        forged
            .verify(false, false)
            .expect_err("a signature by a key other than from's is rejected");
        inbound_rpc(
            &mut agent,
            &remote,
            StreamId::new(5),
            Rpc {
                publish: vec![forged],
                ..Rpc::default()
            },
            1 + index as u64,
        );
    }

    let events = drain_events(&mut agent);
    assert_eq!(
        events
            .iter()
            .filter(|event| matches!(event, GossipsubEvent::ProtocolViolation { .. }))
            .count(),
        count
    );
    assert!(
        !events
            .iter()
            .any(|event| matches!(event, GossipsubEvent::Message { .. })),
        "{events:?}"
    );
}

#[test]
fn unsigned_message_cannot_suppress_later_signed_message_with_same_id() {
    let mut agent = agent_with(GossipsubConfig {
        allow_unsigned: true,
        ..GossipsubConfig::default()
    });
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        0,
    );
    ack(&mut agent, &remote, &subscription, 0);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);

    let signer = keypair(9);
    let signed =
        RawMessage::build_signed(&signer, "room", b"authentic".to_vec(), 1).expect("ed25519 signs");
    let mut unsigned = signed.clone();
    unsigned.data = Some(b"forged".to_vec());
    unsigned.signature = None;
    unsigned.key = None;
    unsigned.raw = Vec::new();
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            publish: vec![unsigned],
            ..Rpc::default()
        },
        1,
    );
    assert!(drain_events(&mut agent).iter().any(
        |event| matches!(event, GossipsubEvent::Message { signed: false, data, .. } if data == b"forged")
    ));

    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            publish: vec![signed],
            ..Rpc::default()
        },
        2,
    );
    assert!(drain_events(&mut agent).iter().any(
        |event| matches!(event, GossipsubEvent::Message { signed: true, data, .. } if data == b"authentic")
    ));
}

#[test]
fn off_topic_message_is_not_cached_as_seen() {
    let mut agent = agent();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    assert!(
        make_ready(
            &mut agent,
            &remote,
            StreamId::new(4),
            MESHSUB_PROTOCOL_ID_V11,
            0,
        )
        .is_empty()
    );
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    let message =
        RawMessage::build_signed(&keypair(9), "room", b"hello".to_vec(), 1).expect("ed25519 signs");
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            publish: vec![message.clone()],
            ..Rpc::default()
        },
        1,
    );
    assert!(drain_events(&mut agent).is_empty());

    agent.subscribe("room", 2).unwrap();
    let subscription = drain_actions(&mut agent);
    ack(&mut agent, &remote, &subscription, 2);
    drain_actions(&mut agent);
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            publish: vec![message],
            ..Rpc::default()
        },
        3,
    );
    assert_eq!(
        drain_events(&mut agent)
            .into_iter()
            .filter(|event| matches!(event, GossipsubEvent::Message { .. }))
            .count(),
        1
    );
}

#[test]
fn v11_leave_prune_carries_backoff() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 1);
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        1,
    );
    ack(&mut agent, &remote, &subscription, 1);
    drain_actions(&mut agent);
    inbound_open(&mut agent, &remote, StreamId::new(5), 1);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 1);
    drain_events(&mut agent);
    let graft = drain_actions(&mut agent);
    ack(&mut agent, &remote, &graft, 1);
    drain_actions(&mut agent);
    inbound_rpc(
        &mut agent,
        &remote,
        StreamId::new(5),
        Rpc {
            control: Some(ControlMessage {
                graft: vec![ControlGraft {
                    topic_id: Some("room".to_string()),
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        2,
    );
    assert_eq!(agent.mesh_peers("room"), vec![remote]);

    agent.unsubscribe("room", 3);
    let unsubscribe = drain_actions(&mut agent);
    ack(&mut agent, &remote, &unsubscribe, 3);
    let prune = drain_actions(&mut agent);
    assert_eq!(
        decode_rpc(&sent(&prune).unwrap().0).control.unwrap().prune[0].backoff,
        Some(10)
    );
}

#[test]
fn large_subscription_resync_is_split_without_dropping_entries() {
    let mut agent = agent();
    for index in 0..80 {
        let topic = format!("{index:02}-{}", "x".repeat(1_000));
        agent.subscribe(&topic, 0).unwrap();
    }
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 1);
    let mut actions = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        1,
    );
    let mut announced = 0;
    while let Some((frame, _, _)) = sent(&actions) {
        let FrameDecode::Complete { payload, .. } = decode_frame(&frame) else {
            panic!("complete frame")
        };
        assert!(payload.len() <= minip2p_pubsub::MAX_RPC_SIZE);
        announced += Rpc::decode(payload).unwrap().subscriptions.len();
        ack(&mut agent, &remote, &actions, 1);
        actions = drain_actions(&mut agent);
    }
    assert_eq!(announced, 80);
}

#[test]
fn open_failure_and_establishment_timeout_retry_only_after_stimulus() {
    let config = GossipsubConfig {
        heartbeat_interval_ms: 100_000,
        send_timeout_ms: 10,
        ..GossipsubConfig::default()
    };
    let mut agent = agent_with(config.clone());
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let opening = drain_actions(&mut agent);
    let token = open_for(&opening, &remote).unwrap();
    agent.stream_open_result(&remote, token, Err("refused".to_string()), 1);
    assert!(
        drain_actions(&mut agent).is_empty(),
        "failure must not spin-retry"
    );
    assert!(drain_events(&mut agent).iter().any(|event| matches!(
        event,
        GossipsubEvent::OutboundFailure { reason, .. } if reason.contains("open failed")
    )));
    agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            protocols: vec![MESHSUB_PROTOCOL_ID_V11.to_string()],
        },
        2,
    );
    assert!(open_for(&drain_actions(&mut agent), &remote).is_some());

    let mut agent = agent_with(config);
    agent.subscribe("room", 0).unwrap();
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let opening = drain_actions(&mut agent);
    let token = open_for(&opening, &remote).unwrap();
    agent.stream_open_result(&remote, token, Ok(StreamId::new(4)), 0);
    agent.handle_tick(10);
    let timeout_actions = drain_actions(&mut agent);
    assert!(timeout_actions.iter().any(|action| matches!(
        action,
        GossipsubAction::ResetStream { stream_id, .. } if *stream_id == StreamId::new(4)
    )));
    assert!(open_for(&timeout_actions, &remote).is_none());
    assert!(drain_events(&mut agent).iter().any(|event| matches!(
        event,
        GossipsubEvent::OutboundFailure { reason, .. }
            if reason.contains("establishment timed out")
    )));
    agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            protocols: vec![MESHSUB_PROTOCOL_ID_V11.to_string()],
        },
        11,
    );
    assert!(open_for(&drain_actions(&mut agent), &remote).is_some());
}

#[test]
fn disconnect_and_replace_aggregate_queued_failures() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let first = peer(2);
    let second = peer(3);
    for (remote, outbound, inbound) in [
        (&first, StreamId::new(4), StreamId::new(5)),
        (&second, StreamId::new(6), StreamId::new(7)),
    ] {
        connect(&mut agent, remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
        let subscription = make_ready(&mut agent, remote, outbound, MESHSUB_PROTOCOL_ID_V11, 0);
        ack(&mut agent, remote, &subscription, 0);
        drain_actions(&mut agent);
        inbound_open(&mut agent, remote, inbound, 0);
        remote_subscribe(&mut agent, remote, inbound, "room", 0);
        let graft = drain_actions(&mut agent);
        ack(&mut agent, remote, &graft, 0);
        drain_actions(&mut agent);
    }
    drain_events(&mut agent);
    agent.publish("room", b"queued".to_vec(), 1).unwrap();
    drain_actions(&mut agent);

    agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            peer_id: first,
            conn_id: ConnectionId::new(1),
            reason: ConnectionCloseReason::Local,
        },
        2,
    );
    agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: second,
            old: ConnectionId::new(1),
            new: ConnectionId::new(2),
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        2,
    );
    let failures: Vec<_> = drain_events(&mut agent)
        .into_iter()
        .filter_map(|event| match event {
            GossipsubEvent::OutboundFailure { peer, reason } => Some((peer, reason)),
            _ => None,
        })
        .collect();
    assert_eq!(failures.len(), 2);
    assert!(failures.iter().any(|(peer, reason)| {
        peer == &first && reason.contains("connection closed; dropped 1 queued items")
    }));
    assert!(failures.iter().any(|(peer, reason)| {
        peer == &second && reason.contains("connection replaced; dropped 1 queued items")
    }));
}

#[test]
fn replaced_connection_waits_for_new_peer_ready_before_reannouncing() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let subscription = make_ready(
        &mut agent,
        &remote,
        StreamId::new(4),
        MESHSUB_PROTOCOL_ID_V11,
        0,
    );
    ack(&mut agent, &remote, &subscription, 0);
    drain_actions(&mut agent);

    agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: remote,
            old: ConnectionId::new(1),
            new: ConnectionId::new(2),
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        1,
    );
    agent.subscribe("lobby", 1).unwrap();
    agent.handle_tick(2_000);
    assert!(
        drain_actions(&mut agent).is_empty(),
        "nothing is sent on the old version before PeerReady(new)"
    );

    agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: remote,
            conn_id: ConnectionId::new(2),
            protocols: vec![MESHSUB_PROTOCOL_ID_V10.to_string()],
        },
        2_000,
    );
    let token = drain_actions(&mut agent)
        .into_iter()
        .find_map(|action| match action {
            GossipsubAction::OpenStream {
                token, protocol_id, ..
            } if protocol_id == MESHSUB_PROTOCOL_ID_V10 => Some(token),
            _ => None,
        })
        .expect("new connection's version is picked afresh");
    let stream_id = StreamId::new(6);
    agent.stream_open_result(&remote, token, Ok(stream_id), 2_000);
    agent.handle_event(
        &SwarmEvent::StreamReady {
            peer_id: remote,
            conn_id: ConnectionId::new(2),
            stream_id,
            protocol_id: MESHSUB_PROTOCOL_ID_V10.to_string(),
            initiated_locally: true,
        },
        2_000,
    );
    let actions = drain_actions(&mut agent);
    let mut topics: Vec<_> = decode_rpc(&sent(&actions).expect("re-announced subscriptions").0)
        .subscriptions
        .into_iter()
        .map(|sub| (sub.subscribe, sub.topic_id.unwrap()))
        .collect();
    topics.sort();
    assert_eq!(
        topics,
        [
            (Some(true), "lobby".to_string()),
            (Some(true), "room".to_string())
        ]
    );
}

#[test]
fn publish_backpressure_is_all_or_nothing_across_mesh_peers() {
    let config = GossipsubConfig {
        d: 2,
        d_low: 2,
        max_pending_per_peer: 1,
        ..GossipsubConfig::default()
    };
    let mut agent = agent_with(config);
    agent.subscribe("room", 0).unwrap();
    let first = peer(2);
    let second = peer(3);
    for (remote, outbound, inbound) in [
        (&first, StreamId::new(4), StreamId::new(5)),
        (&second, StreamId::new(6), StreamId::new(7)),
    ] {
        connect(&mut agent, remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
        let subscription = make_ready(&mut agent, remote, outbound, MESHSUB_PROTOCOL_ID_V11, 0);
        ack(&mut agent, remote, &subscription, 0);
        drain_actions(&mut agent);
        inbound_open(&mut agent, remote, inbound, 0);
        remote_subscribe(&mut agent, remote, inbound, "room", 0);
        let graft = drain_actions(&mut agent);
        ack(&mut agent, remote, &graft, 0);
        drain_actions(&mut agent);
    }
    drain_events(&mut agent);
    agent.publish("room", b"first".to_vec(), 1).unwrap();
    let first_publish = drain_actions(&mut agent);
    ack_peer(&mut agent, &first, &first_publish, 1);
    drain_actions(&mut agent);

    agent
        .publish("room", b"rejected".to_vec(), 2)
        .expect_err("full peer set rejects the publish");
    assert!(
        drain_actions(&mut agent).is_empty(),
        "the peer with capacity must not receive a partial publish"
    );
}

#[test]
fn zero_gossip_degree_emits_no_ihave() {
    let config = GossipsubConfig {
        d: 1,
        d_low: 1,
        d_high: 2,
        d_lazy: 0,
        ..GossipsubConfig::default()
    };
    let mut agent = agent_with(config);
    agent.subscribe("room", 0).unwrap();
    let mesh_peer = peer(2);
    let gossip_peer = peer(3);
    for (remote, outbound, inbound) in [
        (&mesh_peer, StreamId::new(4), StreamId::new(5)),
        (&gossip_peer, StreamId::new(6), StreamId::new(7)),
    ] {
        connect(&mut agent, remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
        let subscription = make_ready(&mut agent, remote, outbound, MESHSUB_PROTOCOL_ID_V11, 0);
        ack(&mut agent, remote, &subscription, 0);
        drain_actions(&mut agent);
        inbound_open(&mut agent, remote, inbound, 0);
        remote_subscribe(&mut agent, remote, inbound, "room", 0);
        let graft = drain_actions(&mut agent);
        if sent(&graft).is_some() {
            ack(&mut agent, remote, &graft, 0);
            drain_actions(&mut agent);
        }
    }
    drain_events(&mut agent);
    inbound_rpc(
        &mut agent,
        &mesh_peer,
        StreamId::new(5),
        Rpc {
            control: Some(ControlMessage {
                graft: vec![ControlGraft {
                    topic_id: Some("room".to_string()),
                }],
                ..ControlMessage::default()
            }),
            ..Rpc::default()
        },
        1,
    );
    agent.publish("room", b"cached".to_vec(), 2).unwrap();
    let publish = drain_actions(&mut agent);
    ack_peer(&mut agent, &mesh_peer, &publish, 2);
    drain_actions(&mut agent);
    agent.handle_tick(1_000);
    assert!(drain_actions(&mut agent).is_empty());
}

#[test]
fn zero_fanout_ttl_reselects_for_each_publish() {
    let config = GossipsubConfig {
        d: 1,
        d_low: 1,
        fanout_ttl_ms: 0,
        ..GossipsubConfig::default()
    };
    let mut agent = agent_with(config);
    let first = peer(2);
    let second = peer(3);
    for (remote, outbound, inbound) in [
        (&first, StreamId::new(4), StreamId::new(5)),
        (&second, StreamId::new(6), StreamId::new(7)),
    ] {
        connect(&mut agent, remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
        assert!(make_ready(&mut agent, remote, outbound, MESHSUB_PROTOCOL_ID_V11, 0,).is_empty());
        inbound_open(&mut agent, remote, inbound, 0);
        remote_subscribe(&mut agent, remote, inbound, "room", 0);
    }
    drain_events(&mut agent);

    agent.publish("room", b"first".to_vec(), 1).unwrap();
    let sent_first = drain_actions(&mut agent);
    let selected = sent_first
        .iter()
        .find_map(|action| match action {
            GossipsubAction::SendStream { peer, .. } => Some(*peer),
            _ => None,
        })
        .unwrap();
    ack_peer(&mut agent, &selected, &sent_first, 1);
    drain_actions(&mut agent);

    agent.publish("room", b"second".to_vec(), 2).unwrap();
    let sent_second = drain_actions(&mut agent);
    let reselected = sent_second
        .iter()
        .find_map(|action| match action {
            GossipsubAction::SendStream { peer, .. } => Some(*peer),
            _ => None,
        })
        .unwrap();
    assert_ne!(
        reselected, selected,
        "the fixed RNG seed demonstrates that a zero TTL starts a fresh selection"
    );
}

#[test]
fn replacement_drops_undrained_actions_for_the_old_connection() {
    let mut agent = agent();
    agent.subscribe("room", 0).unwrap();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    let other = peer(3);
    connect(&mut agent, &other, &[MESHSUB_PROTOCOL_ID_V11], 0);

    agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: remote,
            old: ConnectionId::new(1),
            new: ConnectionId::new(2),
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        1,
    );
    let actions = drain_actions(&mut agent);
    let open_for = |target: &PeerId| {
        actions.iter().any(
            |action| matches!(action, GossipsubAction::OpenStream { peer, .. } if peer == target),
        )
    };
    assert!(
        !open_for(&remote),
        "an open for the old connection must not run"
    );
    assert!(open_for(&other), "other peers' work is untouched");
}

/// `peer`'s subscription events among `events`, as `+topic` / `-topic`.
fn subscription_events(events: &[GossipsubEvent], of: &PeerId) -> Vec<String> {
    events
        .iter()
        .filter_map(|event| match event {
            GossipsubEvent::PeerSubscribed { peer, topic } if peer == of => {
                Some(format!("+{topic}"))
            }
            GossipsubEvent::PeerUnsubscribed { peer, topic } if peer == of => {
                Some(format!("-{topic}"))
            }
            _ => None,
        })
        .collect()
}

fn replace(agent: &mut GossipsubAgent, peer: &PeerId, now_ms: u64) {
    agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: *peer,
            old: ConnectionId::new(1),
            new: ConnectionId::new(2),
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        now_ms,
    );
}

#[test]
fn subscription_events_stay_balanced_across_a_replacement() {
    let mut agent = agent();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 1);

    replace(&mut agent, &remote, 2);
    agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: remote,
            conn_id: ConnectionId::new(2),
            protocols: vec![MESHSUB_PROTOCOL_ID_V11.to_string()],
        },
        2,
    );
    let new_conn = ConnectionId::new(2);
    inbound_open_on(&mut agent, &remote, new_conn, StreamId::new(9), 2);
    remote_subscribe_on(&mut agent, &remote, new_conn, StreamId::new(9), "room", 3);

    assert_eq!(
        subscription_events(&drain_events(&mut agent), &remote),
        ["+room", "-room", "+room"]
    );
}

#[test]
fn connection_close_unsubscribes_every_announced_topic() {
    let mut agent = agent();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    inbound_open(&mut agent, &remote, StreamId::new(5), 0);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "lobby", 1);
    remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 1);
    drain_events(&mut agent);

    agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            peer_id: remote,
            conn_id: ConnectionId::new(1),
            reason: ConnectionCloseReason::Local,
        },
        2,
    );
    assert_eq!(
        subscription_events(&drain_events(&mut agent), &remote),
        ["-lobby", "-room"]
    );
}

#[test]
fn replacement_of_a_peer_without_topics_emits_no_subscription_events() {
    let mut agent = agent();
    let remote = peer(2);
    connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
    replace(&mut agent, &remote, 1);
    assert!(subscription_events(&drain_events(&mut agent), &remote).is_empty());
}

#[test]
fn require_pq_auth_cannot_be_combined_with_allow_unsigned() {
    let config = GossipsubConfig {
        allow_unsigned: true,
        require_pq_auth: true,
        ..GossipsubConfig::default()
    };
    assert_eq!(
        config.validate().map_err(|error| error.field),
        Err("require_pq_auth")
    );
}

#[cfg(feature = "pq")]
mod require_pq_auth {
    use minip2p_identity::HybridKeypair;

    use super::*;

    fn hybrid(seed: u8) -> Keypair {
        Keypair::from(HybridKeypair::from_seed_bytes([seed; 64]))
    }

    /// An agent requiring post-quantum authors, subscribed to `room`, with
    /// a hybrid-identity `forwarder` ready to deliver on stream 5.
    fn agent_and_forwarder() -> (GossipsubAgent, PeerId) {
        let mut agent = GossipsubAgent::new(
            hybrid(1),
            GossipsubConfig {
                require_pq_auth: true,
                ..GossipsubConfig::default()
            },
            100,
            7,
        )
        .expect("valid gossipsub config");
        agent.subscribe("room", 0).expect("valid topic");
        let forwarder = hybrid(2).peer_id();
        connect(&mut agent, &forwarder, &[MESHSUB_PROTOCOL_ID_V11], 0);
        let subscription = make_ready(
            &mut agent,
            &forwarder,
            StreamId::new(4),
            MESHSUB_PROTOCOL_ID_V11,
            0,
        );
        ack(&mut agent, &forwarder, &subscription, 0);
        drain_actions(&mut agent);
        inbound_open(&mut agent, &forwarder, StreamId::new(5), 0);
        drain_events(&mut agent);
        (agent, forwarder)
    }

    fn deliver(agent: &mut GossipsubAgent, forwarder: &PeerId, message: RawMessage) {
        inbound_rpc(
            agent,
            forwarder,
            StreamId::new(5),
            Rpc {
                publish: vec![message],
                ..Rpc::default()
            },
            1,
        );
    }

    #[test]
    fn a_classical_author_is_rejected_even_when_a_hybrid_peer_forwards_it() {
        let (mut agent, forwarder) = agent_and_forwarder();
        let classical = RawMessage::build_signed(&keypair(9), "room", b"classical".to_vec(), 1)
            .expect("ed25519 signs");
        classical
            .verify(false, false)
            .expect("valid without the policy");
        deliver(&mut agent, &forwarder, classical);

        let events = drain_events(&mut agent);
        assert!(
            events.iter().any(|event| matches!(
                event,
                GossipsubEvent::ProtocolViolation { peer, reason }
                    if *peer == forwarder && reason.contains("not post-quantum")
            )),
            "{events:?}"
        );
        assert!(
            !events
                .iter()
                .any(|event| matches!(event, GossipsubEvent::Message { .. })),
            "{events:?}"
        );
    }

    #[test]
    fn a_hybrid_author_is_delivered_signed() {
        let (mut agent, forwarder) = agent_and_forwarder();
        let author = hybrid(3);
        let message = RawMessage::build_signed(&author, "room", b"pq".to_vec(), 1).expect("signs");
        deliver(&mut agent, &forwarder, message);

        let events = drain_events(&mut agent);
        assert!(
            events.iter().any(|event| matches!(
                event,
                GossipsubEvent::Message { from, data, signed: true, .. }
                    if *from == author.peer_id() && data == b"pq"
            )),
            "{events:?}"
        );
    }

    #[test]
    fn a_hybrid_publisher_emits_its_key() {
        let author = hybrid(4);
        let mut agent = GossipsubAgent::new(author.clone(), GossipsubConfig::default(), 100, 7)
            .expect("valid gossipsub config");
        let remote = peer(2);
        connect(&mut agent, &remote, &[MESHSUB_PROTOCOL_ID_V11], 0);
        make_ready(
            &mut agent,
            &remote,
            StreamId::new(4),
            MESHSUB_PROTOCOL_ID_V11,
            0,
        );
        inbound_open(&mut agent, &remote, StreamId::new(5), 0);
        remote_subscribe(&mut agent, &remote, StreamId::new(5), "room", 0);
        drain_events(&mut agent);
        agent
            .publish("room", b"hello".to_vec(), 1)
            .expect("publishes");
        let actions = drain_actions(&mut agent);
        let (frame, _, _) = sent(&actions).expect("publish frame");
        let rpc = decode_rpc(&frame);
        let message = rpc.publish.first().expect("published message");
        assert_eq!(
            message.key.as_deref(),
            Some(author.public_key().encode_protobuf().as_slice())
        );
        message.verify(false, true).expect("verifies as pq");
    }
}
