//! Relay-mesh membership (ADR 0028) under an RFC 10073 composite public
//! identity: 3,373-byte member proofs sign, cross the member protocol in
//! pieces, and verify end to end, while tampered, foreign, classical and
//! cross-purpose proofs are rejected.
#![cfg(feature = "pq")]

mod common;

use minip2p_core::PeerId;
use minip2p_identity::{HYBRID_SIGNATURE_LENGTH, HybridKeypair, Keypair};
use minip2p_relay_server::mesh::{
    MEMBER_ACCEPT, MEMBER_PROTOCOL_ID, MeshConfig, sign_member_proof,
};
use minip2p_relay_server::{MeshRejectionReason, RelayServerEvent, StreamKey};
use minip2p_swarm::SwarmEvent;
use minip2p_transport::{ConnectionId, ConnectionNamespace, StreamId};

use common::mesh::{member, member_open, send_member_stream};
use common::{Node, at, closes, sends_on, unlimited_rates};

const PEER: usize = 1;

fn identity(seed: u8) -> Keypair {
    Keypair::from(HybridKeypair::from_seed_bytes([seed; 64]))
}

fn proof(identity: &Keypair, i: usize) -> Vec<u8> {
    sign_member_proof(identity, &member(i)).expect("hybrid signs")
}

fn link() -> ConnectionId {
    ConnectionId::namespaced(ConnectionNamespace::MESH_IPV4, 1).expect("in range")
}

/// Node 0 of a mesh under the composite `identity`, with the peer's
/// backbone connection just established; returns the node and its
/// outbound member stream.
fn node(identity: &Keypair) -> (Node, StreamKey) {
    let mut config = unlimited_rates();
    config.mesh = Some(MeshConfig::new(identity, &member(0)).expect("hybrid signs"));
    let mut node = Node::with_identity(identity.peer_id(), config);
    node.replace_announce_addrs(vec![common::direct_addr()])
        .expect("valid announce address");
    node.establish(&member(PEER), link());
    let outbound = member_open(&node.calls(), link()).expect("a member open");
    (node, outbound)
}

fn rejected(reason: MeshRejectionReason) -> RelayServerEvent {
    RelayServerEvent::MeshPeerRejected {
        peer_id: member(PEER),
        reason,
    }
}

fn closed(node: &mut Node) -> bool {
    node.calls().iter().any(|call| {
        matches!(
            call,
            common::Call::CloseConnection { conn_id, .. } if *conn_id == link()
        )
    })
}

#[test]
fn hybrid_member_proofs_sign_and_verify_end_to_end() {
    let identity = identity(1);
    let (mut node, outbound) = node(&identity);

    assert!(node.handle_event(
        &SwarmEvent::StreamReady {
            peer_id: member(PEER),
            conn_id: link(),
            stream_id: outbound.stream_id,
            protocol_id: MEMBER_PROTOCOL_ID.into(),
            initiated_locally: true,
        },
        false,
        at(0),
    ));
    let calls = node.calls();
    let sent = sends_on(&calls, outbound);
    assert_eq!(sent, [proof(&identity, 0)]);
    assert_eq!(sent.concat().len(), HYBRID_SIGNATURE_LENGTH);
    assert_eq!(closes(&calls), [outbound]);
    node.data(&member(PEER), outbound, &[MEMBER_ACCEPT], at(0));
    node.half_close(&member(PEER), outbound, at(0));

    let inbound = StreamKey {
        conn_id: link(),
        stream_id: StreamId::new(9),
    };
    node.handle_event(
        &SwarmEvent::StreamReady {
            peer_id: member(PEER),
            conn_id: link(),
            stream_id: inbound.stream_id,
            protocol_id: MEMBER_PROTOCOL_ID.into(),
            initiated_locally: false,
        },
        false,
        at(0),
    );
    for chunk in proof(&identity, PEER).chunks(1_200) {
        node.data(&member(PEER), inbound, chunk, at(0));
    }
    node.half_close(&member(PEER), inbound, at(0));
    assert_eq!(sends_on(&node.calls(), inbound), [vec![MEMBER_ACCEPT]]);
    assert_eq!(
        node.events(),
        [RelayServerEvent::MeshMemberUp {
            member: member(PEER)
        }]
    );
    assert_eq!(node.take_verified_links(), [(member(PEER), link())]);
}

#[test]
fn tampered_foreign_classical_and_replayed_proofs_are_rejected() {
    let identity = identity(2);
    let genuine = proof(&identity, PEER);
    let flip = |index: usize| {
        let mut tampered = genuine.clone();
        tampered[index] ^= 0x01;
        tampered
    };
    let backbone: PeerId = member(PEER);
    let classical = Keypair::from(minip2p_identity::Ed25519Keypair::from_secret_key_bytes(
        [2; 32],
    ));
    let cases: [(&str, Vec<u8>, MeshRejectionReason); 6] = [
        (
            "ML-DSA half tampered",
            flip(0),
            MeshRejectionReason::InvalidProof,
        ),
        (
            "Ed25519 half tampered",
            flip(3_309 + 1),
            MeshRejectionReason::InvalidProof,
        ),
        (
            "another member's",
            proof(&identity, 2),
            MeshRejectionReason::InvalidProof,
        ),
        (
            "another composite identity's",
            proof(&self::identity(3), PEER),
            MeshRejectionReason::InvalidProof,
        ),
        (
            "a classical proof",
            proof(&classical, PEER),
            MeshRejectionReason::MalformedProof,
        ),
        (
            "a signature for another purpose",
            identity.sign(&backbone.to_bytes()).expect("hybrid signs"),
            MeshRejectionReason::InvalidProof,
        ),
    ];
    for (case, message, reason) in cases {
        let (mut node, _) = node(&identity);
        let inbound = StreamKey {
            conn_id: link(),
            stream_id: StreamId::new(9),
        };
        send_member_stream(&mut node, PEER, inbound, &message, at(0));
        assert!(closed(&mut node), "{case}");
        assert_eq!(node.events(), [rejected(reason)], "{case}");
    }
}
