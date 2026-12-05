//! Sans-IO state machine for the `/ipfs/id/1.0.0` identify protocol.
//!
//! After a connection is established, the *responder* (typically the listener
//! side) opens a stream, sends an [`IdentifyMessage`] and closes the write
//! side. The *initiator* (dialer side) reads the message.
//!
//! This crate handles both roles. `no_std` + `alloc` compatible.

#![cfg_attr(not(feature = "std"), no_std)]

extern crate alloc;

mod message;

use alloc::collections::{BTreeMap, VecDeque};
use alloc::string::String;
use alloc::vec::Vec;

use minip2p_core::{
    FrameDecode, FrameExchange, FrameFault, Multiaddr, PeerId, decode_frame, encode_frame,
    uvarint_len,
};
use minip2p_transport::StreamId;
use thiserror::Error;

pub use message::{IdentifyMessage, IdentifyMessageError};

/// The identify protocol identifier.
pub const IDENTIFY_PROTOCOL_ID: &str = "/ipfs/id/1.0.0";

/// Maximum size of one identify frame, sent or received (8 KiB).
///
/// Frames larger than this are rejected as a protocol violation.
const MAX_MESSAGE_SIZE: usize = 8192;

/// Most frames one identify message may arrive in. go-libp2p sends at most
/// two: the base message, then its signed peer record on its own.
const MAX_MESSAGE_PARTS: usize = 2;

/// Configuration for the identify protocol.
///
/// Note: `listen_addrs` is **not** a field here -- the swarm driver
/// auto-populates it from the underlying transport's `local_addresses()`
/// at send time, so the advertised set always reflects what the peer
/// is actually listening on. See
/// [`IdentifyProtocol::register_outbound_stream`].
#[derive(Clone, Debug)]
pub struct IdentifyConfig {
    /// Protocol version string (e.g. `"ipfs/0.1.0"`).
    pub protocol_version: String,
    /// Agent version string (e.g. `"minip2p/0.1.0"`).
    pub agent_version: String,
    /// Protocols this node supports (e.g. `["/ipfs/ping/1.0.0"]`).
    pub protocols: Vec<String>,
    /// The local node's public key (protobuf-encoded).
    pub public_key: Vec<u8>,
}

/// Commands the host must execute on behalf of the identify protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IdentifyAction {
    /// Send data on a stream.
    Send {
        peer_id: PeerId,
        stream_id: StreamId,
        data: Vec<u8>,
    },
    /// Half-close the write side of a stream.
    CloseStreamWrite {
        peer_id: PeerId,
        stream_id: StreamId,
    },
    /// Abruptly reset a stream in both directions.
    ///
    /// Emitted when a remote sends bytes that can never form a legal identify
    /// message. A half-close would leave the stream open for as long as the
    /// remote keeps its own write side open; a reset reclaims it now.
    ResetStream {
        peer_id: PeerId,
        stream_id: StreamId,
    },
}

/// Events emitted by the identify protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IdentifyEvent {
    /// Successfully received an identify message from a remote peer.
    Received {
        peer_id: PeerId,
        info: IdentifyMessage,
    },
    /// An error occurred while processing an identify stream.
    Error {
        peer_id: PeerId,
        stream_id: StreamId,
        error: String,
    },
}

/// Outputs produced by [`IdentifyProtocol::poll_output`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IdentifyOutput {
    /// Command the host must execute.
    Action(IdentifyAction),
    /// Application/protocol event.
    Event(IdentifyEvent),
}

/// Errors returned by identify protocol methods.
#[derive(Clone, Debug, Eq, PartialEq, Error)]
pub enum IdentifyError {
    /// The peer already has an active identify exchange on this role.
    #[error("identify stream already registered for peer {peer_id}")]
    StreamAlreadyRegistered { peer_id: PeerId },
    /// Our own identify message does not fit in one frame.
    ///
    /// Sending it anyway would hand the remote a message it is required to
    /// refuse; the local listen-address set or protocol list has to shrink.
    #[error("outbound identify message exceeds maximum size ({len} > {MAX_MESSAGE_SIZE})")]
    MessageTooLarge { len: usize },
}

/// State for a single peer's identify exchange.
#[derive(Clone, Debug, Default)]
struct PeerIdentifyState {
    /// Stream where we are the responder (sending our info).
    outbound_stream: Option<StreamId>,
    /// Streams where we are the initiator (receiving their info), each with
    /// the frames buffered for it so far.
    inbound_streams: BTreeMap<StreamId, FrameExchange>,
}

/// Sans-IO state machine for the identify protocol.
///
/// Feed stream lifecycle and data through its methods, then drain
/// [`IdentifyProtocol::poll_output`] until it returns `None`: execute
/// [`IdentifyOutput::Action`] commands against the transport and surface
/// [`IdentifyOutput::Event`] notifications to the application.
pub struct IdentifyProtocol {
    /// Per-peer identify state.
    peers: BTreeMap<PeerId, PeerIdentifyState>,
    /// Buffered events for the host to poll.
    events: VecDeque<IdentifyEvent>,
    /// Actions buffered for [`IdentifyProtocol::poll_output`].
    actions: VecDeque<IdentifyAction>,
    /// Local identify info used when responding.
    config: IdentifyConfig,
}

impl IdentifyProtocol {
    /// Creates a new identify protocol handler.
    pub fn new(config: IdentifyConfig) -> Self {
        Self {
            peers: BTreeMap::new(),
            events: VecDeque::new(),
            actions: VecDeque::new(),
            config,
        }
    }

    /// Adds a protocol id to future Identify responses if not already advertised.
    pub fn add_protocol(&mut self, protocol_id: impl Into<String>) {
        let id = protocol_id.into();
        if !self.config.protocols.iter().any(|p| p == &id) {
            self.config.protocols.push(id);
        }
    }

    /// Registers a stream where we are the **responder** (sending our info).
    ///
    /// Call this after multistream-select negotiates `/ipfs/id/1.0.0` on an
    /// inbound stream. `observed_addr` is the transport address we observed
    /// the remote dialing us from; pass `None` if the information is not
    /// available (the resulting identify message simply omits the
    /// `observedAddr` field). `listen_addrs` is our current listening
    /// set, typically snapshotted from the transport by the swarm
    /// driver so it stays in sync with what we're actually bound to.
    /// Wildcard hosts (`/ip4/0.0.0.0`, `/ip6/::`) in it are not advertised.
    ///
    /// Queues actions that send our identify message and close the write
    /// side.
    pub fn register_outbound_stream(
        &mut self,
        peer_id: PeerId,
        stream_id: StreamId,
        observed_addr: Option<Multiaddr>,
        listen_addrs: &[Multiaddr],
    ) -> Result<(), IdentifyError> {
        if self
            .peers
            .get(&peer_id)
            .is_some_and(|state| state.outbound_stream.is_some())
        {
            return Err(IdentifyError::StreamAlreadyRegistered { peer_id });
        }

        let observed_addr_bytes = observed_addr.map(|addr| addr.to_bytes());
        let listen_addrs_bytes: Vec<Vec<u8>> = listen_addrs
            .iter()
            .filter(|addr| !addr.is_wildcard_host())
            .map(|addr| addr.to_bytes())
            .collect();

        let msg = IdentifyMessage {
            protocol_version: Some(self.config.protocol_version.clone()),
            agent_version: Some(self.config.agent_version.clone()),
            public_key: Some(self.config.public_key.clone()),
            listen_addrs: listen_addrs_bytes,
            observed_addr: observed_addr_bytes,
            protocols: self.config.protocols.clone(),
        };

        let encoded = msg.encode();
        if encoded.len() > MAX_MESSAGE_SIZE {
            return Err(IdentifyError::MessageTooLarge { len: encoded.len() });
        }
        let data = encode_frame(&encoded);

        self.peers.entry(peer_id).or_default().outbound_stream = Some(stream_id);

        self.actions.push_back(IdentifyAction::Send {
            peer_id,
            stream_id,
            data,
        });
        self.actions
            .push_back(IdentifyAction::CloseStreamWrite { peer_id, stream_id });
        Ok(())
    }

    /// Registers a stream where we are the **initiator** (receiving their info).
    ///
    /// Call this after multistream-select negotiates `/ipfs/id/1.0.0` on an
    /// outbound stream. The protocol will buffer incoming data until the
    /// remote closes its write side.
    pub fn register_inbound_stream(&mut self, peer_id: PeerId, stream_id: StreamId) {
        let state = self.peers.entry(peer_id).or_default();
        state.inbound_streams.entry(stream_id).or_insert_with(|| {
            let frame_len = MAX_MESSAGE_SIZE + uvarint_len(MAX_MESSAGE_SIZE as u64);
            FrameExchange::with_trailing(MAX_MESSAGE_SIZE, (MAX_MESSAGE_PARTS - 1) * frame_len)
        });
    }

    /// Feed received stream data into the protocol.
    ///
    /// Queues nothing while a message is still arriving, and a reset if the
    /// bytes are refused.
    pub fn on_stream_data(&mut self, peer_id: PeerId, stream_id: StreamId, data: &[u8]) {
        let Some(state) = self.peers.get_mut(&peer_id) else {
            return;
        };

        if let Some(frames) = state.inbound_streams.get_mut(&stream_id)
            && let Err(fault) = frames.push(data)
        {
            self.events.push_back(IdentifyEvent::Error {
                peer_id,
                stream_id,
                error: alloc::format!("identify message rejected: {fault}"),
            });
            state.inbound_streams.remove(&stream_id);
            self.actions
                .push_back(IdentifyAction::ResetStream { peer_id, stream_id });
        }
    }

    /// Notify that the remote peer closed its write side on a stream.
    ///
    /// For inbound identify streams (where we are the initiator), this
    /// signals the message is complete: its parts are merged and reported as
    /// one [`IdentifyEvent::Received`]. The initiator closes its own write
    /// side in response so that the stream can reach the `Closed` state and
    /// have its transport-level and protocol-level state reclaimed.
    pub fn on_stream_remote_write_closed(&mut self, peer_id: PeerId, stream_id: StreamId) {
        let Some(state) = self.peers.get_mut(&peer_id) else {
            return;
        };

        let Some(mut frames) = state.inbound_streams.remove(&stream_id) else {
            return;
        };

        self.events.push_back(match merge_parts(&mut frames) {
            Ok(info) => IdentifyEvent::Received { peer_id, info },
            Err(error) => IdentifyEvent::Error {
                peer_id,
                stream_id,
                error,
            },
        });

        self.actions
            .push_back(IdentifyAction::CloseStreamWrite { peer_id, stream_id });
    }

    /// Notify that a stream was fully closed.
    pub fn on_stream_closed(&mut self, peer_id: PeerId, stream_id: StreamId) {
        let Some(state) = self.peers.get_mut(&peer_id) else {
            return;
        };

        if state.outbound_stream == Some(stream_id) {
            state.outbound_stream = None;
        }

        state.inbound_streams.remove(&stream_id);

        if state.outbound_stream.is_none() && state.inbound_streams.is_empty() {
            self.peers.remove(&peer_id);
        }
    }

    /// Remove all state for a peer.
    pub fn remove_peer(&mut self, peer_id: &PeerId) {
        self.peers.remove(peer_id);
    }

    /// Re-keys all state for `old_peer_id` to `new_peer_id`.
    ///
    /// Used when the swarm discovers a connection's real peer identity after
    /// initially registering the connection under a placeholder. Any buffered
    /// events referencing `old_peer_id` are rewritten to `new_peer_id` so the
    /// application only ever sees events under the real peer identity.
    pub fn migrate_peer(&mut self, old_peer_id: &PeerId, new_peer_id: &PeerId) {
        if old_peer_id == new_peer_id {
            return;
        }

        if let Some(state) = self.peers.remove(old_peer_id) {
            self.peers.insert(*new_peer_id, state);
        }

        for event in &mut self.events {
            match event {
                IdentifyEvent::Received { peer_id, .. } | IdentifyEvent::Error { peer_id, .. } => {
                    if peer_id == old_peer_id {
                        *peer_id = *new_peer_id;
                    }
                }
            }
        }
    }
}

/// Reads one identify message from every frame the remote sent.
///
/// go-libp2p splits a large message into a base frame and a frame carrying
/// only its signed peer record, and its reader `proto.Merge`s the parts.
/// Merging protobuf messages is decoding their concatenation (repeated fields
/// append, a later scalar wins), so the payloads are joined and decoded once.
/// More parts than [`MAX_MESSAGE_PARTS`], or bytes that never complete a
/// frame, are reported rather than dropped.
///
/// The usual single-frame message is decoded in place, without joining.
fn merge_parts(frames: &mut FrameExchange) -> Result<IdentifyMessage, String> {
    let decode = |body: &[u8]| {
        IdentifyMessage::decode(body)
            .map_err(|e| alloc::format!("failed to decode identify message: {e}"))
    };
    if let FrameDecode::Complete { payload, consumed } =
        decode_frame(frames.buffered(), MAX_MESSAGE_SIZE)
        && consumed == frames.buffered().len()
    {
        return decode(payload);
    }

    let mut body = Vec::new();
    let mut parts = 0;
    loop {
        let part = frames.next_frame(|payload| {
            body.extend_from_slice(payload);
            Ok::<_, FrameFault>(())
        });
        match part {
            Ok(Some(())) => parts += 1,
            Ok(None) => break,
            Err(e) => return Err(alloc::format!("invalid identify frame: {e}")),
        }
        if parts > MAX_MESSAGE_PARTS {
            return Err(alloc::format!(
                "identify message sent in more than {MAX_MESSAGE_PARTS} parts"
            ));
        }
    }
    if parts == 0 || !frames.buffered().is_empty() {
        return Err("identify message ended before its frame completed".into());
    }
    decode(&body)
}

impl IdentifyProtocol {
    /// Returns the next pending output, if any: actions first, then events.
    ///
    /// Drain until `None` after every input, before waiting on the
    /// transport again.
    pub fn poll_output(&mut self) -> Option<IdentifyOutput> {
        if let Some(action) = self.actions.pop_front() {
            return Some(IdentifyOutput::Action(action));
        }
        self.events.pop_front().map(IdentifyOutput::Event)
    }
}

#[cfg(test)]
mod tests {
    use alloc::vec;

    use super::*;
    use minip2p_core::{encode_bytes_field, write_uvarint};

    impl IdentifyProtocol {
        /// Drain buffered events (test helper).
        fn poll_events(&mut self) -> Vec<IdentifyEvent> {
            self.events.drain(..).collect()
        }

        /// Drain buffered actions (test helper).
        fn poll_actions(&mut self) -> Vec<IdentifyAction> {
            self.actions.drain(..).collect()
        }
    }

    fn sample_config() -> IdentifyConfig {
        IdentifyConfig {
            protocol_version: "minip2p/test".into(),
            agent_version: "minip2p-test/0.0.1".into(),
            protocols: vec!["/ipfs/ping/1.0.0".into()],
            public_key: vec![1, 2, 3, 4],
        }
    }

    fn sample_peer() -> PeerId {
        PeerId::from_public_key_protobuf(b"test-fixture-identify-lib")
    }

    #[test]
    fn outbound_identify_is_drained_through_poll_output() {
        let mut identify = IdentifyProtocol::new(sample_config());
        let peer = sample_peer();
        let stream_id = StreamId::new(1);

        identify
            .register_outbound_stream(peer, stream_id, None, &[])
            .expect("register outbound");

        assert!(matches!(
            identify.poll_output(),
            Some(IdentifyOutput::Action(IdentifyAction::Send {
                peer_id: p,
                stream_id: sid,
                data,
            })) if p == peer && sid == stream_id && !data.is_empty()
        ));
        assert!(matches!(
            identify.poll_output(),
            Some(IdentifyOutput::Action(IdentifyAction::CloseStreamWrite {
                peer_id: p,
                stream_id: sid,
            })) if p == peer && sid == stream_id
        ));
        assert!(identify.poll_output().is_none());
    }

    /// Feeds `data` to an initiator stream and returns what the protocol
    /// reported once the remote closed its write side.
    fn receive(data: &[u8]) -> Vec<IdentifyEvent> {
        let mut initiator = IdentifyProtocol::new(sample_config());
        let peer = sample_peer();
        let stream = StreamId::new(3);

        initiator.register_inbound_stream(peer, stream);
        initiator.on_stream_data(peer, stream, data);
        initiator.on_stream_remote_write_closed(peer, stream);
        initiator.poll_events()
    }

    fn error_text(events: &[IdentifyEvent]) -> &str {
        match events {
            [IdentifyEvent::Error { error, .. }] => error,
            other => panic!("expected one error, got {other:?}"),
        }
    }

    /// An identify message whose encoded body is exactly `len` bytes, padded
    /// through the agent version.
    fn body_of_len(len: usize) -> Vec<u8> {
        for pad in len.saturating_sub(16)..=len {
            let encoded = IdentifyMessage {
                protocol_version: None,
                agent_version: Some("x".repeat(pad)),
                public_key: None,
                listen_addrs: Vec::new(),
                observed_addr: None,
                protocols: Vec::new(),
            }
            .encode();
            if encoded.len() == len {
                return encoded;
            }
        }
        panic!("no agent version pads an identify message to {len} bytes");
    }

    /// An RFC 10073 composite public key protobuf as Identify carries it:
    /// key type `0x5051`, then 1,984 key bytes (1,991 bytes in all).
    fn hybrid_public_key() -> Vec<u8> {
        let mut key = vec![0x08, 0xd1, 0xa0, 0x01, 0x12, 0xc0, 0x0f];
        key.extend((0u16..1_984).map(|index| (index % 251) as u8));
        key
    }

    /// A hybrid-identity node's full Identify message (many protocols,
    /// QUIC, TCP, WebTransport with two certhashes and relayed listen
    /// addresses, and an observed address) still fits one 8 KiB frame.
    #[test]
    fn a_hybrid_identity_message_fits_the_frame_cap() {
        let public_key = hybrid_public_key();
        assert_eq!(public_key.len(), 1_991);
        let config = IdentifyConfig {
            protocol_version: "ipfs/0.1.0".into(),
            agent_version: "minip2p/0.15.0".into(),
            protocols: [
                "/ipfs/id/1.0.0",
                "/ipfs/ping/1.0.0",
                "/libp2p/circuit/relay/0.2.0/hop",
                "/libp2p/circuit/relay/0.2.0/stop",
                "/libp2p/dcutr",
                "/libp2p/autonat/2/dial-request",
                "/libp2p/autonat/2/dial-back",
                "/meshsub/1.1.0",
                "/meshsub/1.0.0",
                "/minip2p/relay-mesh/member/1.0.0",
                "/minip2p/relay-mesh/directory/1.0.0",
                "/minip2p/relay-mesh/forward/1.0.0",
            ]
            .into_iter()
            .map(String::from)
            .collect(),
            public_key: public_key.clone(),
        };
        let relay = "QmfXbAwNjJLXfesgztEHe8HwgVDCMMpZ9Eax1HYq6hn9uE";
        let certhashes = "certhash/uEiAkH5a4DPGKUuOBjYw0CgwjvcJCJMD2K_1aluKR_tpevQ\
                          /certhash/uEiBOrRYxw1pAbs4-7wn2PJJNo0aNd0sPOPDtyBNE0dIjTw";
        let listen: Vec<Multiaddr> = [
            String::from("/ip4/203.0.113.7/udp/4001/quic-v1"),
            String::from("/ip6/2001:db8::7/udp/4001/quic-v1"),
            String::from("/ip4/203.0.113.7/tcp/4001"),
            String::from("/ip6/2001:db8::7/tcp/4001"),
            alloc::format!("/ip4/203.0.113.7/udp/4001/quic-v1/webtransport/{certhashes}"),
            alloc::format!("/ip6/2001:db8::7/udp/4001/quic-v1/webtransport/{certhashes}"),
            alloc::format!("/ip4/198.51.100.1/udp/4001/quic-v1/p2p/{relay}/p2p-circuit"),
            alloc::format!("/ip4/198.51.100.1/tcp/4001/p2p/{relay}/p2p-circuit"),
        ]
        .iter()
        .map(|addr| addr.parse().expect("valid listen address"))
        .collect();
        let observed: Multiaddr = "/ip4/192.0.2.44/udp/53211/quic-v1"
            .parse()
            .expect("valid observed address");

        let mut responder = IdentifyProtocol::new(config);
        let peer = sample_peer();
        responder
            .register_outbound_stream(peer, StreamId::new(1), Some(observed.clone()), &listen)
            .expect("fits the frame cap");
        let data = match responder.poll_actions().first() {
            Some(IdentifyAction::Send { data, .. }) => data.clone(),
            other => panic!("expected a send, got {other:?}"),
        };
        assert!(data.len() <= MAX_MESSAGE_SIZE + 2, "{} bytes", data.len());
        assert!(
            data.len() < 4_096,
            "{} bytes leaves ample headroom",
            data.len()
        );

        let events = receive(&data);
        let [IdentifyEvent::Received { info, .. }] = events.as_slice() else {
            panic!("expected the message, got {events:?}");
        };
        assert_eq!(info.public_key.as_deref(), Some(public_key.as_slice()));
        assert_eq!(info.listen_addrs.len(), listen.len());
        assert_eq!(info.observed_addr, Some(observed.to_bytes()));
    }

    /// Regression: the buffer check counted the length prefix, so a legal
    /// maximal message was refused.
    #[test]
    fn a_message_at_the_maximum_size_is_accepted() {
        let framed = encode_frame(&body_of_len(MAX_MESSAGE_SIZE));
        assert_eq!(framed.len(), MAX_MESSAGE_SIZE + 2);

        assert!(matches!(
            receive(&framed).as_slice(),
            [IdentifyEvent::Received { .. }]
        ));
    }

    /// More bytes than every allowed part at its maximum could need.
    fn more_than_every_part() -> Vec<u8> {
        encode_frame(&body_of_len(MAX_MESSAGE_SIZE)).repeat(MAX_MESSAGE_PARTS + 1)
    }

    #[test]
    fn bytes_beyond_every_allowed_part_are_refused_before_they_are_buffered() {
        let events = receive(&more_than_every_part());
        assert!(error_text(&events).contains("rejected"), "got {events:?}");
    }

    /// A refused stream is reset: a half-close would leave it allocated for as
    /// long as the remote keeps its own write side open.
    #[test]
    fn a_refused_stream_is_reset() {
        let mut identify = IdentifyProtocol::new(sample_config());
        let peer = sample_peer();
        let stream = StreamId::new(4);
        identify.register_inbound_stream(peer, stream);

        identify.on_stream_data(peer, stream, &more_than_every_part());
        let actions = identify.poll_actions();

        assert_eq!(
            actions,
            vec![IdentifyAction::ResetStream {
                peer_id: peer,
                stream_id: stream,
            }]
        );
        assert!(matches!(
            identify.poll_events().as_slice(),
            [IdentifyEvent::Error { .. }]
        ));
        identify.on_stream_remote_write_closed(peer, stream);
        assert!(identify.poll_actions().is_empty());
    }

    #[test]
    fn a_declared_length_one_over_the_maximum_is_refused() {
        let mut framed = Vec::new();
        write_uvarint(MAX_MESSAGE_SIZE as u64 + 1, &mut framed);
        framed.extend_from_slice(&vec![0u8; MAX_MESSAGE_SIZE + 1]);

        let events = receive(&framed);
        assert!(
            error_text(&events).contains("exceeds the maximum"),
            "got {events:?}"
        );
    }

    /// The declared length is checked as a `u64` before it ever becomes a
    /// `usize`, so the error class does not depend on pointer width.
    #[test]
    fn a_declared_length_beyond_the_maximum_is_refused_on_every_target() {
        let mut framed = Vec::new();
        write_uvarint(u64::MAX, &mut framed);
        framed.extend_from_slice(&[0xAA]);

        let events = receive(&framed);
        assert!(
            error_text(&events).contains("exceeds the maximum"),
            "got {events:?}"
        );
    }

    #[test]
    fn a_frame_that_never_completes_is_reported_at_end_of_stream() {
        let mut framed = Vec::new();
        write_uvarint(255, &mut framed);
        framed.extend_from_slice(&[0xAA, 0xBB, 0xCC]);

        let events = receive(&framed);
        assert!(
            error_text(&events).contains("ended before its frame completed"),
            "got {events:?}"
        );
    }

    /// Bytes behind the message that never complete a frame are reported,
    /// not dropped.
    #[test]
    fn trailing_bytes_after_the_message_are_reported() {
        let mut framed = encode_frame(&body_of_len(64));
        framed.extend_from_slice(b"trailing");

        let events = receive(&framed);
        assert!(
            error_text(&events).contains("ended before its frame completed"),
            "got {events:?}"
        );
    }

    #[test]
    fn a_message_in_more_parts_than_allowed_is_reported() {
        let events = receive(&encode_frame(&body_of_len(64)).repeat(MAX_MESSAGE_PARTS + 1));
        assert!(
            error_text(&events).contains("more than 2 parts"),
            "got {events:?}"
        );
    }

    /// go-libp2p sends a large identify as a base frame, then a frame holding
    /// only the signed peer record (field 8), and merges the parts on read.
    #[test]
    fn a_chunked_message_with_a_signed_peer_record_is_merged() {
        let mut signed_record = Vec::new();
        encode_bytes_field(&mut signed_record, 8, &[0xAB; 4096]);
        let mut framed = encode_frame(&body_of_len(MAX_MESSAGE_SIZE));
        framed.extend_from_slice(&encode_frame(&signed_record));

        match receive(&framed).as_slice() {
            [IdentifyEvent::Received { info, .. }] => {
                let base = IdentifyMessage::decode(&body_of_len(MAX_MESSAGE_SIZE)).unwrap();
                assert_eq!(info, &base);
            }
            other => panic!("expected the merged message, got {other:?}"),
        }
    }

    #[test]
    fn a_later_part_overrides_an_earlier_scalar() {
        let part = |agent: &str| {
            encode_frame(
                &IdentifyMessage {
                    agent_version: Some(agent.into()),
                    ..IdentifyMessage::default()
                }
                .encode(),
            )
        };
        let mut framed = part("first");
        framed.extend_from_slice(&part("second"));

        match receive(&framed).as_slice() {
            [IdentifyEvent::Received { info, .. }] => {
                assert_eq!(info.agent_version.as_deref(), Some("second"));
            }
            other => panic!("expected the merged message, got {other:?}"),
        }
    }

    #[test]
    fn a_refused_message_leaves_no_registered_stream() {
        let mut identify = IdentifyProtocol::new(IdentifyConfig {
            protocol_version: "minip2p/test".into(),
            agent_version: "x".repeat(MAX_MESSAGE_SIZE),
            protocols: Vec::new(),
            public_key: Vec::new(),
        });
        let peer = sample_peer();
        assert!(matches!(
            identify.register_outbound_stream(peer, StreamId::new(1), None, &[]),
            Err(IdentifyError::MessageTooLarge { .. })
        ));

        identify.config.agent_version = "minip2p-test/0.0.1".into();
        identify
            .register_outbound_stream(peer, StreamId::new(2), None, &[])
            .expect("the refused attempt must not hold the slot");
    }

    #[test]
    fn our_own_oversized_message_is_refused_locally() {
        let mut identify = IdentifyProtocol::new(IdentifyConfig {
            protocol_version: "minip2p/test".into(),
            agent_version: "x".repeat(MAX_MESSAGE_SIZE),
            protocols: Vec::new(),
            public_key: Vec::new(),
        });

        assert!(matches!(
            identify.register_outbound_stream(sample_peer(), StreamId::new(1), None, &[]),
            Err(IdentifyError::MessageTooLarge { len }) if len > MAX_MESSAGE_SIZE
        ));
    }

    #[test]
    fn register_outbound_stream_emits_length_prefixed_payload() {
        let mut identify = IdentifyProtocol::new(sample_config());
        let peer = sample_peer();
        let stream = StreamId::new(1);

        let listen_addrs =
            [
                <Multiaddr as core::str::FromStr>::from_str("/ip4/127.0.0.1/udp/4001/quic-v1")
                    .unwrap(),
            ];
        identify
            .register_outbound_stream(peer, stream, None, &listen_addrs)
            .unwrap();
        let actions = identify.poll_actions();

        let data = actions
            .iter()
            .find_map(|a| match a {
                IdentifyAction::Send { data, .. } => Some(data.clone()),
                _ => None,
            })
            .expect("expected a Send action");

        let FrameDecode::Complete { payload: body, .. } =
            minip2p_core::decode_frame(&data, MAX_MESSAGE_SIZE)
        else {
            panic!("expected one complete length-prefixed frame");
        };
        let msg = IdentifyMessage::decode(body).expect("body decodes");
        assert_eq!(msg.agent_version.as_deref(), Some("minip2p-test/0.0.1"));
        assert_eq!(msg.protocol_version.as_deref(), Some("minip2p/test"));

        assert_eq!(msg.listen_addrs.len(), 1);
        let decoded = Multiaddr::from_bytes(&msg.listen_addrs[0]).expect("listen_addr round-trips");
        assert_eq!(decoded, listen_addrs[0]);
    }

    /// A wildcard bind address is not dialable, so it is never advertised.
    #[test]
    fn wildcard_listen_addrs_are_not_advertised() {
        let mut identify = IdentifyProtocol::new(sample_config());
        let parse = |addr: &str| <Multiaddr as core::str::FromStr>::from_str(addr).unwrap();
        let listen_addrs = [
            parse("/ip4/0.0.0.0/udp/4001/quic-v1"),
            parse("/ip6/::/tcp/4001"),
            parse("/ip4/192.168.1.2/udp/4001/quic-v1"),
        ];
        identify
            .register_outbound_stream(sample_peer(), StreamId::new(1), None, &listen_addrs)
            .unwrap();

        let data = identify
            .poll_actions()
            .into_iter()
            .find_map(|action| match action {
                IdentifyAction::Send { data, .. } => Some(data),
                _ => None,
            })
            .expect("expected a Send action");
        let FrameDecode::Complete { payload, .. } =
            minip2p_core::decode_frame(&data, MAX_MESSAGE_SIZE)
        else {
            panic!("expected one complete length-prefixed frame");
        };
        let msg = IdentifyMessage::decode(payload).expect("body decodes");
        assert_eq!(msg.listen_addrs, [listen_addrs[2].to_bytes()]);
    }

    #[test]
    fn on_stream_remote_write_closed_decodes_framed_payload() {
        let mut responder = IdentifyProtocol::new(sample_config());
        let mut initiator = IdentifyProtocol::new(IdentifyConfig {
            protocol_version: "other".into(),
            agent_version: "other".into(),
            protocols: Vec::new(),
            public_key: Vec::new(),
        });
        let r_peer = sample_peer();
        let i_peer = PeerId::from_public_key_protobuf(b"initiator");
        let stream = StreamId::new(7);

        responder
            .register_outbound_stream(i_peer, stream, None, &[])
            .unwrap();
        let actions = responder.poll_actions();
        let mut framed = Vec::new();
        for action in actions {
            if let IdentifyAction::Send { data, .. } = action {
                framed.extend_from_slice(&data);
            }
        }

        initiator.register_inbound_stream(r_peer, stream);
        initiator.on_stream_data(r_peer, stream, &framed);
        initiator.on_stream_remote_write_closed(r_peer, stream);

        let events = initiator.poll_events();
        assert_eq!(events.len(), 1);
        match &events[0] {
            IdentifyEvent::Received { peer_id, info } => {
                assert_eq!(peer_id, &r_peer);
                assert_eq!(info.agent_version.as_deref(), Some("minip2p-test/0.0.1"));
            }
            IdentifyEvent::Error { error, .. } => panic!("unexpected error: {error}"),
        }
    }
}
