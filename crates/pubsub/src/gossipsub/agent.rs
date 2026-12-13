//! Deterministic, sans-I/O gossipsub routing and stream management.

use alloc::collections::{BTreeMap, BTreeSet, VecDeque};
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use minip2p_core::platform::{Deadline, Now};
use minip2p_core::{Bytes, PeerId, uvarint_len};
use minip2p_identity::Keypair;
use minip2p_swarm::SwarmEvent;
use minip2p_transport::StreamId;

use super::config::{GossipsubConfig, GossipsubConfigError};
use super::mcache::MessageCache;
use crate::events::{GossipsubAction, GossipsubEvent, GossipsubToken, PublishError, TopicError};
use crate::message::{
    ControlGraft, ControlIHave, ControlIWant, ControlMessage, ControlPrune, FrameDecode,
    MAX_RPC_SIZE, MAX_TOPIC_LEN, MESHSUB_PROTOCOL_ID_V10, MESHSUB_PROTOCOL_ID_V11, RawMessage, Rpc,
    SubOpts, decode_frame, encode_frame, encode_publish_frame,
};
use crate::seen::{MessageId, SeenCache, message_id, seen_message_id, seen_message_id_from_wire};

const MAX_PREFIX_LEN: usize = 10;

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum MeshsubVersion {
    V10,
    V11,
}

impl MeshsubVersion {
    fn protocol_id(self) -> &'static str {
        match self {
            Self::V10 => MESHSUB_PROTOCOL_ID_V10,
            Self::V11 => MESHSUB_PROTOCOL_ID_V11,
        }
    }

    fn from_protocol_id(protocol_id: &str) -> Option<Self> {
        match protocol_id {
            MESHSUB_PROTOCOL_ID_V10 => Some(Self::V10),
            MESHSUB_PROTOCOL_ID_V11 => Some(Self::V11),
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum StreamRole {
    Outbound,
    Inbound,
    Rejected,
}

#[derive(Clone, Debug)]
enum ControlItem {
    Graft(String),
    Prune { topic: String, backoff_ms: u64 },
    IHave { topic: String, id: MessageId },
    IWant(MessageId),
}

#[derive(Clone, Debug, Default)]
struct ControlBuffer {
    graft: BTreeSet<String>,
    prune: BTreeMap<String, u64>,
    ihave: BTreeMap<String, BTreeSet<MessageId>>,
    iwant: BTreeSet<MessageId>,
}

impl ControlBuffer {
    fn is_empty(&self) -> bool {
        self.graft.is_empty()
            && self.prune.is_empty()
            && self.ihave.is_empty()
            && self.iwant.is_empty()
    }

    fn len(&self) -> usize {
        self.graft.len()
            + self.prune.len()
            + self.ihave.values().map(BTreeSet::len).sum::<usize>()
            + self.iwant.len()
    }

    /// Inserts newer logical work with last-writer-wins topology semantics.
    /// Returns `false` only when a new item would exceed `max_items`.
    fn insert(&mut self, item: ControlItem, max_items: usize) -> bool {
        match item {
            ControlItem::Graft(topic) => {
                if self.graft.contains(&topic) {
                    return true;
                }
                if self.prune.remove(&topic).is_some() {
                    self.graft.insert(topic);
                    return true;
                }
                if self.len() >= max_items {
                    return false;
                }
                self.graft.insert(topic);
            }
            ControlItem::Prune { topic, backoff_ms } => {
                if let Some(existing) = self.prune.get_mut(&topic) {
                    *existing = backoff_ms;
                    return true;
                }
                if self.graft.remove(&topic) {
                    self.prune.insert(topic, backoff_ms);
                    return true;
                }
                if self.len() >= max_items {
                    return false;
                }
                self.prune.insert(topic, backoff_ms);
            }
            ControlItem::IHave { topic, id } => {
                if self.ihave.get(&topic).is_some_and(|ids| ids.contains(&id)) {
                    return true;
                }
                if self.len() >= max_items {
                    return false;
                }
                self.ihave.entry(topic).or_default().insert(id);
            }
            ControlItem::IWant(id) => {
                if self.iwant.contains(&id) {
                    return true;
                }
                if self.len() >= max_items {
                    return false;
                }
                self.iwant.insert(id);
            }
        }
        true
    }

    /// Restores failed in-flight items ahead of the newer pending buffer.
    /// Newer topology decisions therefore win when the two are coalesced.
    fn restore_older(&mut self, items: Vec<ControlItem>, max_items: usize) -> usize {
        let mut newer = core::mem::take(self);
        let mut merged = Self::default();
        let mut dropped = 0;
        for item in items {
            dropped += usize::from(!merged.insert(item, max_items));
        }
        while let Some(item) = newer.pop_first() {
            dropped += usize::from(!merged.insert(item, max_items));
        }
        *self = merged;
        dropped
    }

    /// Evicts one low-priority gossip id to make room for topology control.
    fn evict_gossip(&mut self) -> bool {
        if let Some(id) = self.iwant.iter().next_back().cloned() {
            self.iwant.remove(&id);
            return true;
        }
        let Some((topic, id)) = self.ihave.iter().next_back().and_then(|(topic, ids)| {
            ids.iter()
                .next_back()
                .cloned()
                .map(|id| (topic.clone(), id))
        }) else {
            return false;
        };
        if let Some(ids) = self.ihave.get_mut(&topic) {
            ids.remove(&id);
            if ids.is_empty() {
                self.ihave.remove(&topic);
            }
        }
        true
    }

    fn remove_graft(&mut self, topic: &str) {
        self.graft.remove(topic);
    }

    fn pop_first(&mut self) -> Option<ControlItem> {
        if let Some(topic) = self.graft.iter().next().cloned() {
            self.graft.remove(&topic);
            return Some(ControlItem::Graft(topic));
        }
        if let Some((topic, backoff_ms)) = self
            .prune
            .iter()
            .next()
            .map(|(topic, backoff)| (topic.clone(), *backoff))
        {
            self.prune.remove(&topic);
            return Some(ControlItem::Prune { topic, backoff_ms });
        }
        if let Some((topic, id)) = self
            .ihave
            .iter()
            .find_map(|(topic, ids)| ids.iter().next().cloned().map(|id| (topic.clone(), id)))
        {
            if let Some(ids) = self.ihave.get_mut(&topic) {
                ids.remove(&id);
                if ids.is_empty() {
                    self.ihave.remove(&topic);
                }
            }
            return Some(ControlItem::IHave { topic, id });
        }
        if let Some(id) = self.iwant.iter().next().cloned() {
            self.iwant.remove(&id);
            return Some(ControlItem::IWant(id));
        }
        None
    }

    fn take_frame(&mut self, version: MeshsubVersion) -> Option<(Vec<u8>, Vec<ControlItem>)> {
        if self.is_empty() {
            return None;
        }
        let mut items = Vec::new();
        let mut size = ControlFrameSize::default();
        while let Some(item) = self.pop_first() {
            let mut next_size = size.clone();
            next_size.add(&item, version);
            if next_size.rpc_len() > MAX_RPC_SIZE {
                let reinserted = self.insert(item, usize::MAX);
                debug_assert!(reinserted);
                break;
            }
            size = next_size;
            items.push(item);
        }
        if items.is_empty() {
            return None;
        }
        let body = encode_control_items(&items, version);
        debug_assert_eq!(body.len(), size.rpc_len());
        Some((body, items))
    }
}

#[derive(Clone, Debug, Default)]
struct ControlFrameSize {
    control_body: usize,
    ihave_topic: Option<String>,
    ihave_body: usize,
    iwant_body: usize,
}

impl ControlFrameSize {
    fn add(&mut self, item: &ControlItem, version: MeshsubVersion) {
        match item {
            ControlItem::Graft(topic) => {
                self.control_body += nested_field_len(bytes_field_len(topic.len()));
            }
            ControlItem::Prune { topic, backoff_ms } => {
                let mut body = bytes_field_len(topic.len());
                if version == MeshsubVersion::V11 {
                    let seconds = backoff_ms.saturating_add(999) / 1_000;
                    body += 1 + uvarint_len(seconds);
                }
                self.control_body += nested_field_len(body);
            }
            ControlItem::IHave { topic, id } => {
                if self.ihave_topic.as_deref() == Some(topic.as_str()) {
                    let old = nested_field_len(self.ihave_body);
                    self.ihave_body += bytes_field_len(id.len());
                    self.control_body += nested_field_len(self.ihave_body) - old;
                } else {
                    self.ihave_topic = Some(topic.clone());
                    self.ihave_body = bytes_field_len(topic.len()) + bytes_field_len(id.len());
                    self.control_body += nested_field_len(self.ihave_body);
                }
            }
            ControlItem::IWant(id) => {
                let old = (self.iwant_body != 0).then(|| nested_field_len(self.iwant_body));
                self.iwant_body += bytes_field_len(id.len());
                self.control_body += nested_field_len(self.iwant_body) - old.unwrap_or(0);
            }
        }
    }

    fn rpc_len(&self) -> usize {
        if self.control_body == 0 {
            0
        } else {
            nested_field_len(self.control_body)
        }
    }
}

fn bytes_field_len(len: usize) -> usize {
    1 + uvarint_len(len as u64) + len
}

fn nested_field_len(body_len: usize) -> usize {
    bytes_field_len(body_len)
}

fn encode_control_items(items: &[ControlItem], version: MeshsubVersion) -> Vec<u8> {
    let mut control = ControlMessage::default();
    for item in items {
        match item {
            ControlItem::Graft(topic) => control.graft.push(ControlGraft {
                topic_id: Some(topic.clone()),
            }),
            ControlItem::Prune { topic, backoff_ms } => control.prune.push(ControlPrune {
                topic_id: Some(topic.clone()),
                peers: Vec::new(),
                backoff: (version == MeshsubVersion::V11)
                    .then_some(backoff_ms.saturating_add(999) / 1_000),
            }),
            ControlItem::IHave { topic, id } => {
                if let Some(last) = control.ihave.last_mut()
                    && last.topic_id.as_deref() == Some(topic.as_str())
                {
                    last.message_ids.push(id.clone());
                } else {
                    control.ihave.push(ControlIHave {
                        topic_id: Some(topic.clone()),
                        message_ids: alloc::vec![id.clone()],
                    });
                }
            }
            ControlItem::IWant(id) => {
                if let Some(iwant) = control.iwant.first_mut() {
                    iwant.message_ids.push(id.clone());
                } else {
                    control.iwant.push(ControlIWant {
                        message_ids: alloc::vec![id.clone()],
                    });
                }
            }
        }
    }
    Rpc {
        subscriptions: Vec::new(),
        publish: Vec::new(),
        control: Some(control),
    }
    .encode()
}

#[derive(Clone, Debug)]
enum FrameCommit {
    Subscriptions(Vec<SubOpts>),
    Control(Vec<ControlItem>),
    Message,
}

#[derive(Clone, Debug, Default)]
enum SendState {
    #[default]
    Idle,
    Opening {
        token: GossipsubToken,
        since_ms: u64,
    },
    Negotiating {
        stream_id: StreamId,
        since_ms: u64,
    },
    /// Negotiated: everything here belongs to this stream and goes with it.
    Ready {
        stream_id: StreamId,
        version: MeshsubVersion,
        /// Subscription announcements owed on this stream: the full resync
        /// queued at negotiation, then each live diff.
        subscriptions: VecDeque<SubOpts>,
        in_flight: Option<InFlight>,
    },
}

/// The one frame awaiting its write result on a ready stream.
#[derive(Clone, Debug)]
struct InFlight {
    token: GossipsubToken,
    commit: FrameCommit,
    /// The unsent tail after a Full write. It is resent on
    /// `stream_writable`; the frame commits only once all of it has been
    /// accepted.
    blocked: Option<Bytes>,
}

impl SendState {
    fn establishment_since(&self) -> Option<u64> {
        match self {
            Self::Opening { since_ms, .. } | Self::Negotiating { since_ms, .. } => Some(*since_ms),
            Self::Idle | Self::Ready { .. } => None,
        }
    }

    /// The outbound stream this state is bound to, once one is open.
    fn stream_id(&self) -> Option<StreamId> {
        match self {
            Self::Negotiating { stream_id, .. } | Self::Ready { stream_id, .. } => Some(*stream_id),
            Self::Idle | Self::Opening { .. } => None,
        }
    }
}

#[derive(Debug, Default)]
struct PeerState {
    sender: SendState,
    pending_messages: VecDeque<Bytes>,
    acknowledged_topics: BTreeSet<String>,
    /// Recently acknowledged unsubscriptions replayed after stream reopen.
    /// Bounded by `max_topics_per_peer`; active subscriptions are derived
    /// from the agent's current topic set and need no history here.
    unsubscribe_tombstones: BTreeSet<String>,
    inbound: BTreeMap<StreamId, Vec<u8>>,
    remote_topics: BTreeSet<String>,
    advertised_version: Option<MeshsubVersion>,
    pending_control: ControlBuffer,
}

impl PeerState {
    fn queued_work(&self) -> usize {
        let in_flight_control = match &self.sender {
            SendState::Ready {
                in_flight:
                    Some(InFlight {
                        commit: FrameCommit::Control(items),
                        ..
                    }),
                ..
            } => items.len(),
            _ => 0,
        };
        self.pending_messages.len() + self.pending_control.len() + in_flight_control
    }

    fn record_unsubscribe(&mut self, topic: String, max_topics: usize) {
        self.unsubscribe_tombstones.insert(topic);
        while self.unsubscribe_tombstones.len() > max_topics {
            self.unsubscribe_tombstones.pop_first();
        }
    }
}

/// A deterministic, sans-I/O gossipsub router supporting meshsub v1.0 and
/// the v1.1 PRUNE backoff extension.
pub struct GossipsubAgent {
    keypair: Keypair,
    local_peer_id: PeerId,
    config: GossipsubConfig,
    actions: VecDeque<GossipsubAction>,
    events: VecDeque<GossipsubEvent>,
    topics: BTreeSet<String>,
    peers: BTreeMap<PeerId, PeerState>,
    /// Peers whose `remote_topics` contain each topic; no empty sets.
    topic_peers: BTreeMap<String, BTreeSet<PeerId>>,
    /// `(since_ms, peer)` for every peer whose sender is opening or
    /// negotiating, kept in step with `PeerState::sender` by `set_sender`.
    establishing: BTreeSet<(u64, PeerId)>,
    roles: BTreeMap<PeerId, BTreeMap<StreamId, StreamRole>>,
    mesh: BTreeMap<String, BTreeSet<PeerId>>,
    fanout: BTreeMap<String, BTreeSet<PeerId>>,
    fanout_last_pub: BTreeMap<String, u64>,
    /// Backoff expiry per topic and peer; no empty inner maps.
    backoff: BTreeMap<String, BTreeMap<PeerId, u64>>,
    mcache: MessageCache,
    seen: SeenCache,
    iwant_requested: BTreeSet<MessageId>,
    ihave_budget: BTreeMap<PeerId, usize>,
    iwant_served: BTreeMap<PeerId, usize>,
    next_heartbeat_ms: Option<u64>,
    next_token: u64,
    next_seqno: u64,
    rng: SplitMix64,
}

impl GossipsubAgent {
    /// Validates `config` and creates a router. `initial_seqno` must not
    /// repeat across restarts; `entropy_seed` controls deterministic peer
    /// selection.
    pub fn new(
        keypair: impl Into<Keypair>,
        config: GossipsubConfig,
        initial_seqno: u64,
        entropy_seed: u64,
    ) -> Result<Self, GossipsubConfigError> {
        config.validate()?;
        let keypair = keypair.into();
        let local_peer_id = keypair.peer_id();
        let mcache = MessageCache::new(config.mcache_len, config.max_mcache_messages);
        Ok(Self {
            keypair,
            local_peer_id,
            config,
            actions: VecDeque::new(),
            events: VecDeque::new(),
            topics: BTreeSet::new(),
            peers: BTreeMap::new(),
            topic_peers: BTreeMap::new(),
            establishing: BTreeSet::new(),
            roles: BTreeMap::new(),
            mesh: BTreeMap::new(),
            fanout: BTreeMap::new(),
            fanout_last_pub: BTreeMap::new(),
            backoff: BTreeMap::new(),
            mcache,
            seen: SeenCache::default(),
            iwant_requested: BTreeSet::new(),
            ihave_budget: BTreeMap::new(),
            iwant_served: BTreeMap::new(),
            next_heartbeat_ms: None,
            next_token: 0,
            next_seqno: initial_seqno,
            rng: SplitMix64::new(entropy_seed),
        })
    }

    /// The peer id this agent publishes as. Exposed for test support.
    #[doc(hidden)]
    pub fn local_peer_id(&self) -> &PeerId {
        &self.local_peer_id
    }

    /// Current mesh peers for `topic`, in deterministic peer-id order.
    /// Exposed for test support.
    #[doc(hidden)]
    pub fn mesh_peers(&self, topic: &str) -> Vec<PeerId> {
        self.mesh
            .get(topic)
            .map(|peers| peers.iter().cloned().collect())
            .unwrap_or_default()
    }

    /// Joins a topic and immediately promotes already-known eligible peers.
    pub fn subscribe(&mut self, topic: &str, now_ms: u64) -> Result<bool, TopicError> {
        validate_topic(topic)?;
        if !self.topics.insert(String::from(topic)) {
            return Ok(false);
        }

        let mut selected = self.fanout.remove(topic).unwrap_or_default();
        selected.retain(|peer| self.peer_is_eligible(peer, topic, now_ms));
        if selected.len() > self.config.d {
            let keep = self.select_peers(selected.iter().cloned().collect(), self.config.d);
            selected = keep.into_iter().collect();
        }
        if selected.len() < self.config.d {
            let candidates = self
                .eligible_topic_peers(topic, now_ms)
                .into_iter()
                .filter(|peer| !selected.contains(peer))
                .collect();
            for peer in self.select_peers(candidates, self.config.d - selected.len()) {
                selected.insert(peer);
            }
        }
        self.fanout_last_pub.remove(topic);
        let mut joined = BTreeSet::new();
        for peer in selected {
            if self.queue_control(&peer, ControlItem::Graft(String::from(topic)), now_ms) {
                joined.insert(peer);
            }
        }
        self.mesh.insert(String::from(topic), joined);
        self.drive_all_senders(now_ms);
        Ok(true)
    }

    /// Leaves a topic and PRUNEs every current mesh member.
    pub fn unsubscribe(&mut self, topic: &str, now_ms: u64) -> bool {
        if !self.topics.remove(topic) {
            return false;
        }
        let peers = self.mesh.remove(topic).unwrap_or_default();
        for peer in peers {
            self.record_backoff(topic, &peer, self.config.unsubscribe_backoff_ms, now_ms);
            self.queue_control(
                &peer,
                ControlItem::Prune {
                    topic: String::from(topic),
                    backoff_ms: self.config.unsubscribe_backoff_ms,
                },
                now_ms,
            );
        }
        self.drive_all_senders(now_ms);
        true
    }

    /// Publishes a signed message using mesh, empty-mesh fallback, or fanout.
    pub fn publish(&mut self, topic: &str, data: Vec<u8>, now_ms: u64) -> Result<(), PublishError> {
        self.arm_heartbeat(now_ms);
        validate_topic(topic).map_err(PublishError::Topic)?;

        let recipients = if self.topics.contains(topic) {
            let mesh = self.mesh.get(topic).cloned().unwrap_or_default();
            if mesh.is_empty() {
                let candidates = self.eligible_topic_peers(topic, now_ms);
                self.select_peers(candidates, self.config.d)
            } else {
                mesh.into_iter().collect()
            }
        } else {
            self.select_fanout(topic, now_ms)
        };
        if recipients.iter().any(|peer| {
            self.peers.get(peer).is_some_and(|state| {
                state.pending_messages.len() >= self.config.max_pending_per_peer
            })
        }) {
            return Err(PublishError::Backpressure);
        }

        let seqno = self.next_seqno;
        let message = RawMessage::build_signed(&self.keypair, topic, data, seqno)?;
        let frame: Bytes = encode_publish_frame(&message)
            .ok_or(PublishError::TooLarge)?
            .into();
        self.next_seqno = self.next_seqno.wrapping_add(1);
        let id = message_id(&self.local_peer_id.to_bytes(), &seqno.to_be_bytes());
        self.seen.insert(
            seen_message_id(&self.local_peer_id.to_bytes(), &seqno.to_be_bytes(), true),
            now_ms,
            self.config.seen_ttl_ms,
            self.config.max_seen_messages,
        );
        self.mcache
            .put(id, message, alloc::vec![String::from(topic)]);

        for peer in recipients {
            if let Some(state) = self.peers.get_mut(&peer) {
                state.pending_messages.push_back(frame.clone());
            }
            self.drive_sender(&peer, now_ms);
        }
        Ok(())
    }

    /// Feeds one swarm event. Returns whether this agent owns the event.
    pub fn handle_event(&mut self, event: &SwarmEvent, now_ms: u64) -> bool {
        self.arm_heartbeat(now_ms);
        match event {
            SwarmEvent::ConnectionReplaced { peer_id, .. } => {
                self.on_connection_replaced(peer_id);
                false
            }
            SwarmEvent::ConnectionClosed { peer_id, .. } => {
                self.remove_peer(peer_id, "connection closed");
                false
            }
            SwarmEvent::PeerReady {
                peer_id, protocols, ..
            } => {
                let version = if protocols.iter().any(|p| p == MESHSUB_PROTOCOL_ID_V11) {
                    Some(MeshsubVersion::V11)
                } else if protocols.iter().any(|p| p == MESHSUB_PROTOCOL_ID_V10) {
                    Some(MeshsubVersion::V10)
                } else {
                    None
                };
                if let Some(version) = version {
                    self.peers.entry(*peer_id).or_default().advertised_version = Some(version);
                    self.drive_sender(peer_id, now_ms);
                }
                false
            }
            SwarmEvent::StreamWritable {
                peer_id, stream_id, ..
            } => self.stream_writable(peer_id, *stream_id),
            SwarmEvent::StreamReady {
                peer_id,
                stream_id,
                protocol_id,
                initiated_locally,
                ..
            } => self.on_stream_ready(peer_id, *stream_id, protocol_id, *initiated_locally, now_ms),
            SwarmEvent::StreamData {
                peer_id,
                stream_id,
                data,
                ..
            } => self.on_stream_data(peer_id, *stream_id, data, now_ms),
            SwarmEvent::StreamRemoteWriteClosed {
                peer_id, stream_id, ..
            } => self.on_remote_write_closed(peer_id, *stream_id),
            SwarmEvent::StreamWriteStopped {
                peer_id, stream_id, ..
            } => self.on_write_stopped(peer_id, *stream_id),
            SwarmEvent::StreamClosed {
                peer_id, stream_id, ..
            } => self.on_stream_closed(peer_id, *stream_id),
            _ => false,
        }
    }

    /// Echoes a synchronous stream-write result.
    pub fn send_result(
        &mut self,
        peer: &PeerId,
        stream_id: StreamId,
        token: GossipsubToken,
        result: Result<(), String>,
        now_ms: u64,
    ) {
        let Some(SendState::Ready {
            stream_id: expected,
            in_flight,
            ..
        }) = self.peers.get_mut(peer).map(|state| &mut state.sender)
        else {
            return;
        };
        if *expected != stream_id {
            return;
        }
        let Some(InFlight { commit, .. }) = in_flight.take_if(|frame| frame.token == token) else {
            return;
        };
        match result {
            Ok(()) => {
                self.commit_frame(peer, commit);
                self.drive_sender(peer, now_ms);
            }
            Err(reason) => {
                self.restore_commit(peer, commit);
                self.actions.push_back(GossipsubAction::ResetStream {
                    peer: *peer,
                    stream_id,
                });
                self.set_sender(peer, SendState::Idle);
                self.events.push_back(GossipsubEvent::OutboundFailure {
                    peer: *peer,
                    reason: format!("send failed: {reason}"),
                });
            }
        }
    }

    /// Echoes a write the stream accepted only in part.
    ///
    /// The frame stays in flight with `unsent` held until the stream's
    /// [`SwarmEvent::StreamWritable`] reaches [`handle_event`](Self::handle_event);
    /// nothing else is sent to the peer meanwhile, so its queue limits apply.
    pub fn send_full(
        &mut self,
        peer: &PeerId,
        stream_id: StreamId,
        token: GossipsubToken,
        unsent: Bytes,
    ) {
        if let Some(state) = self.peers.get_mut(peer)
            && let SendState::Ready {
                stream_id: expected,
                in_flight: Some(frame),
                ..
            } = &mut state.sender
            && *expected == stream_id
            && frame.token == token
        {
            frame.blocked = Some(unsent);
        }
    }

    /// Resends a held tail on the stream's Writable. Returns whether the
    /// stream is this agent's outbound stream to `peer`.
    fn stream_writable(&mut self, peer: &PeerId, stream_id: StreamId) -> bool {
        let token = self.allocate_token();
        let Some(state) = self.peers.get_mut(peer) else {
            return false;
        };
        let SendState::Ready {
            stream_id: expected,
            in_flight,
            ..
        } = &mut state.sender
        else {
            return false;
        };
        if *expected != stream_id {
            return false;
        }
        let Some(frame) = in_flight else {
            return true;
        };
        let Some(data) = frame.blocked.take() else {
            return true;
        };
        frame.token = token;
        self.actions.push_back(GossipsubAction::SendStream {
            token,
            peer: *peer,
            stream_id,
            data,
        });
        true
    }

    /// Echoes an outbound open result.
    pub fn stream_open_result(
        &mut self,
        peer: &PeerId,
        token: GossipsubToken,
        result: Result<StreamId, String>,
        _now_ms: u64,
    ) {
        let current = self.peers.get(peer).is_some_and(|state| {
            matches!(&state.sender, SendState::Opening { token: expected, .. } if *expected == token)
        });
        if !current {
            if let Ok(stream_id) = result {
                self.reject_stream(peer, stream_id);
            }
            return;
        }
        let since_ms = match &self.peers.get(peer).expect("checked").sender {
            SendState::Opening { since_ms, .. } => *since_ms,
            _ => return,
        };
        match result {
            Ok(stream_id) => {
                self.set_sender(
                    peer,
                    SendState::Negotiating {
                        stream_id,
                        since_ms,
                    },
                );
                self.roles
                    .entry(*peer)
                    .or_default()
                    .insert(stream_id, StreamRole::Outbound);
            }
            Err(reason) => {
                self.set_sender(peer, SendState::Idle);
                self.events.push_back(GossipsubEvent::OutboundFailure {
                    peer: *peer,
                    reason: format!("open failed: {reason}"),
                });
            }
        }
    }

    /// Advances establishment timeouts and due heartbeats.
    pub fn handle_tick(&mut self, now_ms: u64) {
        let was_unarmed = self.next_heartbeat_ms.is_none();
        self.arm_heartbeat(now_ms);
        self.seen.gc(now_ms);

        let mut timed_out: Vec<PeerId> = self
            .establishing
            .iter()
            .take_while(|(since, _)| now_ms.saturating_sub(*since) >= self.config.send_timeout_ms)
            .map(|(_, peer)| *peer)
            .collect();
        timed_out.sort_unstable();
        for peer in timed_out {
            let stream = self
                .set_sender(&peer, SendState::Idle)
                .and_then(|closed| closed.stream_id());
            if let Some(stream_id) = stream {
                self.reject_stream(&peer, stream_id);
            }
            self.events.push_back(GossipsubEvent::OutboundFailure {
                peer,
                reason: "stream establishment timed out".to_string(),
            });
        }

        if !was_unarmed && self.next_heartbeat_ms.is_some_and(|due| now_ms >= due) {
            self.heartbeat(now_ms);
            self.next_heartbeat_ms = Some(now_ms.saturating_add(self.config.heartbeat_interval_ms));
        }
    }

    /// Next action for the driver.
    pub fn poll_action(&mut self) -> Option<GossipsubAction> {
        self.actions.pop_front()
    }

    /// Next application event.
    pub fn poll_event(&mut self) -> Option<GossipsubEvent> {
        self.events.pop_front()
    }

    /// When the next timer is due, as an absolute monotonic deadline; `None`
    /// when nothing is armed. Overdue timers keep their past value.
    pub fn next_deadline(&self, _now: Now) -> Option<Deadline> {
        let mut due = self.next_heartbeat_ms;
        if let Some(expiry) = self.seen.next_expiry() {
            due = Some(due.map_or(expiry, |current| current.min(expiry)));
        }
        if let Some((since, _)) = self.establishing.first() {
            let expiry = since.saturating_add(self.config.send_timeout_ms);
            due = Some(due.map_or(expiry, |current| current.min(expiry)));
        }
        due.map(Deadline::from_millis)
    }

    /// Whether this agent owns a stream lifecycle.
    pub fn owns_stream(&self, peer: &PeerId, stream_id: StreamId) -> bool {
        self.roles
            .get(peer)
            .is_some_and(|streams| streams.contains_key(&stream_id))
    }

    fn arm_heartbeat(&mut self, now_ms: u64) {
        if self.next_heartbeat_ms.is_none() {
            self.next_heartbeat_ms = Some(now_ms.saturating_add(self.config.heartbeat_interval_ms));
        }
    }

    /// Hands a known peer over to its replacement connection: every stream,
    /// queued item, and the advertised version belonged to the old
    /// connection, so they are dropped (with the usual aggregated failure)
    /// while the peer stays known and backoff survives. Sends stay paused
    /// until `PeerReady` for the new connection picks the version again; the
    /// next outbound stream then re-announces subscriptions.
    ///
    /// Undrained actions for the peer go too: they target the old
    /// connection's streams (by peer-scoped id) or open with its version.
    fn on_connection_replaced(&mut self, peer: &PeerId) {
        if self.peers.contains_key(peer) {
            self.remove_peer(peer, "connection replaced");
            self.peers.insert(*peer, PeerState::default());
        }
        self.actions.retain(|action| match action {
            GossipsubAction::OpenStream { peer: p, .. }
            | GossipsubAction::SendStream { peer: p, .. }
            | GossipsubAction::CloseStreamWrite { peer: p, .. }
            | GossipsubAction::ResetStream { peer: p, .. }
            | GossipsubAction::AckStream { peer: p, .. } => p != peer,
        });
    }

    /// Drops everything known about `peer` except its backoff, reporting its
    /// dropped queued work and one `PeerUnsubscribed` per topic it announced:
    /// those subscriptions lapse with the connection that carried them.
    fn remove_peer(&mut self, peer: &PeerId, cause: &str) {
        if let Some(state) = self.peers.remove(peer) {
            if let Some(since) = state.sender.establishment_since() {
                self.establishing.remove(&(since, *peer));
            }
            for topic in &state.remote_topics {
                self.unindex_topic_peer(topic, peer);
            }
            let dropped = state.queued_work();
            if dropped > 0 {
                self.events.push_back(GossipsubEvent::OutboundFailure {
                    peer: *peer,
                    reason: format!("{cause}; dropped {dropped} queued items"),
                });
            }
            for topic in state.remote_topics {
                self.events
                    .push_back(GossipsubEvent::PeerUnsubscribed { peer: *peer, topic });
            }
        }
        self.roles.remove(peer);
        self.ihave_budget.remove(peer);
        self.iwant_served.remove(peer);
        for peers in self.mesh.values_mut() {
            peers.remove(peer);
        }
        for peers in self.fanout.values_mut() {
            peers.remove(peer);
        }
    }

    fn on_stream_ready(
        &mut self,
        peer: &PeerId,
        stream_id: StreamId,
        protocol_id: &str,
        initiated_locally: bool,
        now_ms: u64,
    ) -> bool {
        let Some(version) = MeshsubVersion::from_protocol_id(protocol_id) else {
            return self.owns_stream(peer, stream_id);
        };
        if initiated_locally {
            let ours = self.peers.get(peer).is_some_and(|state| {
                matches!(&state.sender, SendState::Negotiating { stream_id: expected, .. } if *expected == stream_id)
            });
            if !ours {
                return self.owns_stream(peer, stream_id);
            }
            if let Some(state) = self.peers.get(peer) {
                let announce = self.topics.iter().map(|topic| (true, topic));
                let withdraw = state
                    .unsubscribe_tombstones
                    .difference(&self.topics)
                    .map(|topic| (false, topic));
                let subscriptions = announce
                    .chain(withdraw)
                    .map(|(subscribe, topic)| SubOpts {
                        subscribe: Some(subscribe),
                        topic_id: Some(topic.clone()),
                    })
                    .collect();
                self.set_sender(
                    peer,
                    SendState::Ready {
                        stream_id,
                        version,
                        subscriptions,
                        in_flight: None,
                    },
                );
            }
            self.drive_sender(peer, now_ms);
            return true;
        }

        let state = self.peers.entry(*peer).or_default();
        if state.inbound.len() >= self.config.max_inbound_streams_per_peer {
            self.events.push_back(GossipsubEvent::ProtocolViolation {
                peer: *peer,
                reason: "too many concurrent inbound streams".to_string(),
            });
            self.reject_stream(peer, stream_id);
            return true;
        }
        state.inbound.insert(stream_id, Vec::new());
        self.roles
            .entry(*peer)
            .or_default()
            .insert(stream_id, StreamRole::Inbound);
        true
    }

    /// Reads an inbound stream's bytes into whole frames and acknowledges
    /// what it consumed: bytes of decoded frames, and anything discarded.
    /// A partial frame stays unacknowledged until it completes; frames are
    /// far smaller than a receive window, so that never stalls the peer.
    fn on_stream_data(
        &mut self,
        peer: &PeerId,
        stream_id: StreamId,
        data: &[u8],
        now_ms: u64,
    ) -> bool {
        match self.role(peer, stream_id) {
            Some(StreamRole::Inbound) => {}
            Some(_) => {
                self.ack(peer, stream_id, data.len());
                return true;
            }
            None => return false,
        }
        let before = self.inbound_buffered(peer, stream_id);
        self.read_frames(peer, stream_id, data, now_ms);
        let after = self.inbound_buffered(peer, stream_id);
        self.ack(peer, stream_id, (before + data.len()).saturating_sub(after));
        true
    }

    /// Bytes of an unfinished frame held for an inbound stream.
    fn inbound_buffered(&self, peer: &PeerId, stream_id: StreamId) -> usize {
        self.peers
            .get(peer)
            .and_then(|state| state.inbound.get(&stream_id))
            .map_or(0, Vec::len)
    }

    fn ack(&mut self, peer: &PeerId, stream_id: StreamId, bytes: usize) {
        if bytes != 0 {
            self.actions.push_back(GossipsubAction::AckStream {
                peer: *peer,
                stream_id,
                bytes,
            });
        }
    }

    /// Appends `data` to the stream's buffer and processes every whole frame.
    fn read_frames(&mut self, peer: &PeerId, stream_id: StreamId, data: &[u8], now_ms: u64) {
        const CAP: usize = MAX_RPC_SIZE + MAX_PREFIX_LEN;
        let mut offset = 0;
        while offset < data.len() {
            let Some(buf) = self
                .peers
                .get_mut(peer)
                .and_then(|state| state.inbound.get_mut(&stream_id))
            else {
                return;
            };
            let room = CAP.saturating_sub(buf.len());
            if room == 0 {
                self.violation_reset(peer, stream_id, "inbound buffer overflow");
                return;
            }
            let take = room.min(data.len() - offset);
            let end = offset + take;
            let Some(chunk) = data.get(offset..end) else {
                return;
            };
            buf.extend_from_slice(chunk);
            offset = end;

            let mut head = 0;
            while let Some(step) = self.take_frame(peer, stream_id, &mut head) {
                match step {
                    Ok(payload) => match Rpc::decode(&payload) {
                        Ok(rpc) => {
                            if !self.process_rpc(peer, stream_id, rpc, now_ms) {
                                return;
                            }
                        }
                        Err(error) => {
                            self.violation_reset(
                                peer,
                                stream_id,
                                &format!("malformed RPC: {error}"),
                            );
                            return;
                        }
                    },
                    Err(reason) => {
                        self.violation_reset(peer, stream_id, &reason);
                        return;
                    }
                }
            }
            if head > 0
                && let Some(buf) = self
                    .peers
                    .get_mut(peer)
                    .and_then(|state| state.inbound.get_mut(&stream_id))
            {
                buf.drain(..head);
            }
        }
    }

    fn take_frame(
        &mut self,
        peer: &PeerId,
        stream_id: StreamId,
        head: &mut usize,
    ) -> Option<Result<Vec<u8>, String>> {
        let buf = self.peers.get_mut(peer)?.inbound.get_mut(&stream_id)?;
        let tail = buf.get(*head..)?;
        match decode_frame(tail) {
            FrameDecode::Complete { payload, consumed } => {
                let payload = payload.to_vec();
                *head += consumed;
                Some(Ok(payload))
            }
            FrameDecode::Incomplete => None,
            FrameDecode::TooLarge { len } => Some(Err(format!("frame of {len} bytes"))),
            FrameDecode::Error(error) => Some(Err(format!("malformed frame: {error}"))),
        }
    }

    fn on_remote_write_closed(&mut self, peer: &PeerId, stream_id: StreamId) -> bool {
        match self.role(peer, stream_id) {
            Some(StreamRole::Inbound) => {}
            Some(_) => return true,
            None => return false,
        }
        let leftover = self
            .peers
            .get_mut(peer)
            .and_then(|state| state.inbound.remove(&stream_id))
            .is_some_and(|buf| !buf.is_empty());
        if leftover {
            self.violation_reset(peer, stream_id, "EOF inside a frame");
        } else {
            self.actions.push_back(GossipsubAction::CloseStreamWrite {
                peer: *peer,
                stream_id,
            });
        }
        true
    }

    /// The peer refused our writes. An outbound stream can no longer carry
    /// RPCs, so it is reset and its `StreamClosed` recovers the sender;
    /// inbound and rejected streams are never written to.
    fn on_write_stopped(&mut self, peer: &PeerId, stream_id: StreamId) -> bool {
        match self.role(peer, stream_id) {
            Some(StreamRole::Outbound) => {
                self.actions.push_back(GossipsubAction::ResetStream {
                    peer: *peer,
                    stream_id,
                });
                true
            }
            Some(StreamRole::Inbound | StreamRole::Rejected) => true,
            None => false,
        }
    }

    fn on_stream_closed(&mut self, peer: &PeerId, stream_id: StreamId) -> bool {
        let Some(role) = self.role(peer, stream_id) else {
            return false;
        };
        if let Some(streams) = self.roles.get_mut(peer) {
            streams.remove(&stream_id);
            if streams.is_empty() {
                self.roles.remove(peer);
            }
        }
        match role {
            StreamRole::Outbound => {
                let bound = self
                    .peers
                    .get(peer)
                    .is_some_and(|state| state.sender.stream_id() == Some(stream_id));
                let closed = if bound {
                    self.set_sender(peer, SendState::Idle)
                } else {
                    None
                };
                match closed {
                    Some(SendState::Ready {
                        in_flight: Some(frame),
                        ..
                    }) => self.restore_commit(peer, frame.commit),
                    Some(SendState::Negotiating { .. }) => {
                        self.events.push_back(GossipsubEvent::OutboundFailure {
                            peer: *peer,
                            reason: "stream closed during negotiation".to_string(),
                        });
                    }
                    _ => {}
                }
            }
            StreamRole::Inbound => {
                let unfinished = self
                    .peers
                    .get_mut(peer)
                    .and_then(|state| state.inbound.remove(&stream_id))
                    .map_or(0, |buffer| buffer.len());
                self.ack(peer, stream_id, unfinished);
            }
            StreamRole::Rejected => {}
        }
        true
    }

    fn process_rpc(&mut self, peer: &PeerId, stream_id: StreamId, rpc: Rpc, now_ms: u64) -> bool {
        let Some(added_topics) = self.apply_subscriptions(peer, stream_id, &rpc.subscriptions)
        else {
            return false;
        };
        for message in rpc.publish {
            self.process_message(peer, message, now_ms);
        }
        if let Some(control) = rpc.control {
            self.process_control(peer, control, now_ms);
        }
        self.graft_new_subscriptions(peer, added_topics, now_ms);
        self.drive_sender(peer, now_ms);
        true
    }

    fn apply_subscriptions(
        &mut self,
        peer: &PeerId,
        stream_id: StreamId,
        subscriptions: &[SubOpts],
    ) -> Option<Vec<String>> {
        if subscriptions.is_empty() {
            return Some(Vec::new());
        }
        let Some(state) = self.peers.get_mut(peer) else {
            return Some(Vec::new());
        };
        let mut candidate = state.remote_topics.clone();
        let mut invalid = false;
        for sub in subscriptions {
            let (Some(subscribe), Some(topic)) = (sub.subscribe, sub.topic_id.as_ref()) else {
                continue;
            };
            if validate_topic(topic).is_err() {
                invalid = true;
                continue;
            }
            if subscribe {
                candidate.insert(topic.clone());
            } else {
                candidate.remove(topic);
            }
        }
        if candidate.len() > self.config.max_topics_per_peer {
            self.violation_reset(peer, stream_id, "subscription set exceeds the bound");
            return None;
        }
        let added: Vec<String> = candidate
            .difference(&state.remote_topics)
            .cloned()
            .collect();
        let removed: Vec<String> = state
            .remote_topics
            .difference(&candidate)
            .cloned()
            .collect();
        state.remote_topics = candidate;
        if invalid {
            self.events.push_back(GossipsubEvent::ProtocolViolation {
                peer: *peer,
                reason: "subscription entries with invalid topics skipped".to_string(),
            });
        }
        for topic in &added {
            self.topic_peers
                .entry(topic.clone())
                .or_default()
                .insert(*peer);
            self.events.push_back(GossipsubEvent::PeerSubscribed {
                peer: *peer,
                topic: topic.clone(),
            });
        }
        for topic in removed {
            self.unindex_topic_peer(&topic, peer);
            if let Some(mesh) = self.mesh.get_mut(&topic) {
                mesh.remove(peer);
            }
            if let Some(fanout) = self.fanout.get_mut(&topic) {
                fanout.remove(peer);
            }
            if let Some(state) = self.peers.get_mut(peer) {
                state.pending_control.remove_graft(&topic);
            }
            self.events
                .push_back(GossipsubEvent::PeerUnsubscribed { peer: *peer, topic });
        }
        Some(added)
    }

    fn graft_new_subscriptions(&mut self, peer: &PeerId, topics: Vec<String>, now_ms: u64) {
        for topic in topics {
            let should_graft = self.topics.contains(&topic)
                && self
                    .mesh
                    .get(&topic)
                    .is_none_or(|mesh| mesh.len() < self.config.d_low && !mesh.contains(peer))
                && self.peer_is_eligible(peer, &topic, now_ms);
            if should_graft && self.queue_control(peer, ControlItem::Graft(topic.clone()), now_ms) {
                self.mesh.entry(topic).or_default().insert(*peer);
            }
        }
    }

    fn process_control(&mut self, peer: &PeerId, control: ControlMessage, now_ms: u64) {
        for graft in control.graft {
            let Some(topic) = graft.topic_id else {
                continue;
            };
            if !self.topics.contains(&topic) {
                continue;
            }
            let remote_subscribed = self
                .peers
                .get(peer)
                .is_some_and(|state| state.remote_topics.contains(&topic));
            let (already_meshed, mesh_len) = self
                .mesh
                .get(&topic)
                .map(|mesh| (mesh.contains(peer), mesh.len()))
                .unwrap_or((false, 0));
            if already_meshed {
                continue;
            }
            if !remote_subscribed
                || self.is_backed_off(&topic, peer, now_ms)
                || mesh_len >= self.config.d_high
            {
                self.record_backoff(&topic, peer, self.config.prune_backoff_ms, now_ms);
                self.queue_control(
                    peer,
                    ControlItem::Prune {
                        topic,
                        backoff_ms: self.config.prune_backoff_ms,
                    },
                    now_ms,
                );
            } else {
                self.mesh.entry(topic).or_default().insert(*peer);
            }
        }
        for prune in control.prune {
            let Some(topic) = prune.topic_id else {
                continue;
            };
            if validate_topic(&topic).is_err() {
                continue;
            }
            if let Some(mesh) = self.mesh.get_mut(&topic) {
                mesh.remove(peer);
            }
            if let Some(state) = self.peers.get_mut(peer) {
                state.pending_control.remove_graft(&topic);
            }
            let supplied = prune.backoff.unwrap_or(0).saturating_mul(1_000);
            let backoff = if supplied == 0 {
                self.config.prune_backoff_ms
            } else {
                supplied.min(self.config.max_backoff_ms)
            };
            if self.topics.contains(&topic) || self.is_backed_off(&topic, peer, now_ms) {
                self.record_backoff(&topic, peer, backoff, now_ms);
            }
        }
        for ihave in control.ihave {
            let Some(topic) = ihave.topic_id.as_deref() else {
                continue;
            };
            if validate_topic(topic).is_err() || !self.topics.contains(topic) {
                continue;
            }
            let count = self.ihave_budget.entry(*peer).or_default();
            if *count >= self.config.max_ihave_messages_per_heartbeat {
                continue;
            }
            *count += 1;
            let mut requested = Vec::new();
            for id in ihave
                .message_ids
                .into_iter()
                .take(self.config.max_ihave_length)
            {
                if self.iwant_requested.len() >= self.config.max_iwant_ids_per_heartbeat {
                    break;
                }
                if self.seen.contains(&seen_message_id_from_wire(&id, true))
                    || self.iwant_requested.contains(&id)
                {
                    continue;
                }
                if !control_item_fits(&ControlItem::IWant(id.clone())) {
                    continue;
                }
                self.iwant_requested.insert(id.clone());
                requested.push(id);
            }
            for id in requested {
                self.queue_control(peer, ControlItem::IWant(id), now_ms);
            }
        }
        for iwant in control.iwant {
            for id in iwant.message_ids {
                let served = *self.iwant_served.get(peer).unwrap_or(&0);
                if served >= self.config.max_iwant_serves_per_heartbeat {
                    break;
                }
                let Some(frame) = self.mcache.get(&id).and_then(encode_publish_frame) else {
                    continue;
                };
                if self.queue_message(peer, frame.into()) {
                    *self.iwant_served.entry(*peer).or_default() += 1;
                }
            }
        }
    }

    fn process_message(&mut self, arrival: &PeerId, message: RawMessage, now_ms: u64) {
        let (dedup_from, dedup_seqno) = match message.source_and_seqno() {
            Ok(value) => value,
            Err(error) => {
                self.events.push_back(GossipsubEvent::ProtocolViolation {
                    peer: *arrival,
                    reason: format!("message rejected: {error}"),
                });
                return;
            }
        };
        let signed_claim = message.signature.is_some();
        let seen_id = seen_message_id(&dedup_from.to_bytes(), &dedup_seqno, signed_claim);
        if self.seen.contains(&seen_id) {
            return;
        }
        let (from, seqno, signed) =
            match message.verify(self.config.allow_unsigned, self.config.require_pq_auth) {
                Ok(value) => value,
                Err(error) => {
                    self.events.push_back(GossipsubEvent::ProtocolViolation {
                        peer: *arrival,
                        reason: format!("message rejected: {error}"),
                    });
                    return;
                }
            };
        debug_assert_eq!(from, dedup_from);
        debug_assert_eq!(seqno, dedup_seqno);
        debug_assert_eq!(signed, signed_claim);
        let id = message_id(&dedup_from.to_bytes(), &dedup_seqno);
        let interested_topics: Vec<String> = message
            .topic_ids
            .iter()
            .filter(|topic| self.topics.contains(*topic))
            .cloned()
            .collect();
        if interested_topics.is_empty() {
            return;
        }
        self.seen.insert(
            seen_id,
            now_ms,
            self.config.seen_ttl_ms,
            self.config.max_seen_messages,
        );
        self.events.push_back(GossipsubEvent::Message {
            from,
            topics: message.topic_ids.clone(),
            data: message.data.clone().unwrap_or_default(),
            seqno,
            signed,
        });

        let recipients: BTreeSet<PeerId> = interested_topics
            .iter()
            .filter_map(|topic| self.mesh.get(topic))
            .flatten()
            .filter(|peer| **peer != *arrival && **peer != from)
            .cloned()
            .collect();
        if let Some(frame) = encode_publish_frame(&message) {
            let frame = Bytes::from(frame);
            for peer in recipients {
                if self.queue_message(&peer, frame.clone()) {
                    self.drive_sender(&peer, now_ms);
                }
            }
        }
        self.mcache.put(id, message, interested_topics);
    }

    fn heartbeat(&mut self, now_ms: u64) {
        self.backoff.retain(|_, peers| {
            peers.retain(|_, expiry| *expiry > now_ms);
            !peers.is_empty()
        });
        self.ihave_budget.clear();
        self.iwant_served.clear();
        self.iwant_requested.clear();

        let expired_fanout: Vec<String> = self
            .fanout_last_pub
            .iter()
            .filter(|(_, last)| {
                self.config.fanout_ttl_ms == 0
                    || now_ms.saturating_sub(**last) >= self.config.fanout_ttl_ms
            })
            .map(|(topic, _)| topic.clone())
            .collect();
        for topic in expired_fanout {
            self.fanout.remove(&topic);
            self.fanout_last_pub.remove(&topic);
        }

        let topics: Vec<String> = self.topics.iter().cloned().collect();
        for topic in topics {
            let eligible: BTreeSet<PeerId> = self
                .eligible_topic_peers(&topic, now_ms)
                .into_iter()
                .collect();
            let mut current = self.mesh.remove(&topic).unwrap_or_default();
            let stripped: Vec<PeerId> = current.difference(&eligible).cloned().collect();
            current.retain(|peer| eligible.contains(peer));
            for peer in stripped {
                if self.queue_control(
                    &peer,
                    ControlItem::Prune {
                        topic: topic.clone(),
                        backoff_ms: self.config.prune_backoff_ms,
                    },
                    now_ms,
                ) {
                    self.record_backoff(&topic, &peer, self.config.prune_backoff_ms, now_ms);
                }
            }
            if current.len() < self.config.d_low {
                let candidates = eligible
                    .iter()
                    .filter(|peer| !current.contains(*peer))
                    .cloned()
                    .collect();
                for peer in
                    self.select_peers(candidates, self.config.d.saturating_sub(current.len()))
                {
                    if self.queue_control(&peer, ControlItem::Graft(topic.clone()), now_ms) {
                        current.insert(peer);
                    }
                }
            } else if current.len() > self.config.d_high {
                let retained: BTreeSet<PeerId> = self
                    .select_peers(current.iter().cloned().collect(), self.config.d)
                    .into_iter()
                    .collect();
                let pruned: Vec<PeerId> = current.difference(&retained).cloned().collect();
                for peer in pruned {
                    if self.queue_control(
                        &peer,
                        ControlItem::Prune {
                            topic: topic.clone(),
                            backoff_ms: self.config.prune_backoff_ms,
                        },
                        now_ms,
                    ) {
                        current.remove(&peer);
                        self.record_backoff(&topic, &peer, self.config.prune_backoff_ms, now_ms);
                    }
                }
            }
            self.mesh.insert(topic, current);
        }

        let fanout_topics: Vec<String> = self.fanout.keys().cloned().collect();
        for topic in fanout_topics {
            let eligible: BTreeSet<PeerId> = self
                .eligible_topic_peers(&topic, now_ms)
                .into_iter()
                .collect();
            let mut current = self.fanout.remove(&topic).unwrap_or_default();
            current.retain(|peer| eligible.contains(peer));
            if current.len() < self.config.d {
                let candidates = eligible
                    .iter()
                    .filter(|peer| !current.contains(*peer))
                    .cloned()
                    .collect();
                for peer in self.select_peers(candidates, self.config.d - current.len()) {
                    current.insert(peer);
                }
            }
            self.fanout.insert(topic, current);
        }

        let gossip_topics: Vec<String> = if self.config.d_lazy == 0 {
            Vec::new()
        } else {
            self.topic_peers.keys().cloned().collect()
        };
        for topic in gossip_topics {
            let ids = self.mcache.gossip_ids(&topic, self.config.mcache_gossip);
            if ids.is_empty() {
                continue;
            }
            let candidates = self.gossip_candidates(&topic);
            for peer in self.select_peers(candidates, self.config.d_lazy) {
                for id in ids.iter().take(self.config.max_ihave_length) {
                    self.queue_control(
                        &peer,
                        ControlItem::IHave {
                            topic: topic.clone(),
                            id: id.clone(),
                        },
                        now_ms,
                    );
                }
            }
        }
        self.mcache.shift();
        self.drive_all_senders(now_ms);
    }

    fn drive_all_senders(&mut self, now_ms: u64) {
        let peers: Vec<PeerId> = self.peers.keys().cloned().collect();
        for peer in peers {
            self.drive_sender(&peer, now_ms);
        }
    }

    fn drive_sender(&mut self, peer: &PeerId, now_ms: u64) {
        let Some(state) = self.peers.get(peer) else {
            return;
        };
        match (&state.sender, state.advertised_version) {
            (SendState::Idle, Some(version)) => {
                let token = self.allocate_token();
                self.set_sender(
                    peer,
                    SendState::Opening {
                        token,
                        since_ms: now_ms,
                    },
                );
                self.actions.push_back(GossipsubAction::OpenStream {
                    token,
                    peer: *peer,
                    protocol_id: String::from(version.protocol_id()),
                });
            }
            (
                SendState::Ready {
                    in_flight: None, ..
                },
                _,
            ) => self.emit_next_frame(peer),
            _ => {}
        }
    }

    /// Puts the next frame in flight on an idle ready stream: owed
    /// subscriptions first (the live diff is queued once the resync drains),
    /// then control, then the oldest message.
    fn emit_next_frame(&mut self, peer: &PeerId) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        let SendState::Ready {
            stream_id,
            version,
            subscriptions,
            in_flight: None,
        } = &mut state.sender
        else {
            return;
        };
        let (stream_id, version) = (*stream_id, *version);
        if subscriptions.is_empty() {
            let announce = self
                .topics
                .difference(&state.acknowledged_topics)
                .map(|topic| (true, topic));
            let withdraw = state
                .acknowledged_topics
                .difference(&self.topics)
                .map(|topic| (false, topic));
            subscriptions.extend(announce.chain(withdraw).map(|(subscribe, topic)| SubOpts {
                subscribe: Some(subscribe),
                topic_id: Some(topic.clone()),
            }));
        }

        let (frame, commit) = if !subscriptions.is_empty() {
            let mut batch = Vec::new();
            let mut body_len = 0;
            while let Some(next) = subscriptions.front() {
                let next_len = nested_field_len(next.encode().len());
                if body_len + next_len > MAX_RPC_SIZE {
                    break;
                }
                body_len += next_len;
                batch.extend(subscriptions.pop_front());
            }
            let body = Rpc {
                subscriptions: batch.clone(),
                publish: Vec::new(),
                control: None,
            }
            .encode();
            debug_assert_eq!(body.len(), body_len);
            (
                encode_frame(&body).into(),
                FrameCommit::Subscriptions(batch),
            )
        } else if let Some((body, items)) = state.pending_control.take_frame(version) {
            (encode_frame(&body).into(), FrameCommit::Control(items))
        } else if let Some(frame) = state.pending_messages.front() {
            (frame.clone(), FrameCommit::Message)
        } else {
            return;
        };
        let token = self.allocate_token();
        if let Some(state) = self.peers.get_mut(peer)
            && let SendState::Ready { in_flight, .. } = &mut state.sender
        {
            *in_flight = Some(InFlight {
                token,
                commit,
                blocked: None,
            });
        }
        self.actions.push_back(GossipsubAction::SendStream {
            token,
            peer: *peer,
            stream_id,
            data: frame,
        });
    }

    fn commit_frame(&mut self, peer: &PeerId, commit: FrameCommit) {
        let Some(state) = self.peers.get_mut(peer) else {
            return;
        };
        match commit {
            FrameCommit::Subscriptions(subscriptions) => {
                for sub in subscriptions {
                    let (Some(subscribe), Some(topic)) = (sub.subscribe, sub.topic_id) else {
                        continue;
                    };
                    if subscribe {
                        state.acknowledged_topics.insert(topic.clone());
                        state.unsubscribe_tombstones.remove(&topic);
                    } else {
                        state.acknowledged_topics.remove(&topic);
                        state.record_unsubscribe(topic, self.config.max_topics_per_peer);
                    }
                }
            }
            FrameCommit::Control(_) => {}
            FrameCommit::Message => {
                state.pending_messages.pop_front();
            }
        }
    }

    fn restore_commit(&mut self, peer: &PeerId, commit: FrameCommit) {
        if let FrameCommit::Control(items) = commit {
            let live: Vec<ControlItem> = items
                .into_iter()
                .filter(|item| match item {
                    ControlItem::Graft(topic) => {
                        self.mesh.get(topic).is_some_and(|mesh| mesh.contains(peer))
                    }
                    _ => true,
                })
                .collect();
            if let Some(state) = self.peers.get_mut(peer) {
                state
                    .pending_control
                    .restore_older(live, self.config.max_pending_per_peer);
            }
        }
    }

    fn queue_control(&mut self, peer: &PeerId, item: ControlItem, _now_ms: u64) -> bool {
        let Some(state) = self.peers.get_mut(peer) else {
            return false;
        };
        let topology = matches!(item, ControlItem::Graft(_) | ControlItem::Prune { .. });
        if state
            .pending_control
            .insert(item.clone(), self.config.max_pending_per_peer)
        {
            return true;
        }
        if topology
            && state.pending_control.evict_gossip()
            && state
                .pending_control
                .insert(item, self.config.max_pending_per_peer)
        {
            return true;
        }
        false
    }

    fn queue_message(&mut self, peer: &PeerId, frame: Bytes) -> bool {
        let Some(state) = self.peers.get_mut(peer) else {
            return false;
        };
        if state.pending_messages.len() >= self.config.max_pending_per_peer {
            self.events.push_back(GossipsubEvent::OutboundFailure {
                peer: *peer,
                reason: "outbound message dropped: queue is full".to_string(),
            });
            return false;
        }
        state.pending_messages.push_back(frame);
        true
    }

    fn select_fanout(&mut self, topic: &str, now_ms: u64) -> Vec<PeerId> {
        let reusable = self.config.fanout_ttl_ms != 0
            && self
                .fanout_last_pub
                .get(topic)
                .is_some_and(|last| now_ms.saturating_sub(*last) < self.config.fanout_ttl_ms);
        let mut peers = if reusable {
            self.fanout.remove(topic).unwrap_or_default()
        } else {
            BTreeSet::new()
        };
        peers.retain(|peer| self.peer_is_eligible(peer, topic, now_ms));
        if peers.len() < self.config.d {
            let candidates = self
                .eligible_topic_peers(topic, now_ms)
                .into_iter()
                .filter(|peer| !peers.contains(peer))
                .collect();
            for peer in self.select_peers(candidates, self.config.d - peers.len()) {
                peers.insert(peer);
            }
        }
        self.fanout.insert(String::from(topic), peers.clone());
        self.fanout_last_pub.insert(String::from(topic), now_ms);
        peers.into_iter().collect()
    }

    /// Replaces `peer`'s sender, keeping `establishing` in step. Returns
    /// the previous sender, or `None` for an unknown peer.
    fn set_sender(&mut self, peer: &PeerId, sender: SendState) -> Option<SendState> {
        let state = self.peers.get_mut(peer)?;
        let old_since = state.sender.establishment_since();
        let new_since = sender.establishment_since();
        if old_since != new_since {
            if let Some(since) = old_since {
                self.establishing.remove(&(since, *peer));
            }
            if let Some(since) = new_since {
                self.establishing.insert((since, *peer));
            }
        }
        Some(core::mem::replace(&mut state.sender, sender))
    }

    fn unindex_topic_peer(&mut self, topic: &str, peer: &PeerId) {
        if let Some(peers) = self.topic_peers.get_mut(topic) {
            peers.remove(peer);
            if peers.is_empty() {
                self.topic_peers.remove(topic);
            }
        }
    }

    /// Known subscribers of `topic` with an advertised version, in peer-id
    /// order.
    fn topic_subscribers<'a>(&'a self, topic: &str) -> impl Iterator<Item = &'a PeerId> + 'a {
        self.topic_peers
            .get(topic)
            .into_iter()
            .flatten()
            .filter(|peer| {
                self.peers
                    .get(*peer)
                    .is_some_and(|state| state.advertised_version.is_some())
            })
    }

    fn eligible_topic_peers(&self, topic: &str, now_ms: u64) -> Vec<PeerId> {
        self.topic_subscribers(topic)
            .filter(|peer| !self.is_backed_off(topic, peer, now_ms))
            .copied()
            .collect()
    }

    /// IHAVE candidates for `topic`: subscribers outside its mesh and fanout.
    fn gossip_candidates(&self, topic: &str) -> Vec<PeerId> {
        let mesh = self.mesh.get(topic);
        let fanout = self.fanout.get(topic);
        self.topic_subscribers(topic)
            .filter(|peer| {
                !mesh.is_some_and(|mesh| mesh.contains(*peer))
                    && !fanout.is_some_and(|fanout| fanout.contains(*peer))
            })
            .copied()
            .collect()
    }

    fn peer_is_eligible(&self, peer: &PeerId, topic: &str, now_ms: u64) -> bool {
        self.peers.get(peer).is_some_and(|state| {
            state.advertised_version.is_some()
                && state.remote_topics.contains(topic)
                && !self.is_backed_off(topic, peer, now_ms)
        })
    }

    fn select_peers(&mut self, mut peers: Vec<PeerId>, count: usize) -> Vec<PeerId> {
        for index in (1..peers.len()).rev() {
            let chosen = (self.rng.next() as usize) % (index + 1);
            peers.swap(index, chosen);
        }
        peers.truncate(count.min(peers.len()));
        peers
    }

    fn is_backed_off(&self, topic: &str, peer: &PeerId, now_ms: u64) -> bool {
        self.backoff
            .get(topic)
            .and_then(|peers| peers.get(peer))
            .is_some_and(|expiry| *expiry > now_ms)
    }

    fn record_backoff(&mut self, topic: &str, peer: &PeerId, duration_ms: u64, now_ms: u64) {
        let expiry = now_ms.saturating_add(duration_ms);
        let peers = match self.backoff.get_mut(topic) {
            Some(peers) => peers,
            None => self.backoff.entry(String::from(topic)).or_default(),
        };
        peers
            .entry(*peer)
            .and_modify(|current| *current = (*current).max(expiry))
            .or_insert(expiry);
    }

    fn allocate_token(&mut self) -> GossipsubToken {
        let token = GossipsubToken(self.next_token);
        self.next_token = self.next_token.wrapping_add(1);
        token
    }

    fn role(&self, peer: &PeerId, stream_id: StreamId) -> Option<StreamRole> {
        self.roles
            .get(peer)
            .and_then(|streams| streams.get(&stream_id))
            .copied()
    }

    fn reject_stream(&mut self, peer: &PeerId, stream_id: StreamId) {
        self.roles
            .entry(*peer)
            .or_default()
            .insert(stream_id, StreamRole::Rejected);
        self.actions.push_back(GossipsubAction::ResetStream {
            peer: *peer,
            stream_id,
        });
    }

    fn violation_reset(&mut self, peer: &PeerId, stream_id: StreamId, reason: &str) {
        if let Some(state) = self.peers.get_mut(peer) {
            state.inbound.remove(&stream_id);
        }
        self.events.push_back(GossipsubEvent::ProtocolViolation {
            peer: *peer,
            reason: reason.to_string(),
        });
        self.reject_stream(peer, stream_id);
    }
}

fn control_item_fits(item: &ControlItem) -> bool {
    encode_control_items(core::slice::from_ref(item), MeshsubVersion::V11).len() <= MAX_RPC_SIZE
}

fn validate_topic(topic: &str) -> Result<(), TopicError> {
    if topic.is_empty() {
        Err(TopicError::Empty)
    } else if topic.len() > MAX_TOPIC_LEN {
        Err(TopicError::TooLong)
    } else {
        Ok(())
    }
}

#[derive(Debug)]
struct SplitMix64(u64);

impl SplitMix64 {
    fn new(seed: u64) -> Self {
        Self(seed)
    }

    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut value = self.0;
        value = (value ^ (value >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        value = (value ^ (value >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        value ^ (value >> 31)
    }
}

#[cfg(test)]
mod tests {
    use minip2p_identity::Ed25519Keypair;

    use super::*;

    #[test]
    fn constructor_rejects_invalid_config() {
        let config = GossipsubConfig {
            heartbeat_interval_ms: 0,
            ..GossipsubConfig::default()
        };
        let error =
            GossipsubAgent::new(Ed25519Keypair::from_secret_key_bytes([1; 32]), config, 1, 2)
                .err()
                .expect("invalid config");
        assert_eq!(error.field, "heartbeat_interval_ms");
    }

    #[test]
    fn fanout_queues_share_one_framed_payload() {
        let mut agent = GossipsubAgent::new(
            Ed25519Keypair::from_secret_key_bytes([1; 32]),
            GossipsubConfig::default(),
            0,
            0,
        )
        .expect("default config");
        let first = Ed25519Keypair::from_secret_key_bytes([2; 32]).peer_id();
        let second = Ed25519Keypair::from_secret_key_bytes([3; 32]).peer_id();
        for peer in [first, second] {
            insert_peer(&mut agent, peer, &["topic"]);
        }

        agent
            .publish("topic", alloc::vec![7; 1024], 0)
            .expect("publish");

        let first_frame = agent.peers[&first]
            .pending_messages
            .front()
            .expect("first frame");
        let second_frame = agent.peers[&second]
            .pending_messages
            .front()
            .expect("second frame");
        assert!(core::ptr::eq(first_frame.as_ptr(), second_frame.as_ptr()));
    }

    #[test]
    fn in_flight_control_ownership_preserves_later_aliases() {
        let mut buffer = ControlBuffer::default();
        assert!(buffer.insert(ControlItem::Graft(String::from("topic")), usize::MAX));
        let (_, in_flight) = buffer.take_frame(MeshsubVersion::V11).unwrap();
        assert!(buffer.insert(ControlItem::Graft(String::from("topic")), usize::MAX));
        assert_eq!(buffer.len(), 1, "later alias remains independently queued");

        assert_eq!(buffer.restore_older(in_flight, usize::MAX), 0);
        assert_eq!(buffer.len(), 1);

        let (_, in_flight) = buffer.take_frame(MeshsubVersion::V11).unwrap();
        assert!(buffer.insert(
            ControlItem::Prune {
                topic: String::from("topic"),
                backoff_ms: 10_000,
            },
            usize::MAX,
        ));
        assert_eq!(buffer.restore_older(in_flight, usize::MAX), 0);
        let (body, _) = buffer.take_frame(MeshsubVersion::V11).unwrap();
        let control = Rpc::decode(&body).unwrap().control.unwrap();
        assert!(control.graft.is_empty());
        assert_eq!(control.prune.len(), 1, "later PRUNE supersedes GRAFT");
    }

    #[test]
    fn later_graft_cancels_pending_prune() {
        let mut buffer = ControlBuffer::default();
        assert!(buffer.insert(
            ControlItem::Prune {
                topic: String::from("topic"),
                backoff_ms: 10_000,
            },
            usize::MAX,
        ));
        assert!(buffer.insert(ControlItem::Graft(String::from("topic")), usize::MAX));

        let (body, _) = buffer.take_frame(MeshsubVersion::V11).unwrap();
        let control = Rpc::decode(&body).unwrap().control.unwrap();
        assert_eq!(control.graft.len(), 1);
        assert!(control.prune.is_empty());
    }

    #[test]
    fn control_buffer_is_bounded_and_topology_evicts_gossip() {
        let mut buffer = ControlBuffer::default();
        assert!(buffer.insert(ControlItem::IWant(vec![1]), 2));
        assert!(buffer.insert(ControlItem::IWant(vec![2]), 2));
        assert!(!buffer.insert(ControlItem::IWant(vec![3]), 2));
        assert!(buffer.evict_gossip());
        assert!(buffer.insert(ControlItem::Graft(String::from("topic")), 2));
        assert_eq!(buffer.len(), 2);
    }

    #[test]
    fn unsubscribe_tombstones_are_bounded() {
        let mut state = PeerState::default();
        state.record_unsubscribe(String::from("a"), 2);
        state.record_unsubscribe(String::from("b"), 2);
        state.record_unsubscribe(String::from("c"), 2);
        assert_eq!(state.unsubscribe_tombstones.len(), 2);
        assert!(!state.unsubscribe_tombstones.contains("a"));
    }

    #[test]
    fn oversized_control_buffer_splits_without_dropping_ids() {
        let mut buffer = ControlBuffer::default();
        for index in 0..3_000u32 {
            let mut id = alloc::vec![0xA5; 32];
            id[..4].copy_from_slice(&index.to_be_bytes());
            assert!(buffer.insert(ControlItem::IWant(id), usize::MAX));
        }

        let mut frames = 0;
        let mut ids = 0;
        while let Some((body, _)) = buffer.take_frame(MeshsubVersion::V11) {
            assert!(body.len() <= MAX_RPC_SIZE);
            let control = Rpc::decode(&body).unwrap().control.unwrap();
            ids += control
                .iwant
                .iter()
                .map(|iwant| iwant.message_ids.len())
                .sum::<usize>();
            frames += 1;
        }
        assert!(frames > 1);
        assert_eq!(ids, 3_000);
    }

    /// An agent plus one v1.1 peer that announced `topics`.
    fn agent_with_peer(topics: &[&str]) -> (GossipsubAgent, PeerId) {
        let mut agent = GossipsubAgent::new(
            Ed25519Keypair::from_secret_key_bytes([1; 32]),
            GossipsubConfig::default(),
            0,
            0,
        )
        .expect("default config");
        let peer = Ed25519Keypair::from_secret_key_bytes([2; 32]).peer_id();
        insert_peer(&mut agent, peer, topics);
        (agent, peer)
    }

    /// Adds a v1.1 peer that announced `topics` through the subscription
    /// path, so every index sees it.
    fn insert_peer(agent: &mut GossipsubAgent, peer: PeerId, topics: &[&str]) {
        agent.peers.insert(
            peer,
            PeerState {
                advertised_version: Some(MeshsubVersion::V11),
                ..PeerState::default()
            },
        );
        set_remote_topics(agent, &peer, topics, true);
    }

    fn set_remote_topics(agent: &mut GossipsubAgent, peer: &PeerId, topics: &[&str], on: bool) {
        let subscriptions: Vec<SubOpts> = topics
            .iter()
            .map(|topic| SubOpts {
                subscribe: Some(on),
                topic_id: Some(String::from(*topic)),
            })
            .collect();
        agent
            .apply_subscriptions(peer, StreamId::new(1), &subscriptions)
            .expect("within the topic bound");
    }

    /// Recomputes every derived index from `peers` and checks it matches.
    fn assert_indexes_consistent(agent: &GossipsubAgent) {
        let mut topic_peers: BTreeMap<String, BTreeSet<PeerId>> = BTreeMap::new();
        let mut establishing = BTreeSet::new();
        for (peer, state) in &agent.peers {
            for topic in &state.remote_topics {
                topic_peers.entry(topic.clone()).or_default().insert(*peer);
            }
            if let Some(since) = state.sender.establishment_since() {
                establishing.insert((since, *peer));
            }
        }
        assert_eq!(agent.topic_peers, topic_peers);
        assert_eq!(agent.establishing, establishing);
        assert!(agent.backoff.values().all(|peers| !peers.is_empty()));
    }

    #[test]
    fn topic_index_tracks_subscriptions_and_peer_lifecycle() {
        let (mut agent, first) = agent_with_peer(&["a", "b"]);
        let second = Ed25519Keypair::from_secret_key_bytes([3; 32]).peer_id();
        insert_peer(&mut agent, second, &["b"]);
        assert_indexes_consistent(&agent);
        assert_eq!(
            agent.eligible_topic_peers("b", 0),
            alloc::vec![first, second]
        );

        set_remote_topics(&mut agent, &first, &["a"], false);
        assert_indexes_consistent(&agent);
        assert!(!agent.topic_peers.contains_key("a"));

        agent.on_connection_replaced(&first);
        assert_indexes_consistent(&agent);
        assert_eq!(agent.topic_peers["b"], BTreeSet::from([second]));

        set_remote_topics(&mut agent, &first, &["c"], true);
        agent.remove_peer(&second, "connection closed");
        agent.remove_peer(&first, "connection closed");
        assert_indexes_consistent(&agent);
        assert!(agent.topic_peers.is_empty());
    }

    #[test]
    fn backoff_expiry_unblocks_and_drops_empty_topics() {
        let (mut agent, peer) = agent_with_peer(&["room"]);
        agent.record_backoff("room", &peer, 1_000, 0);
        agent.record_backoff("other", &peer, 5_000, 0);
        assert!(agent.is_backed_off("room", &peer, 999));
        assert!(!agent.is_backed_off("room", &peer, 1_000));

        agent.heartbeat(1_000);
        assert!(!agent.backoff.contains_key("room"));
        assert!(agent.is_backed_off("other", &peer, 1_000));
        assert_eq!(agent.eligible_topic_peers("room", 1_000), alloc::vec![peer]);

        agent.heartbeat(5_000);
        assert!(agent.backoff.is_empty());
    }

    #[test]
    fn establishing_index_follows_sender_transitions() {
        let (mut agent, first) = agent_with_peer(&[]);
        let second = Ed25519Keypair::from_secret_key_bytes([3; 32]).peer_id();
        insert_peer(&mut agent, second, &[]);
        let (lower, higher) = if first < second {
            (first, second)
        } else {
            (second, first)
        };
        let timeout = agent.config.send_timeout_ms;

        agent.drive_sender(&higher, 10);
        agent.drive_sender(&lower, 20);
        assert_indexes_consistent(&agent);
        assert_eq!(
            agent.next_deadline(Now::from_millis(0)),
            Some(Deadline::from_millis(10 + timeout))
        );

        let SendState::Opening { token, .. } = agent.peers[&higher].sender else {
            panic!("higher is opening");
        };
        let stream = StreamId::new(4);
        agent.stream_open_result(&higher, token, Ok(stream), 11);
        assert_indexes_consistent(&agent);
        assert_eq!(
            agent.next_deadline(Now::from_millis(0)),
            Some(Deadline::from_millis(10 + timeout))
        );

        assert!(agent.on_stream_ready(&higher, stream, MESHSUB_PROTOCOL_ID_V11, true, 12));
        assert_indexes_consistent(&agent);
        assert_eq!(
            agent.next_deadline(Now::from_millis(0)),
            Some(Deadline::from_millis(20 + timeout))
        );

        let third = Ed25519Keypair::from_secret_key_bytes([4; 32]).peer_id();
        insert_peer(&mut agent, third, &[]);
        let (first_due, second_due) = if lower < third {
            (lower, third)
        } else {
            (third, lower)
        };
        let earlier = if second_due == lower { 25 } else { 15 };
        agent.drive_sender(&third, earlier);
        while agent.poll_event().is_some() {}
        agent.handle_tick(25 + timeout);
        assert_indexes_consistent(&agent);
        assert!(matches!(agent.peers[&lower].sender, SendState::Idle));
        assert!(matches!(agent.peers[&third].sender, SendState::Idle));
        assert!(agent.establishing.is_empty());
        let mut timed_out_peers = Vec::new();
        while let Some(event) = agent.poll_event() {
            if let GossipsubEvent::OutboundFailure { peer, .. } = event {
                timed_out_peers.push(peer);
            }
        }
        assert_eq!(timed_out_peers, alloc::vec![first_due, second_due]);

        agent.drive_sender(&lower, 30);
        let SendState::Opening { token, .. } = agent.peers[&lower].sender else {
            panic!("lower is opening");
        };
        agent.stream_open_result(&lower, token, Err(String::from("refused")), 31);
        assert_indexes_consistent(&agent);

        agent.drive_sender(&lower, 40);
        let SendState::Opening { token, .. } = agent.peers[&lower].sender else {
            panic!("lower is opening");
        };
        let stream = StreamId::new(8);
        agent.stream_open_result(&lower, token, Ok(stream), 41);
        assert!(agent.on_stream_closed(&lower, stream));
        assert_indexes_consistent(&agent);

        agent.drive_sender(&lower, 50);
        agent.on_connection_replaced(&lower);
        assert_indexes_consistent(&agent);
        agent.drive_sender(&third, 60);
        agent.remove_peer(&third, "connection closed");
        assert_indexes_consistent(&agent);
        assert!(agent.establishing.is_empty());
    }

    fn prune(topic: &str, backoff_secs: u64) -> ControlMessage {
        ControlMessage {
            prune: alloc::vec![ControlPrune {
                topic_id: Some(String::from(topic)),
                peers: Vec::new(),
                backoff: Some(backoff_secs),
            }],
            ..ControlMessage::default()
        }
    }

    fn graft(topic: &str) -> ControlMessage {
        ControlMessage {
            graft: alloc::vec![ControlGraft {
                topic_id: Some(String::from(topic)),
            }],
            ..ControlMessage::default()
        }
    }

    #[test]
    fn prune_for_unjoined_topics_records_no_backoff() {
        let (mut agent, peer) = agent_with_peer(&["future"]);
        let topics: Vec<String> = (0..64).map(|index| format!("topic-{index}")).collect();
        let control = ControlMessage {
            prune: topics
                .iter()
                .chain(core::iter::once(&String::from("future")))
                .map(|topic| ControlPrune {
                    topic_id: Some(topic.clone()),
                    peers: Vec::new(),
                    backoff: Some(3_600),
                })
                .collect(),
            ..ControlMessage::default()
        };
        agent.process_control(&peer, control, 1);
        assert!(agent.backoff.is_empty());

        agent.subscribe("future", 2).unwrap();
        assert_eq!(agent.mesh_peers("future"), alloc::vec![peer]);
    }

    #[test]
    fn prune_for_joined_topic_blocks_regraft_until_backoff_expires() {
        let (mut agent, peer) = agent_with_peer(&["room"]);
        agent.subscribe("room", 0).unwrap();
        assert_eq!(agent.mesh_peers("room"), alloc::vec![peer]);

        agent.process_control(&peer, prune("room", 120), 1);
        assert!(agent.mesh_peers("room").is_empty());

        agent.process_control(&peer, graft("room"), 120_000);
        assert!(agent.mesh_peers("room").is_empty(), "GRAFT inside backoff");
        agent.process_control(&peer, graft("room"), 180_001);
        assert_eq!(agent.mesh_peers("room"), alloc::vec![peer]);
    }

    #[test]
    fn prune_after_unsubscribe_extends_existing_backoff() {
        let (mut agent, peer) = agent_with_peer(&["room"]);
        agent.subscribe("room", 0).unwrap();
        assert!(agent.unsubscribe("room", 1));
        let local = agent.config.unsubscribe_backoff_ms;

        agent.process_control(&peer, prune("room", 120), 2);
        agent.subscribe("room", 1 + local + 1).unwrap();
        assert!(
            agent.mesh_peers("room").is_empty(),
            "resubscribe must honour the longer remote backoff"
        );
    }

    #[test]
    fn inbound_prune_cancels_queued_graft() {
        let (mut agent, peer) = agent_with_peer(&["room"]);
        agent.subscribe("room", 0).unwrap();
        assert!(
            agent
                .peers
                .get(&peer)
                .is_some_and(|state| state.pending_control.graft.contains("room")),
            "GRAFT should be queued while sender has no ready stream"
        );

        agent.process_control(&peer, prune("room", 60), 1);
        assert!(agent.mesh_peers("room").is_empty());
        assert!(
            agent
                .peers
                .get(&peer)
                .is_some_and(|state| !state.pending_control.graft.contains("room")),
            "inbound PRUNE must drop queued GRAFT for the topic"
        );
    }

    #[test]
    fn remote_unsubscribe_cancels_queued_graft() {
        let (mut agent, peer) = agent_with_peer(&["room"]);
        agent.subscribe("room", 0).unwrap();
        assert!(
            agent
                .peers
                .get(&peer)
                .is_some_and(|state| state.pending_control.graft.contains("room"))
        );

        let subs = alloc::vec![SubOpts {
            subscribe: Some(false),
            topic_id: Some(String::from("room")),
        }];
        agent.apply_subscriptions(&peer, StreamId::new(1), &subs);
        assert!(agent.mesh_peers("room").is_empty());
        assert!(
            agent
                .peers
                .get(&peer)
                .is_some_and(|state| !state.pending_control.graft.contains("room")),
            "remote unsubscribe must drop queued GRAFT for the topic"
        );
    }

    #[test]
    fn failed_in_flight_graft_not_restored_after_prune() {
        let (mut agent, peer) = agent_with_peer(&["room"]);
        agent.subscribe("room", 0).unwrap();
        let (_, in_flight) = agent
            .peers
            .get_mut(&peer)
            .expect("peer present")
            .pending_control
            .take_frame(MeshsubVersion::V11)
            .expect("queued GRAFT frame");

        agent.process_control(&peer, prune("room", 60), 1);
        agent.restore_commit(&peer, FrameCommit::Control(in_flight));
        assert!(
            agent
                .peers
                .get(&peer)
                .is_some_and(|state| !state.pending_control.graft.contains("room")),
            "failed in-flight GRAFT must not be restored after peer left mesh"
        );
    }
}
