use std::collections::{BTreeMap, VecDeque};

use minip2p_core::{Bytes, Path, PeerId};
use minip2p_identity::Ed25519Keypair;
use minip2p_pubsub::{
    FrameDecode, GossipsubAction, GossipsubAgent, GossipsubConfig, GossipsubEvent, GossipsubToken,
    MESHSUB_PROTOCOL_ID_V11, PublishError, Rpc, decode_frame,
};
use minip2p_swarm::SwarmEvent;
use minip2p_transport::{ConnectionCloseReason, ConnectionId, StreamId};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World};

const NUM_NODES: usize = 5;
const TOPICS: [&str; 2] = ["t0", "t1"];
const NUM_TOPICS: usize = TOPICS.len();

const D_LOW: usize = 1;
const D: usize = 2;
const D_HIGH: usize = 2;
const D_LAZY: usize = 2;
const HEARTBEAT_INTERVAL_MS: u64 = 1_000;
const PRUNE_BACKOFF_MS: u64 = 5_000;
const UNSUBSCRIBE_BACKOFF_MS: u64 = 3_000;
const SEND_TIMEOUT_MS: u64 = 5_000;
const INITIAL_SEQNO: u64 = 1;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum GossipsubSimAction {
    Connect {
        a: usize,
        b: usize,
    },
    Disconnect {
        a: usize,
        b: usize,
    },
    ReplaceConn {
        a: usize,
        b: usize,
    },
    Subscribe {
        peer: usize,
        topic: usize,
    },
    Unsubscribe {
        peer: usize,
        topic: usize,
    },
    Publish {
        peer: usize,
        topic: usize,
    },
    Deliver {
        from: usize,
        to: usize,
        split_half: bool,
    },
    Backpressure {
        from: usize,
        to: usize,
    },
    DeliverWritable {
        from: usize,
        to: usize,
    },
    Tick {
        delta_ms: u64,
    },
    Quiesce,
}

#[derive(Clone, Debug)]
struct QueuedSend {
    token: GossipsubToken,
    stream_id: StreamId,
    data: Bytes,
    prunes: Vec<(usize, u64)>,
}

#[derive(Clone, Debug)]
struct BlockedSend {
    stream_id: StreamId,
    expected_tail: Bytes,
    prunes: Vec<(usize, u64)>,
}

#[derive(Default)]
struct DirState {
    in_flight: Option<QueuedSend>,
    blocked: Option<BlockedSend>,
    expecting_tail: Option<BlockedSend>,
}

struct StreamTrack {
    sender: usize,
    receiver: usize,
    delivered: usize,
    acked: usize,
    write_closed_sender: bool,
    write_closed_receiver: bool,
    closed: bool,
}

struct LinkState {
    conn_id: ConnectionId,
    ab: DirState,
    ba: DirState,
    streams: BTreeMap<StreamId, StreamTrack>,
}

impl LinkState {
    fn new(conn_id: ConnectionId) -> Self {
        Self {
            conn_id,
            ab: DirState::default(),
            ba: DirState::default(),
            streams: BTreeMap::new(),
        }
    }

    fn dir(&self, from: usize, to: usize) -> &DirState {
        if from < to { &self.ab } else { &self.ba }
    }

    fn dir_mut(&mut self, from: usize, to: usize) -> &mut DirState {
        if from < to {
            &mut self.ab
        } else {
            &mut self.ba
        }
    }
}

struct PublishedMsg {
    topic_idx: usize,
    data: Vec<u8>,
}

#[derive(Default)]
struct Violations {
    no_duplicate_delivery: Option<String>,
    sub_event_alternation: Option<String>,
    backoff_respected: Option<String>,
    wire_and_ack_soundness: Option<String>,
}

pub struct GossipsubNet {
    agents: Vec<GossipsubAgent>,
    peer_ids: [PeerId; NUM_NODES],
    peer_index: BTreeMap<PeerId, usize>,
    max_backoff_ms: u64,
    seen_ttl_ms: u64,
    now_ms: u64,
    next_conn_id: u64,
    next_stream_id: u64,
    backpressure_count: u64,
    links: BTreeMap<(usize, usize), LinkState>,
    local_subscribed: [[bool; NUM_TOPICS]; NUM_NODES],
    remote_subscribed: [[[bool; NUM_TOPICS]; NUM_NODES]; NUM_NODES],
    backoff_expiry: [[[u64; NUM_TOPICS]; NUM_NODES]; NUM_NODES],
    expected_next_seqno: [u64; NUM_NODES],
    published: BTreeMap<(PeerId, Vec<u8>), PublishedMsg>,
    seen_at: BTreeMap<(usize, PeerId, Vec<u8>), u64>,
    delivered_count: u64,
    violations: Violations,
}

fn sim_config() -> GossipsubConfig {
    GossipsubConfig {
        d_low: D_LOW,
        d: D,
        d_high: D_HIGH,
        d_lazy: D_LAZY,
        heartbeat_interval_ms: HEARTBEAT_INTERVAL_MS,
        prune_backoff_ms: PRUNE_BACKOFF_MS,
        unsubscribe_backoff_ms: UNSUBSCRIBE_BACKOFF_MS,
        send_timeout_ms: SEND_TIMEOUT_MS,
        ..GossipsubConfig::default()
    }
}

fn link_key(a: usize, b: usize) -> (usize, usize) {
    if a < b { (a, b) } else { (b, a) }
}

fn topic_index(topic: &str) -> Option<usize> {
    TOPICS.iter().position(|&t| t == topic)
}

impl GossipsubNet {
    fn new(seed: u64) -> Result<Self, Failure> {
        let cfg = sim_config();
        let max_backoff_ms = cfg.max_backoff_ms;
        let seen_ttl_ms = cfg.seen_ttl_ms;

        let mut agents = Vec::with_capacity(NUM_NODES);
        let mut peer_ids = Vec::with_capacity(NUM_NODES);
        let mut peer_index = BTreeMap::new();

        for i in 0..NUM_NODES {
            let kp = Ed25519Keypair::from_secret_key_bytes([(i as u8) + 1; 32]);
            let peer_id = kp.peer_id();
            let agent =
                GossipsubAgent::new(kp, cfg.clone(), INITIAL_SEQNO, seed.wrapping_add(i as u64))
                    .map_err(|err| Failure::assert("open", format!("invalid config: {err}")))?;
            peer_index.insert(peer_id, i);
            peer_ids.push(peer_id);
            agents.push(agent);
        }

        let peer_ids: [PeerId; NUM_NODES] = peer_ids.try_into().expect("NUM_NODES peer ids");

        Ok(Self {
            agents,
            peer_ids,
            peer_index,
            max_backoff_ms,
            seen_ttl_ms,
            now_ms: 0,
            next_conn_id: 1,
            next_stream_id: 1,
            backpressure_count: 0,
            links: BTreeMap::new(),
            local_subscribed: [[false; NUM_TOPICS]; NUM_NODES],
            remote_subscribed: [[[false; NUM_TOPICS]; NUM_NODES]; NUM_NODES],
            backoff_expiry: [[[0; NUM_TOPICS]; NUM_NODES]; NUM_NODES],
            expected_next_seqno: [INITIAL_SEQNO; NUM_NODES],
            published: BTreeMap::new(),
            seen_at: BTreeMap::new(),
            delivered_count: 0,
            violations: Violations::default(),
        })
    }

    fn is_connected(&self, a: usize, b: usize) -> bool {
        a != b && self.links.contains_key(&link_key(a, b))
    }

    fn has_in_flight(&self, from: usize, to: usize) -> bool {
        from != to
            && self
                .links
                .get(&link_key(from, to))
                .is_some_and(|link| link.dir(from, to).in_flight.is_some())
    }

    fn has_blocked(&self, from: usize, to: usize) -> bool {
        from != to
            && self
                .links
                .get(&link_key(from, to))
                .is_some_and(|link| link.dir(from, to).blocked.is_some())
    }

    fn pending_frame_count(&self) -> usize {
        self.links
            .values()
            .map(|l| usize::from(l.ab.in_flight.is_some()) + usize::from(l.ba.in_flight.is_some()))
            .sum()
    }

    fn blocked_link_count(&self) -> usize {
        self.links
            .values()
            .map(|l| usize::from(l.ab.blocked.is_some()) + usize::from(l.ba.blocked.is_some()))
            .sum()
    }

    fn total_subscriptions(&self) -> usize {
        self.local_subscribed
            .iter()
            .flatten()
            .filter(|&&sub| sub)
            .count()
    }

    fn record_backoff(&mut self, node: usize, remote: usize, topic: usize, duration_ms: u64) {
        let expiry = self.now_ms.saturating_add(duration_ms);
        let slot = &mut self.backoff_expiry[node][remote][topic];
        if expiry > *slot {
            *slot = expiry;
        }
    }

    fn set_wire_violation(&mut self, msg: String) {
        if self.violations.wire_and_ack_soundness.is_none() {
            self.violations.wire_and_ack_soundness = Some(msg);
        }
    }

    fn set_backoff_violation(&mut self, msg: String) {
        if self.violations.backoff_respected.is_none() {
            self.violations.backoff_respected = Some(msg);
        }
    }

    fn set_sub_violation(&mut self, msg: String) {
        if self.violations.sub_event_alternation.is_none() {
            self.violations.sub_event_alternation = Some(msg);
        }
    }

    fn set_delivery_violation(&mut self, msg: String) {
        if self.violations.no_duplicate_delivery.is_none() {
            self.violations.no_duplicate_delivery = Some(msg);
        }
    }

    fn apply(&mut self, action: GossipsubSimAction) {
        match action {
            GossipsubSimAction::Connect { a, b } => self.do_connect(a, b),
            GossipsubSimAction::Disconnect { a, b } => self.do_disconnect(a, b),
            GossipsubSimAction::ReplaceConn { a, b } => self.do_replace_conn(a, b),
            GossipsubSimAction::Subscribe { peer, topic } => self.do_subscribe(peer, topic),
            GossipsubSimAction::Unsubscribe { peer, topic } => self.do_unsubscribe(peer, topic),
            GossipsubSimAction::Publish { peer, topic } => self.do_publish(peer, topic),
            GossipsubSimAction::Deliver {
                from,
                to,
                split_half,
            } => self.do_deliver(from, to, split_half),
            GossipsubSimAction::Backpressure { from, to } => self.do_backpressure(from, to),
            GossipsubSimAction::DeliverWritable { from, to } => self.do_deliver_writable(from, to),
            GossipsubSimAction::Tick { delta_ms } => self.do_tick(delta_ms),
            GossipsubSimAction::Quiesce => self.do_quiesce(),
        }
    }

    fn do_connect(&mut self, a: usize, b: usize) {
        if a >= NUM_NODES || b >= NUM_NODES || a == b || self.is_connected(a, b) {
            return;
        }
        let conn_id = ConnectionId::new(self.next_conn_id);
        self.next_conn_id += 1;
        self.links.insert(link_key(a, b), LinkState::new(conn_id));

        let protocols = vec![MESHSUB_PROTOCOL_ID_V11.to_owned()];
        self.agents[a].handle_event(
            &SwarmEvent::PeerReady {
                peer_id: self.peer_ids[b],
                conn_id,
                protocols: protocols.clone(),
            },
            self.now_ms,
        );
        self.agents[b].handle_event(
            &SwarmEvent::PeerReady {
                peer_id: self.peer_ids[a],
                conn_id,
                protocols,
            },
            self.now_ms,
        );
        self.drain_nodes(&[a, b]);
    }

    fn do_disconnect(&mut self, a: usize, b: usize) {
        if a >= NUM_NODES || b >= NUM_NODES || a == b {
            return;
        }
        let Some(link) = self.links.remove(&link_key(a, b)) else {
            return;
        };
        self.agents[a].handle_event(
            &SwarmEvent::ConnectionClosed {
                peer_id: self.peer_ids[b],
                conn_id: link.conn_id,
                reason: ConnectionCloseReason::Local,
            },
            self.now_ms,
        );
        self.agents[b].handle_event(
            &SwarmEvent::ConnectionClosed {
                peer_id: self.peer_ids[a],
                conn_id: link.conn_id,
                reason: ConnectionCloseReason::Local,
            },
            self.now_ms,
        );
        self.drain_nodes(&[a, b]);
    }

    fn do_replace_conn(&mut self, a: usize, b: usize) {
        if a >= NUM_NODES || b >= NUM_NODES || a == b {
            return;
        }
        let key = link_key(a, b);
        let Some(old_link) = self.links.remove(&key) else {
            return;
        };
        let new_conn_id = ConnectionId::new(self.next_conn_id);
        self.next_conn_id += 1;
        self.links.insert(key, LinkState::new(new_conn_id));

        self.agents[a].handle_event(
            &SwarmEvent::ConnectionReplaced {
                peer_id: self.peer_ids[b],
                old: old_link.conn_id,
                new: new_conn_id,
                old_path: Path::Direct,
                new_path: Path::Direct,
                new_outbound: true,
            },
            self.now_ms,
        );
        self.agents[b].handle_event(
            &SwarmEvent::ConnectionReplaced {
                peer_id: self.peer_ids[a],
                old: old_link.conn_id,
                new: new_conn_id,
                old_path: Path::Direct,
                new_path: Path::Direct,
                new_outbound: false,
            },
            self.now_ms,
        );
        self.drain_nodes(&[a, b]);

        let protocols = vec![MESHSUB_PROTOCOL_ID_V11.to_owned()];
        self.agents[a].handle_event(
            &SwarmEvent::PeerReady {
                peer_id: self.peer_ids[b],
                conn_id: new_conn_id,
                protocols: protocols.clone(),
            },
            self.now_ms,
        );
        self.agents[b].handle_event(
            &SwarmEvent::PeerReady {
                peer_id: self.peer_ids[a],
                conn_id: new_conn_id,
                protocols,
            },
            self.now_ms,
        );
        self.drain_nodes(&[a, b]);
    }

    fn do_subscribe(&mut self, peer: usize, topic: usize) {
        if peer >= NUM_NODES || topic >= NUM_TOPICS {
            return;
        }
        match self.agents[peer].subscribe(TOPICS[topic], self.now_ms) {
            Ok(_) => {
                self.local_subscribed[peer][topic] = true;
                self.drain_nodes(&[peer]);
            }
            Err(err) => self.set_wire_violation(format!("subscribe error: {err}")),
        }
    }

    fn do_unsubscribe(&mut self, peer: usize, topic: usize) {
        if peer >= NUM_NODES || topic >= NUM_TOPICS {
            return;
        }
        let prev_mesh = self.agents[peer].mesh_peers(TOPICS[topic]);
        let removed = self.agents[peer].unsubscribe(TOPICS[topic], self.now_ms);
        self.local_subscribed[peer][topic] = false;
        if removed {
            for remote_id in prev_mesh {
                if let Some(&remote) = self.peer_index.get(&remote_id) {
                    self.record_backoff(peer, remote, topic, UNSUBSCRIBE_BACKOFF_MS);
                }
            }
        }
        self.drain_nodes(&[peer]);
    }

    fn do_publish(&mut self, peer: usize, topic: usize) {
        if peer >= NUM_NODES || topic >= NUM_TOPICS {
            return;
        }
        let seq = self.expected_next_seqno[peer];
        let data = format!("p{peer}-t{topic}-s{seq}").into_bytes();
        match self.agents[peer].publish(TOPICS[topic], data.clone(), self.now_ms) {
            Ok(()) => {
                self.expected_next_seqno[peer] = seq.wrapping_add(1);
                let seqno = seq.to_be_bytes().to_vec();
                let from = self.peer_ids[peer];
                self.published.insert(
                    (from, seqno.clone()),
                    PublishedMsg {
                        topic_idx: topic,
                        data,
                    },
                );
                self.seen_at.insert((peer, from, seqno), self.now_ms);
                self.drain_nodes(&[peer]);
            }
            Err(PublishError::Backpressure) => {
                self.drain_nodes(&[peer]);
            }
            Err(err) => self.set_wire_violation(format!("unexpected publish error: {err}")),
        }
    }

    fn do_deliver(&mut self, from: usize, to: usize, split_half: bool) {
        if from >= NUM_NODES || to >= NUM_NODES || from == to {
            return;
        }
        let key = link_key(from, to);
        let Some((conn_id, queued)) = self.links.get_mut(&key).and_then(|link| {
            let conn_id = link.conn_id;
            link.dir_mut(from, to)
                .in_flight
                .take()
                .map(|q| (conn_id, q))
        }) else {
            return;
        };

        let chunk_split = if split_half && queued.data.len() >= 2 {
            Some(queued.data.len() / 2)
        } else {
            None
        };

        if let Some(mid) = chunk_split {
            let first = queued.data.slice(..mid);
            let second = queued.data.slice(mid..);
            self.deliver_bytes(from, to, conn_id, queued.stream_id, first);
            self.drain_nodes(&[to]);
            self.apply_received_prunes(to, from, &queued.prunes);
            self.deliver_bytes(from, to, conn_id, queued.stream_id, second);
            self.drain_nodes(&[to]);
        } else {
            self.apply_received_prunes(to, from, &queued.prunes);
            self.deliver_bytes(from, to, conn_id, queued.stream_id, queued.data);
            self.drain_nodes(&[to]);
        }

        self.agents[from].send_result(
            &self.peer_ids[to],
            queued.stream_id,
            queued.token,
            Ok(()),
            self.now_ms,
        );
        self.drain_nodes(&[from, to]);
    }

    fn do_backpressure(&mut self, from: usize, to: usize) {
        if from >= NUM_NODES || to >= NUM_NODES || from == to {
            return;
        }
        let key = link_key(from, to);
        let Some((conn_id, queued)) = self.links.get_mut(&key).and_then(|link| {
            let conn_id = link.conn_id;
            link.dir_mut(from, to)
                .in_flight
                .take()
                .map(|q| (conn_id, q))
        }) else {
            return;
        };

        let accept_one = self.backpressure_count.is_multiple_of(2) && queued.data.len() > 1;
        self.backpressure_count += 1;

        let unsent = if accept_one {
            let prefix = queued.data.slice(..1);
            let tail = queued.data.slice(1..);
            self.deliver_bytes(from, to, conn_id, queued.stream_id, prefix);
            self.drain_nodes(&[to]);
            tail
        } else {
            queued.data
        };

        if let Some(link) = self.links.get_mut(&key) {
            link.dir_mut(from, to).blocked = Some(BlockedSend {
                stream_id: queued.stream_id,
                expected_tail: unsent.clone(),
                prunes: queued.prunes,
            });
        }
        self.agents[from].send_full(&self.peer_ids[to], queued.stream_id, queued.token, unsent);
        self.drain_nodes(&[from, to]);
    }

    fn do_deliver_writable(&mut self, from: usize, to: usize) {
        if from >= NUM_NODES || to >= NUM_NODES || from == to {
            return;
        }
        let key = link_key(from, to);
        let Some((conn_id, blocked)) = self.links.get_mut(&key).and_then(|link| {
            let conn_id = link.conn_id;
            let dir = link.dir_mut(from, to);
            let blocked = dir.blocked.take()?;
            dir.expecting_tail = Some(blocked.clone());
            Some((conn_id, blocked))
        }) else {
            return;
        };

        self.agents[from].handle_event(
            &SwarmEvent::StreamWritable {
                peer_id: self.peer_ids[to],
                conn_id,
                stream_id: blocked.stream_id,
            },
            self.now_ms,
        );
        self.drain_nodes(&[from, to]);

        if self
            .links
            .get(&key)
            .is_some_and(|link| link.dir(from, to).expecting_tail.is_some())
        {
            self.set_wire_violation(format!(
                "peer {from} did not flush held tail to {to} on StreamWritable"
            ));
        }
    }

    fn do_tick(&mut self, delta_ms: u64) {
        self.now_ms = self.now_ms.saturating_add(delta_ms);
        for i in 0..NUM_NODES {
            self.agents[i].handle_tick(self.now_ms);
        }
        self.drain_nodes(&[0, 1, 2, 3, 4]);
    }

    fn do_quiesce(&mut self) {
        self.drain_all_in_flight();
        self.do_tick(HEARTBEAT_INTERVAL_MS);
        self.drain_all_in_flight();

        let mut unacked_err = None;
        for (&(a, b), link) in &self.links {
            for (&stream_id, track) in &link.streams {
                if !track.closed && track.acked != track.delivered {
                    unacked_err = Some(format!(
                        "quiesce left unacked bytes on link ({a},{b}) stream {stream_id:?}: acked={} delivered={}",
                        track.acked, track.delivered
                    ));
                    break;
                }
            }
            if unacked_err.is_some() {
                break;
            }
        }
        if let Some(msg) = unacked_err {
            self.set_wire_violation(msg);
        }
    }

    fn drain_all_in_flight(&mut self) {
        for _ in 0..1_024 {
            let mut progressed = false;
            for from in 0..NUM_NODES {
                for to in 0..NUM_NODES {
                    if self.has_blocked(from, to) {
                        self.do_deliver_writable(from, to);
                        progressed = true;
                    }
                    if self.has_in_flight(from, to) {
                        self.do_deliver(from, to, false);
                        progressed = true;
                    }
                }
            }
            if !progressed {
                return;
            }
        }
        self.set_wire_violation("quiesce did not converge within 1024 rounds".to_owned());
    }

    fn apply_received_prunes(&mut self, to: usize, from: usize, prunes: &[(usize, u64)]) {
        for &(topic_idx, backoff_ms) in prunes {
            let currently_backed_off = self.backoff_expiry[to][from][topic_idx] > self.now_ms;
            if self.local_subscribed[to][topic_idx] || currently_backed_off {
                self.record_backoff(to, from, topic_idx, backoff_ms);
            }
        }
    }

    fn deliver_bytes(
        &mut self,
        from: usize,
        to: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: Bytes,
    ) {
        if let Some(link) = self.links.get_mut(&link_key(from, to))
            && let Some(track) = link.streams.get_mut(&stream_id)
        {
            track.delivered += data.len();
        }
        self.agents[to].handle_event(
            &SwarmEvent::StreamData {
                peer_id: self.peer_ids[from],
                conn_id,
                stream_id,
                data,
            },
            self.now_ms,
        );
    }

    fn drain_nodes(&mut self, initial: &[usize]) {
        let mut queue = VecDeque::new();
        let mut queued = [false; NUM_NODES];
        for &n in initial {
            if !queued[n] {
                queued[n] = true;
                queue.push_back(n);
            }
        }
        while let Some(node) = queue.pop_front() {
            queued[node] = false;
            loop {
                let mut progress = false;
                while let Some(event) = self.agents[node].poll_event() {
                    progress = true;
                    self.on_agent_event(node, event);
                }
                if let Some(action) = self.agents[node].poll_action() {
                    progress = true;
                    if let Some(other) = self.on_agent_action(node, action)
                        && !queued[other]
                    {
                        queued[other] = true;
                        queue.push_back(other);
                    }
                }
                if !progress {
                    break;
                }
            }
        }
    }

    fn on_agent_event(&mut self, node: usize, event: GossipsubEvent) {
        match event {
            GossipsubEvent::Message {
                from,
                topics,
                data,
                seqno,
                signed,
            } => {
                self.delivered_count += 1;
                if !signed {
                    self.set_delivery_violation(format!("node {node} received unsigned message"));
                    return;
                }
                let Some(expected) = self.published.get(&(from, seqno.clone())) else {
                    self.set_delivery_violation(format!(
                        "node {node} received unknown message from {from}"
                    ));
                    return;
                };
                if data != expected.data || topics != [TOPICS[expected.topic_idx]] {
                    self.set_delivery_violation(format!(
                        "node {node} received corrupted payload/topics for ({from}, {seqno:?})"
                    ));
                    return;
                }
                if !self.local_subscribed[node][expected.topic_idx] {
                    self.set_delivery_violation(format!(
                        "node {node} delivered message on unsubscribed topic {}",
                        TOPICS[expected.topic_idx]
                    ));
                    return;
                }
                let key = (node, from, seqno);
                if let Some(&prev_ms) = self.seen_at.get(&key)
                    && self.now_ms < prev_ms.saturating_add(self.seen_ttl_ms)
                {
                    self.set_delivery_violation(format!(
                        "node {node} received duplicate message within seen_ttl (prev={prev_ms}, now={})",
                        self.now_ms
                    ));
                    return;
                }
                self.seen_at.insert(key, self.now_ms);
            }
            GossipsubEvent::PeerSubscribed { peer, topic } => {
                let Some(&remote) = self.peer_index.get(&peer) else {
                    self.set_sub_violation(format!("unknown peer {peer} in PeerSubscribed"));
                    return;
                };
                let Some(t) = topic_index(&topic) else {
                    self.set_sub_violation(format!("unknown topic {topic:?} in PeerSubscribed"));
                    return;
                };
                if self.remote_subscribed[node][remote][t] {
                    self.set_sub_violation(format!(
                        "node {node} got duplicate PeerSubscribed for remote {remote} topic {topic}"
                    ));
                }
                self.remote_subscribed[node][remote][t] = true;
            }
            GossipsubEvent::PeerUnsubscribed { peer, topic } => {
                let Some(&remote) = self.peer_index.get(&peer) else {
                    self.set_sub_violation(format!("unknown peer {peer} in PeerUnsubscribed"));
                    return;
                };
                let Some(t) = topic_index(&topic) else {
                    self.set_sub_violation(format!("unknown topic {topic:?} in PeerUnsubscribed"));
                    return;
                };
                if !self.remote_subscribed[node][remote][t] {
                    self.set_sub_violation(format!(
                        "node {node} got PeerUnsubscribed without PeerSubscribed for remote {remote} topic {topic}"
                    ));
                }
                self.remote_subscribed[node][remote][t] = false;
            }
            GossipsubEvent::OutboundFailure { .. } => {}
            GossipsubEvent::ProtocolViolation { peer, reason } => {
                self.set_wire_violation(format!(
                    "node {node} reported ProtocolViolation from {peer}: {reason}"
                ));
            }
        }
    }

    fn on_agent_action(&mut self, node: usize, action: GossipsubAction) -> Option<usize> {
        match action {
            GossipsubAction::OpenStream {
                token,
                peer,
                protocol_id,
            } => {
                let &other = self.peer_index.get(&peer)?;
                let key = link_key(node, other);
                let Some(conn_id) = self.links.get(&key).map(|l| l.conn_id) else {
                    self.agents[node].stream_open_result(
                        &peer,
                        token,
                        Err("not connected".to_owned()),
                        self.now_ms,
                    );
                    return None;
                };
                let stream_id = StreamId::new(self.next_stream_id);
                self.next_stream_id += 1;
                if let Some(link) = self.links.get_mut(&key) {
                    link.streams.insert(
                        stream_id,
                        StreamTrack {
                            sender: node,
                            receiver: other,
                            delivered: 0,
                            acked: 0,
                            write_closed_sender: false,
                            write_closed_receiver: false,
                            closed: false,
                        },
                    );
                }
                self.agents[node].stream_open_result(&peer, token, Ok(stream_id), self.now_ms);
                self.agents[node].handle_event(
                    &SwarmEvent::StreamReady {
                        peer_id: peer,
                        conn_id,
                        stream_id,
                        protocol_id: protocol_id.clone(),
                        initiated_locally: true,
                    },
                    self.now_ms,
                );
                self.agents[other].handle_event(
                    &SwarmEvent::StreamReady {
                        peer_id: self.peer_ids[node],
                        conn_id,
                        stream_id,
                        protocol_id,
                        initiated_locally: false,
                    },
                    self.now_ms,
                );
                Some(other)
            }
            GossipsubAction::SendStream {
                token,
                peer,
                stream_id,
                data,
            } => {
                let Some(&other) = self.peer_index.get(&peer) else {
                    self.set_wire_violation(format!("node {node} SendStream to unknown peer"));
                    return None;
                };
                let key = link_key(node, other);
                let expected_tail = match self.links.get_mut(&key) {
                    Some(link) => {
                        let dir = link.dir_mut(node, other);
                        if dir.in_flight.is_some() || dir.blocked.is_some() {
                            self.set_wire_violation(format!(
                                "node {node} emitted concurrent SendStream to {other}"
                            ));
                            return None;
                        }
                        dir.expecting_tail.take()
                    }
                    None => {
                        self.set_wire_violation(format!(
                            "node {node} emitted SendStream to disconnected peer {other}"
                        ));
                        return None;
                    }
                };

                let prunes = if let Some(expected) = expected_tail {
                    if expected.stream_id != stream_id || expected.expected_tail != data {
                        self.set_wire_violation(format!(
                            "node {node} resent mismatched tail to {other}"
                        ));
                        return None;
                    }
                    expected.prunes
                } else {
                    let payload = match decode_frame(&data) {
                        FrameDecode::Complete { payload, consumed } if consumed == data.len() => {
                            payload
                        }
                        other_decode => {
                            self.set_wire_violation(format!(
                                "node {node} emitted invalid frame to {other}: {other_decode:?}"
                            ));
                            return None;
                        }
                    };
                    let rpc = match Rpc::decode(payload) {
                        Ok(rpc) => rpc,
                        Err(err) => {
                            self.set_wire_violation(format!(
                                "node {node} emitted invalid RPC to {other}: {err}"
                            ));
                            return None;
                        }
                    };
                    let mut prunes = Vec::new();
                    if let Some(control) = rpc.control {
                        for graft in control.graft {
                            if let Some(topic) = graft.topic_id
                                && let Some(t) = topic_index(&topic)
                            {
                                let expiry = self.backoff_expiry[node][other][t];
                                if self.now_ms < expiry {
                                    self.set_backoff_violation(format!(
                                        "node {node} emitted GRAFT({topic}) to {other} at {}ms while backed off until {expiry}ms",
                                        self.now_ms
                                    ));
                                }
                                if !self.remote_subscribed[node][other][t] {
                                    self.set_wire_violation(format!(
                                        "node {node} emitted GRAFT({topic}) to {other} without active remote subscription"
                                    ));
                                }
                            }
                        }
                        for prune in control.prune {
                            if let Some(topic) = prune.topic_id
                                && let Some(t) = topic_index(&topic)
                            {
                                let supplied = prune.backoff.unwrap_or(0).saturating_mul(1_000);
                                let backoff_ms = if supplied == 0 {
                                    PRUNE_BACKOFF_MS
                                } else {
                                    supplied.min(self.max_backoff_ms)
                                };
                                prunes.push((t, backoff_ms));
                            }
                        }
                    }
                    prunes
                };

                if let Some(link) = self.links.get_mut(&key) {
                    link.dir_mut(node, other).in_flight = Some(QueuedSend {
                        token,
                        stream_id,
                        data,
                        prunes,
                    });
                }
                None
            }
            GossipsubAction::AckStream {
                peer,
                stream_id,
                bytes,
            } => {
                let Some(&other) = self.peer_index.get(&peer) else {
                    self.set_wire_violation(format!("node {node} AckStream for unknown peer"));
                    return None;
                };
                let key = link_key(node, other);
                let Some(link) = self.links.get_mut(&key) else {
                    self.set_wire_violation(format!(
                        "node {node} AckStream on disconnected link to {other}"
                    ));
                    return None;
                };
                let Some(track) = link.streams.get_mut(&stream_id) else {
                    self.set_wire_violation(format!(
                        "node {node} AckStream on unknown stream {stream_id:?}"
                    ));
                    return None;
                };
                if track.receiver != node {
                    self.set_wire_violation(format!(
                        "node {node} AckStream on non-inbound stream {stream_id:?}"
                    ));
                    return None;
                }
                track.acked += bytes;
                let (acked, delivered) = (track.acked, track.delivered);
                if acked > delivered {
                    self.set_wire_violation(format!(
                        "node {node} acked {acked} > delivered {delivered} on stream {stream_id:?}"
                    ));
                }
                None
            }
            GossipsubAction::ResetStream { peer, stream_id } => {
                let &other = self.peer_index.get(&peer)?;
                let key = link_key(node, other);
                let link = self.links.get_mut(&key)?;
                let conn_id = link.conn_id;
                for dir in [&mut link.ab, &mut link.ba] {
                    if dir
                        .in_flight
                        .as_ref()
                        .is_some_and(|q| q.stream_id == stream_id)
                    {
                        dir.in_flight = None;
                    }
                    if dir
                        .blocked
                        .as_ref()
                        .is_some_and(|b| b.stream_id == stream_id)
                    {
                        dir.blocked = None;
                    }
                    if dir
                        .expecting_tail
                        .as_ref()
                        .is_some_and(|e| e.stream_id == stream_id)
                    {
                        dir.expecting_tail = None;
                    }
                }
                let should_close = link
                    .streams
                    .get_mut(&stream_id)
                    .map(|track| {
                        let was_open = !track.closed;
                        track.closed = true;
                        was_open
                    })
                    .unwrap_or(false);
                if should_close {
                    self.agents[node].handle_event(
                        &SwarmEvent::StreamClosed {
                            peer_id: peer,
                            conn_id,
                            stream_id,
                        },
                        self.now_ms,
                    );
                    self.agents[other].handle_event(
                        &SwarmEvent::StreamClosed {
                            peer_id: self.peer_ids[node],
                            conn_id,
                            stream_id,
                        },
                        self.now_ms,
                    );
                    return Some(other);
                }
                None
            }
            GossipsubAction::CloseStreamWrite { peer, stream_id } => {
                let &other = self.peer_index.get(&peer)?;
                let key = link_key(node, other);
                let link = self.links.get_mut(&key)?;
                let conn_id = link.conn_id;
                let (notify_eof, close_both) = match link.streams.get_mut(&stream_id) {
                    Some(track) if !track.closed => {
                        if track.sender == node {
                            track.write_closed_sender = true;
                        } else {
                            track.write_closed_receiver = true;
                        }
                        let both = track.write_closed_sender && track.write_closed_receiver;
                        if both {
                            track.closed = true;
                        }
                        (true, both)
                    }
                    _ => (false, false),
                };
                if notify_eof {
                    self.agents[other].handle_event(
                        &SwarmEvent::StreamRemoteWriteClosed {
                            peer_id: self.peer_ids[node],
                            conn_id,
                            stream_id,
                        },
                        self.now_ms,
                    );
                    if close_both {
                        self.agents[node].handle_event(
                            &SwarmEvent::StreamClosed {
                                peer_id: peer,
                                conn_id,
                                stream_id,
                            },
                            self.now_ms,
                        );
                        self.agents[other].handle_event(
                            &SwarmEvent::StreamClosed {
                                peer_id: self.peer_ids[node],
                                conn_id,
                                stream_id,
                            },
                            self.now_ms,
                        );
                    }
                    return Some(other);
                }
                None
            }
        }
    }

    fn check_invariants(&self) -> Result<(), Failure> {
        for node in 0..NUM_NODES {
            for (t, &topic) in TOPICS.iter().enumerate() {
                let mesh = self.agents[node].mesh_peers(topic);
                if !self.local_subscribed[node][t] && !mesh.is_empty() {
                    return Err(Failure::assert(
                        "mesh-unsubscribed-empty",
                        format!(
                            "node {node} unsubscribed from {topic} has {} mesh peers",
                            mesh.len()
                        ),
                    ));
                }
                if mesh.len() > D_HIGH {
                    return Err(Failure::assert(
                        "mesh-degree-bound",
                        format!(
                            "node {node} topic {topic} mesh size {} exceeds d_high ({D_HIGH})",
                            mesh.len()
                        ),
                    ));
                }
                for peer_id in &mesh {
                    let Some(&remote) = self.peer_index.get(peer_id) else {
                        return Err(Failure::assert(
                            "mesh-peer-valid",
                            format!("node {node} topic {topic} has unknown mesh peer {peer_id}"),
                        ));
                    };
                    if !self.is_connected(node, remote) {
                        return Err(Failure::assert(
                            "mesh-peer-valid",
                            format!(
                                "node {node} topic {topic} has disconnected mesh peer {remote}"
                            ),
                        ));
                    }
                    if !self.remote_subscribed[node][remote][t] {
                        return Err(Failure::assert(
                            "mesh-peer-valid",
                            format!(
                                "node {node} topic {topic} has mesh peer {remote} without active PeerSubscribed"
                            ),
                        ));
                    }
                }
            }
        }

        if let Some(msg) = &self.violations.no_duplicate_delivery {
            return Err(Failure::assert("no-duplicate-delivery", msg.clone()));
        }
        if let Some(msg) = &self.violations.sub_event_alternation {
            return Err(Failure::assert("sub-event-alternation", msg.clone()));
        }
        if let Some(msg) = &self.violations.backoff_respected {
            return Err(Failure::assert("backoff-respected", msg.clone()));
        }
        if let Some(msg) = &self.violations.wire_and_ack_soundness {
            return Err(Failure::assert("wire-and-ack-soundness", msg.clone()));
        }

        Ok(())
    }

    fn snapshot(&self) -> Value {
        let links: Vec<[usize; 2]> = self.links.keys().map(|&(a, b)| [a, b]).collect();
        let mesh: Vec<[usize; NUM_TOPICS]> = (0..NUM_NODES)
            .map(|n| {
                [
                    self.agents[n].mesh_peers(TOPICS[0]).len(),
                    self.agents[n].mesh_peers(TOPICS[1]).len(),
                ]
            })
            .collect();
        json!({
            "now_ms": self.now_ms,
            "links": links,
            "mesh_sizes": mesh,
            "pending_frames": self.pending_frame_count(),
            "blocked_links": self.blocked_link_count(),
            "published": self.published.len(),
            "delivered": self.delivered_count,
        })
    }
}

pub struct GossipsubHost;

impl Host for GossipsubHost {
    type App = GossipsubNet;
    type Action = GossipsubSimAction;
    type Reply = ();
    type Snap = Value;

    fn open(&self, ctx: &HostCtx) -> Result<Self::App, Failure> {
        GossipsubNet::new(ctx.seed)
    }

    fn act(
        &self,
        app: &mut Self::App,
        action: Self::Action,
        _ctx: &HostCtx,
    ) -> Result<Self::Reply, Failure> {
        app.apply(action);
        Ok(())
    }

    fn observe(&self, app: &Self::App, _ctx: &HostCtx) -> Option<Self::Snap> {
        Some(app.snapshot())
    }
}

pub struct GossipsubTest;

impl Test for GossipsubTest {
    type State = ();
    type Action = GossipsubSimAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "gossipsub".to_owned(),
            description: Some("Deterministic GossipSub v1.1 model-based test".to_owned()),
            max_steps: Some(50),
            bug: None,
            services: None,
            hosts: vec!["net".to_owned()],
            concurrency: None,
            allow_pending: None,
            processes: None,
            cover: None,
        }
    }

    fn hosts(&self) -> Hosts {
        Hosts::new().host("net", GossipsubHost)
    }

    fn state(&self) -> Self::State {}

    fn choices(&self, w: &World<'_, Self::State>) -> Vec<Choice<Self::Action>> {
        let net = w.app::<GossipsubNet>("net");
        let mut out = Vec::new();

        let connect_w = if net.links.len() < 6 { 5 } else { 1 };
        let sub_w = if net.total_subscriptions() < 6 { 5 } else { 2 };

        for a in 0..NUM_NODES {
            for b in (a + 1)..NUM_NODES {
                if net.is_connected(a, b) {
                    out.push(Choice::exact(GossipsubSimAction::Disconnect { a, b }).weight(1));
                    out.push(Choice::exact(GossipsubSimAction::ReplaceConn { a, b }).weight(1));
                } else {
                    out.push(Choice::exact(GossipsubSimAction::Connect { a, b }).weight(connect_w));
                }
            }
        }

        for peer in 0..NUM_NODES {
            for topic in 0..NUM_TOPICS {
                if net.local_subscribed[peer][topic] {
                    out.push(
                        Choice::exact(GossipsubSimAction::Unsubscribe { peer, topic }).weight(1),
                    );
                } else {
                    out.push(
                        Choice::exact(GossipsubSimAction::Subscribe { peer, topic }).weight(sub_w),
                    );
                }
                if !net.links.is_empty() {
                    let pub_w = if net.local_subscribed[peer][topic] {
                        2
                    } else {
                        1
                    };
                    out.push(
                        Choice::exact(GossipsubSimAction::Publish { peer, topic }).weight(pub_w),
                    );
                }
            }
        }

        for from in 0..NUM_NODES {
            for to in 0..NUM_NODES {
                if net.has_in_flight(from, to) {
                    out.push(
                        Choice::exact(GossipsubSimAction::Deliver {
                            from,
                            to,
                            split_half: false,
                        })
                        .weight(3),
                    );
                    out.push(
                        Choice::exact(GossipsubSimAction::Deliver {
                            from,
                            to,
                            split_half: true,
                        })
                        .weight(2),
                    );
                    out.push(
                        Choice::exact(GossipsubSimAction::Backpressure { from, to }).weight(2),
                    );
                }
                if net.has_blocked(from, to) {
                    out.push(
                        Choice::exact(GossipsubSimAction::DeliverWritable { from, to }).weight(4),
                    );
                }
            }
        }

        out.push(Choice::exact(GossipsubSimAction::Tick { delta_ms: 1_000 }).weight(12));
        out.push(Choice::exact(GossipsubSimAction::Tick { delta_ms: 5_000 }).weight(6));
        if net.pending_frame_count() > 0 || net.blocked_link_count() > 0 || w.step > 0 {
            out.push(Choice::exact(GossipsubSimAction::Quiesce).weight(8));
        }

        out
    }

    fn act(&self, w: &mut World<'_, Self::State>, action: Self::Action) -> Result<(), Failure> {
        w.send("net", action);
        Ok(())
    }

    fn reply(
        &self,
        _w: &mut World<'_, Self::State>,
        _sent: &Sent,
        _reply: Value,
    ) -> Result<(), Failure> {
        Ok(())
    }

    fn check(&self, w: &World<'_, Self::State>) -> Result<(), Failure> {
        w.app::<GossipsubNet>("net").check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mesh_delivery_backpressure_and_quiesce_hold_invariants() {
        let mut net = GossipsubNet::new(42).expect("init net");
        for peer in 0..NUM_NODES {
            net.apply(GossipsubSimAction::Subscribe { peer, topic: 0 });
        }
        for i in 0..NUM_NODES {
            net.apply(GossipsubSimAction::Connect {
                a: i,
                b: (i + 1) % NUM_NODES,
            });
        }
        net.apply(GossipsubSimAction::Backpressure { from: 0, to: 1 });
        net.apply(GossipsubSimAction::DeliverWritable { from: 0, to: 1 });
        net.apply(GossipsubSimAction::Deliver {
            from: 0,
            to: 1,
            split_half: true,
        });
        net.apply(GossipsubSimAction::Quiesce);
        net.apply(GossipsubSimAction::Publish { peer: 0, topic: 0 });
        net.apply(GossipsubSimAction::Quiesce);

        net.check_invariants().expect("invariants hold");
        assert!(net.delivered_count > 0);
    }

    #[test]
    fn disconnect_replace_and_unsubscribe_backoff_hold_invariants() {
        let mut net = GossipsubNet::new(7).expect("init net");
        net.apply(GossipsubSimAction::Connect { a: 0, b: 1 });
        net.apply(GossipsubSimAction::Subscribe { peer: 0, topic: 1 });
        net.apply(GossipsubSimAction::Subscribe { peer: 1, topic: 1 });
        net.apply(GossipsubSimAction::Quiesce);

        net.apply(GossipsubSimAction::Unsubscribe { peer: 0, topic: 1 });
        net.apply(GossipsubSimAction::ReplaceConn { a: 0, b: 1 });
        net.apply(GossipsubSimAction::Subscribe { peer: 0, topic: 1 });
        net.apply(GossipsubSimAction::Quiesce);
        net.apply(GossipsubSimAction::Tick { delta_ms: 5_000 });
        net.apply(GossipsubSimAction::Disconnect { a: 0, b: 1 });
        net.apply(GossipsubSimAction::Connect { a: 0, b: 1 });
        net.apply(GossipsubSimAction::Quiesce);

        net.check_invariants().expect("invariants hold");
    }
}
