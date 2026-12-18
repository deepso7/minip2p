use std::collections::{BTreeMap, BTreeSet, VecDeque};

use minip2p_core::{Bytes, ConnectId, Multiaddr, Path, PeerAddr, PeerId, Protocol};
use minip2p_nat::autonat::{AutoNatServer, AutoNatServerOutput, ResponseStatus};
use minip2p_nat::{
    AUTONAT_PROTOCOL_ID, AUTONAT_VOTE_TTL_MS, BridgeHandoff, BridgeRole, ConnectLegs,
    DCUTR_PROTOCOL_ID, DialStart, HOP_PROTOCOL_ID, MAX_DCUTR_ROUNDS, NatAction, NatAgent,
    NatConfig, NatEvent, NatSwarm, NatSwarmError, NatToken, Now, PromoteError, ReachabilityState,
    ReservationPolicy, STOP_PROTOCOL_ID, is_named,
};
use minip2p_relay::{
    HopRequest, HopResponder, HopResponderOutput, Reservation, Status, StopInitiator,
    StopInitiatorOutcome, StopInitiatorOutput, StopMessage, StopMessageType,
    decode_frame as relay_decode_frame,
};
use minip2p_swarm::{DriverError, IdentifyMessage, SwarmError, SwarmEvent};
use minip2p_transport::{
    ConnectionCloseReason, ConnectionId, ConnectionNamespace, StreamId, TransportError,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use tear_host::{Choice, Failure, Host, HostCtx, Hosts, Sent, Test, TestInfo, World};

const SIDE_A: usize = 0;
const SIDE_B: usize = 1;
const MAX_CIRCUITS: usize = 2;
const RESERVATION_TTL_SECS: u64 = 6;
const UNIX_EPOCH_BASE: u64 = 1_700_000_000;
const QUIESCE_LIMIT: usize = 64;

const A_LISTEN: &str = "/ip4/45.33.32.10/udp/4010/quic-v1";
const A_OBSERVED: &str = "/ip4/45.33.32.11/udp/4011/quic-v1";
const B_ADDR_0: &str = "/ip4/45.33.32.20/udp/4020/quic-v1";
const B_ADDR_1: &str = "/ip4/45.33.32.20/udp/4021/quic-v1";
const R0_ADDR: &str = "/ip4/45.33.32.30/udp/4001/quic-v1";
const R1_DNS_ADDR: &str = "/dns4/r1.example/udp/4002/quic-v1";
const R1_RESOLVED_ADDR: &str = "/ip4/45.33.32.31/udp/4002/quic-v1";
const S_ADDRS: [&str; 3] = [
    "/ip4/45.33.32.40/udp/5001/quic-v1",
    "/ip4/45.33.32.41/udp/5002/quic-v1",
    "/ip4/45.33.32.42/udp/5003/quic-v1",
];
const UNTRUSTED_ADDR: &str = "/ip4/45.33.32.99/udp/9000/quic-v1";

fn make_peer(tag: &[u8]) -> PeerId {
    PeerId::from_public_key_protobuf(tag)
}

fn parse_maddr(s: &str) -> Multiaddr {
    s.parse().expect("valid multiaddr")
}

fn is_global_unicast_v4([a, b, c, d]: [u8; 4]) -> bool {
    !(a == 0
        || a == 10
        || (a == 172 && (16..=31).contains(&b))
        || (a == 192 && b == 168)
        || (a == 100 && (64..=127).contains(&b))
        || a == 127
        || (a == 169 && b == 254)
        || (a == 192 && b == 0 && c == 0 && d != 9 && d != 10)
        || (a == 192 && b == 0 && c == 2)
        || (a == 198 && b == 51 && c == 100)
        || (a == 203 && b == 0 && c == 113)
        || (a == 198 && (b == 18 || b == 19))
        || a >= 224)
}

fn is_global_unicast_v6(octets: [u8; 16]) -> bool {
    let segments = std::net::Ipv6Addr::from(octets).segments();
    if segments[0] & 0xe000 != 0x2000 {
        return false;
    }
    if segments[0] == 0x2001 && segments[1] < 0x0200 {
        let value = u128::from_be_bytes(octets);
        let exc = value == 0x2001_0001_0000_0000_0000_0000_0000_0001
            || value == 0x2001_0001_0000_0000_0000_0000_0000_0002
            || segments[1] == 0x0003
            || (segments[1] == 0x0004 && segments[2] == 0x0112)
            || (0x0020..=0x003f).contains(&segments[1]);
        if !exc {
            return false;
        }
    }
    segments[0] != 0x2002
        && !(segments[0] == 0x2001 && segments[1] == 0x0db8)
        && !(segments[0] == 0x3fff && segments[1] & 0xf000 == 0)
}

fn is_valid_global_quic_unicast(addr: &Multiaddr) -> bool {
    if !addr.is_quic_transport() {
        return false;
    }
    let protocols = addr.protocols();
    let Some(Protocol::Udp(port)) = protocols.get(1) else {
        return false;
    };
    if *port < 1024 {
        return false;
    }
    match protocols.first() {
        Some(Protocol::Ip4(octets)) => is_global_unicast_v4(*octets),
        Some(Protocol::Ip6(octets)) => is_global_unicast_v6(*octets),
        _ => false,
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub enum NatSimAction {
    StartConnect {
        direct_racing: bool,
        allow_relay: bool,
        with_deadline: bool,
    },
    CancelConnect,
    SettleConnect {
        keep_current: bool,
    },
    CompleteDial {
        side: u8,
        succeed: bool,
    },
    DeliverNext {
        split_half: bool,
    },
    ArmBackpressure {
        side: u8,
    },
    DeliverWritable {
        side: u8,
    },
    ResetSomeStream {
        side: u8,
    },
    DropConn {
        side: u8,
        target: u8,
    },
    ReplaceConn {
        side: u8,
        target: u8,
    },
    SetAutoNatAnswer {
        server: u8,
        mode: u8,
    },
    SetRelayMode {
        relay: u8,
        allow_reserve: bool,
        allow_connect: bool,
    },
    InboundStopFromThirdPeer {
        relay: u8,
    },
    InjectUntrustedControl {
        side: u8,
        proto: u8,
    },
    PunchSendFail {
        side: u8,
    },
    Resume {
        side: u8,
    },
    Tick {
        delta_ms: u64,
    },
    Quiesce,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum AutoNatMode {
    PublicAddr0,
    PublicAddr1,
    Private,
    DialRefused,
    Silent,
}

impl AutoNatMode {
    fn from_u8(v: u8) -> Self {
        match v % 5 {
            0 => Self::PublicAddr0,
            1 => Self::PublicAddr1,
            2 => Self::Private,
            3 => Self::DialRefused,
            _ => Self::Silent,
        }
    }

    fn as_u8(self) -> u8 {
        match self {
            Self::PublicAddr0 => 0,
            Self::PublicAddr1 => 1,
            Self::Private => 2,
            Self::DialRefused => 3,
            Self::Silent => 4,
        }
    }
}

#[derive(Clone, Debug)]
enum SwarmCmd {
    Dial {
        token: NatToken,
        addr: PeerAddr,
        conn: Option<ConnectionId>,
    },
    OpenStream {
        peer: PeerId,
        conn: ConnectionId,
        stream: StreamId,
        protocol_id: String,
    },
    SendStream {
        peer: PeerId,
        conn: ConnectionId,
        stream: StreamId,
        data: Vec<u8>,
    },
    CloseStreamWrite {
        peer: PeerId,
        conn: ConnectionId,
        stream: StreamId,
    },
    ResetStream {
        peer: PeerId,
        conn: ConnectionId,
        stream: StreamId,
    },
    PromoteBridge {
        handoff: BridgeHandoff,
        result: Result<ConnectionId, PromoteError>,
    },
}

struct SideSwarm {
    connections: BTreeMap<PeerId, ConnectionId>,
    remote_addrs: BTreeMap<ConnectionId, Multiaddr>,
    ready: BTreeMap<PeerId, (ConnectionId, Vec<String>)>,
    circuit_slots: BTreeSet<ConnectionId>,
    circuit_relays: BTreeMap<ConnectionId, PeerId>,
    next_conn: u64,
    next_circuit: u64,
    next_stream: u64,
    arm_full: bool,
    blocked_streams: VecDeque<(PeerId, ConnectionId, StreamId)>,
    cmds: Vec<SwarmCmd>,
}

impl SideSwarm {
    fn new() -> Self {
        Self {
            connections: BTreeMap::new(),
            remote_addrs: BTreeMap::new(),
            ready: BTreeMap::new(),
            circuit_slots: BTreeSet::new(),
            circuit_relays: BTreeMap::new(),
            next_conn: 1,
            next_circuit: 1,
            next_stream: 1,
            arm_full: false,
            blocked_streams: VecDeque::new(),
            cmds: Vec::new(),
        }
    }

    fn alloc_conn_id(&mut self) -> ConnectionId {
        let id = ConnectionId::new(self.next_conn);
        self.next_conn += 1;
        id
    }

    fn alloc_stream_id(&mut self) -> StreamId {
        let id = StreamId::new(self.next_stream);
        self.next_stream += 1;
        id
    }

    fn peer_for_conn(&self, conn_id: ConnectionId) -> Option<PeerId> {
        self.connections
            .iter()
            .find_map(|(peer, c)| (*c == conn_id).then_some(*peer))
    }

    fn forget_blocked_conn(&mut self, conn_id: ConnectionId) {
        self.blocked_streams.retain(|(_, c, _)| *c != conn_id);
    }

    fn forget_blocked_stream(&mut self, conn_id: ConnectionId, stream_id: StreamId) {
        self.blocked_streams
            .retain(|(_, c, s)| !(*c == conn_id && *s == stream_id));
    }

    fn take_cmds(&mut self) -> Vec<SwarmCmd> {
        std::mem::take(&mut self.cmds)
    }
}

impl NatSwarm for SideSwarm {
    fn connection(&self, peer: &PeerId) -> Option<ConnectionId> {
        self.connections.get(peer).copied()
    }

    fn readiness(&self, peer: &PeerId) -> Option<(ConnectionId, &[String])> {
        self.ready
            .get(peer)
            .map(|(conn, protos)| (*conn, protos.as_slice()))
    }

    fn connection_remote_addr(&self, conn_id: ConnectionId) -> Option<&Multiaddr> {
        self.remote_addrs.get(&conn_id)
    }

    fn dial(&mut self, addr: &PeerAddr, token: NatToken) -> Result<DialStart, NatSwarmError> {
        let start = if is_named(addr) {
            DialStart::Deferred
        } else {
            DialStart::Started(self.alloc_conn_id())
        };
        let conn = match start {
            DialStart::Started(c) => Some(c),
            DialStart::Deferred => None,
        };
        self.cmds.push(SwarmCmd::Dial {
            token,
            addr: addr.clone(),
            conn,
        });
        Ok(start)
    }

    fn open_stream(
        &mut self,
        peer: &PeerId,
        protocol_id: &str,
        _now_ms: u64,
    ) -> Result<(ConnectionId, StreamId), NatSwarmError> {
        let Some(&conn) = self.connections.get(peer) else {
            return Err(NatSwarmError::Swarm(DriverError::Swarm(
                SwarmError::NotConnected { peer_id: *peer },
            )));
        };
        let stream = self.alloc_stream_id();
        self.cmds.push(SwarmCmd::OpenStream {
            peer: *peer,
            conn,
            stream,
            protocol_id: protocol_id.to_owned(),
        });
        Ok((conn, stream))
    }

    fn send_stream(
        &mut self,
        peer: &PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: Bytes,
        _now_ms: u64,
    ) -> Result<(), NatSwarmError> {
        if self.connections.get(peer) != Some(&conn_id) {
            return Err(NatSwarmError::Swarm(DriverError::Transport(
                TransportError::ConnectionClosed {
                    id: conn_id,
                    reason: "connection not active".into(),
                },
            )));
        }
        if self.arm_full && !data.is_empty() {
            self.arm_full = false;
            let cut = data.len() / 2;
            if cut > 0 {
                self.cmds.push(SwarmCmd::SendStream {
                    peer: *peer,
                    conn: conn_id,
                    stream: stream_id,
                    data: data.slice(..cut).to_vec(),
                });
            }
            if !self
                .blocked_streams
                .iter()
                .any(|(_, c, s)| *c == conn_id && *s == stream_id)
            {
                self.blocked_streams.push_back((*peer, conn_id, stream_id));
            }
            return Err(NatSwarmError::Swarm(DriverError::Full {
                conn_id,
                stream_id,
                unsent: data.slice(cut..),
            }));
        }
        self.cmds.push(SwarmCmd::SendStream {
            peer: *peer,
            conn: conn_id,
            stream: stream_id,
            data: data.to_vec(),
        });
        Ok(())
    }

    fn close_stream_write(
        &mut self,
        peer: &PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
        _now_ms: u64,
    ) -> Result<(), NatSwarmError> {
        self.cmds.push(SwarmCmd::CloseStreamWrite {
            peer: *peer,
            conn: conn_id,
            stream: stream_id,
        });
        Ok(())
    }

    fn reset_stream(
        &mut self,
        peer: &PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
        _now_ms: u64,
    ) -> Result<(), NatSwarmError> {
        self.forget_blocked_stream(conn_id, stream_id);
        self.cmds.push(SwarmCmd::ResetStream {
            peer: *peer,
            conn: conn_id,
            stream: stream_id,
        });
        Ok(())
    }

    fn ping(&mut self, _peer: &PeerId, _now_ms: u64) -> Result<(), NatSwarmError> {
        Ok(())
    }

    fn circuit_slots(&self) -> usize {
        self.circuit_slots.len()
    }

    fn promote_bridge(
        &mut self,
        handoff: BridgeHandoff,
        now_ms: u64,
    ) -> Result<ConnectionId, PromoteError> {
        self.forget_blocked_stream(handoff.inner_conn, handoff.stream_id);
        let result = if self.connections.get(&handoff.relay) != Some(&handoff.inner_conn) {
            Err(PromoteError::UnknownConnection)
        } else if self
            .connections
            .get(&handoff.remote_peer)
            .is_some_and(|c| !c.is_circuit())
        {
            let _ = self.reset_stream(
                &handoff.relay,
                handoff.inner_conn,
                handoff.stream_id,
                now_ms,
            );
            Err(PromoteError::PeerAlreadyDirect)
        } else {
            let circuit = ConnectionId::namespaced(ConnectionNamespace::CIRCUIT, self.next_circuit)
                .expect("valid circuit connection id");
            self.next_circuit += 1;
            self.circuit_slots.insert(circuit);
            self.circuit_relays.insert(circuit, handoff.relay);
            Ok(circuit)
        };
        self.cmds.push(SwarmCmd::PromoteBridge {
            handoff,
            result: result.clone(),
        });
        result
    }
}

struct PendingDial {
    side: usize,
    token: Option<NatToken>,
    connect_id: Option<ConnectId>,
    addr: PeerAddr,
    conn: Option<ConnectionId>,
    is_deferred: bool,
}

#[derive(Clone, Debug)]
struct RelayReservation {
    conn_id: ConnectionId,
    expires_unix_secs: u64,
}

enum HopStreamState {
    Active,
    AwaitingStop {
        dest_side: usize,
        dest_conn: ConnectionId,
        stop_stream: StreamId,
        stop: StopInitiator,
    },
    Bridged,
    Done,
}

struct RelayHopStream {
    machine: HopResponder,
    state: HopStreamState,
}

struct SimRelay {
    allow_reserve: bool,
    allow_connect: bool,
    reservations: BTreeMap<PeerId, RelayReservation>,
    hop_streams: BTreeMap<(usize, ConnectionId, StreamId), RelayHopStream>,
    stop_to_hop: BTreeMap<(usize, ConnectionId, StreamId), (usize, ConnectionId, StreamId)>,
    third_party_stops: BTreeMap<(usize, ConnectionId, StreamId), StopInitiator>,
}

impl SimRelay {
    fn new() -> Self {
        Self {
            allow_reserve: true,
            allow_connect: true,
            reservations: BTreeMap::new(),
            hop_streams: BTreeMap::new(),
            stop_to_hop: BTreeMap::new(),
            third_party_stops: BTreeMap::new(),
        }
    }
}

struct AutoNatStreamState {
    server_idx: usize,
    machine: AutoNatServer,
    mode_used: AutoNatMode,
    response_len: usize,
    delivered_len: usize,
    vote_addrs: Option<Vec<Multiaddr>>,
    vote_conclusive: bool,
    answered: bool,
}

#[derive(Clone, Debug)]
enum WireFrame {
    OutboundStreamReady {
        side: usize,
        peer: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
        protocol_id: String,
    },
    InboundStreamReady {
        side: usize,
        peer: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
        protocol_id: String,
    },
    ToAgentData {
        side: usize,
        peer: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: Vec<u8>,
    },
    ToAgentRemoteWriteClosed {
        side: usize,
        peer: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    ToAgentStreamClosed {
        side: usize,
        peer: PeerId,
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    ToRelayHopData {
        relay: usize,
        from_side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: Vec<u8>,
    },
    ToRelayHopCloseWrite {
        relay: usize,
        from_side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    ToRelayHopReset {
        relay: usize,
        from_side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    ToRelayStopData {
        relay: usize,
        from_side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: Vec<u8>,
    },
    ToRelayStopCloseWrite {
        relay: usize,
        from_side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    ToRelayStopReset {
        relay: usize,
        from_side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
    },
    ToAutoNatData {
        server: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: Vec<u8>,
    },
    CircuitEstablished {
        relay: usize,
        a_circuit: ConnectionId,
        b_circuit: ConnectionId,
    },
}

struct OracleVote {
    public_addrs: Vec<Multiaddr>,
    cast_at_ms: u64,
    seq: u64,
}

struct AutoNatOracle {
    verdict: ReachabilityState,
    public_addrs: Vec<Multiaddr>,
    votes: BTreeMap<PeerId, OracleVote>,
    next_seq: u64,
    window: usize,
    threshold: usize,
}

impl AutoNatOracle {
    fn new(window: usize, threshold: usize) -> Self {
        Self {
            verdict: ReachabilityState::Unknown,
            public_addrs: Vec::new(),
            votes: BTreeMap::new(),
            next_seq: 0,
            window: window.max(1),
            threshold: threshold.max(1).min(window.max(1)),
        }
    }

    fn record_vote(&mut self, server: PeerId, public_addrs: Vec<Multiaddr>, now_ms: u64) {
        self.votes.insert(
            server,
            OracleVote {
                public_addrs,
                cast_at_ms: now_ms,
                seq: self.next_seq,
            },
        );
        self.next_seq += 1;
        self.settle(now_ms);
    }

    fn settle(&mut self, now_ms: u64) {
        self.votes
            .retain(|_, vote| now_ms.saturating_sub(vote.cast_at_ms) < AUTONAT_VOTE_TTL_MS);
        while self.votes.len() > self.window {
            let oldest = self
                .votes
                .iter()
                .min_by_key(|(_, vote)| vote.seq)
                .map(|(server, _)| *server)
                .expect("window is positive");
            self.votes.remove(&oldest);
        }
        let confirmed = self.quorum_addrs();
        let private_votes = self
            .votes
            .values()
            .filter(|vote| vote.public_addrs.is_empty())
            .count();
        let (new, addrs) = if self.votes.len() < self.threshold {
            (ReachabilityState::Unknown, Vec::new())
        } else if !confirmed.is_empty() {
            let mut addrs = self.held_addrs();
            for addr in confirmed {
                if !addrs.contains(&addr) {
                    addrs.push(addr);
                }
            }
            (ReachabilityState::Public, addrs)
        } else if private_votes >= self.threshold {
            (ReachabilityState::Private, Vec::new())
        } else {
            match self.verdict {
                ReachabilityState::Public => {
                    let held = self.held_addrs();
                    if held.is_empty() {
                        (ReachabilityState::Unknown, held)
                    } else {
                        (ReachabilityState::Public, held)
                    }
                }
                ReachabilityState::Private if private_votes == 0 => {
                    (ReachabilityState::Unknown, Vec::new())
                }
                verdict => (verdict, Vec::new()),
            }
        };
        self.verdict = new;
        self.public_addrs = addrs;
    }

    fn held_addrs(&self) -> Vec<Multiaddr> {
        self.public_addrs
            .iter()
            .filter(|addr| {
                self.votes
                    .values()
                    .filter(|vote| !vote.public_addrs.contains(addr))
                    .count()
                    < self.threshold
            })
            .cloned()
            .collect()
    }

    fn quorum_addrs(&self) -> Vec<Multiaddr> {
        let mut newest_first: Vec<&OracleVote> = self.votes.values().collect();
        newest_first.sort_by_key(|vote| std::cmp::Reverse(vote.seq));
        let mut confirmed = Vec::new();
        for addr in newest_first.iter().flat_map(|vote| &vote.public_addrs) {
            let votes = newest_first
                .iter()
                .filter(|vote| vote.public_addrs.contains(addr))
                .count();
            if votes >= self.threshold && !confirmed.contains(addr) {
                confirmed.push(addr.clone());
            }
        }
        confirmed
    }
}

#[derive(Default)]
struct AttemptTrack {
    path_established_count: usize,
    established_path: Option<Path>,
    upgraded_count: usize,
    fell_back_count: usize,
    failed_count: usize,
    punch_failed_rounds: Vec<u32>,
    cancelled: bool,
    settled: Option<Option<ConnectionId>>,
}

impl AttemptTrack {
    fn is_active_for_action(&self) -> bool {
        !self.cancelled
            && self.settled.is_none()
            && self.failed_count == 0
            && self.fell_back_count == 0
            && self.upgraded_count == 0
            && !matches!(self.established_path, Some(Path::Direct | Path::Punched))
    }

    fn is_terminal(&self) -> bool {
        self.failed_count > 0
            || self.upgraded_count > 0
            || matches!(self.established_path, Some(Path::Direct | Path::Punched))
    }

    fn allows_post_settle_upgrade(&self) -> bool {
        if self.cancelled || self.upgraded_count > 0 || self.failed_count > 0 {
            return false;
        }
        if !matches!(self.established_path, Some(Path::Relayed { .. })) {
            return false;
        }
        if self.fell_back_count > 0 {
            return true;
        }
        matches!(self.settled, Some(Some(conn)) if conn.is_circuit())
    }
}

#[derive(Default)]
struct StopCapRefusal {
    sent_bytes: Vec<u8>,
    closed_write: bool,
}

#[derive(Default)]
struct Violations {
    autonat_quorum_and_policy: Option<String>,
    reservation_lifecycle: Option<String>,
    attempt_state_machine: Option<String>,
    circuit_limit_respected: Option<String>,
    stream_ownership_clean: Option<String>,
    punch_safety: Option<String>,
}

struct BridgedPending {
    relay: usize,
    a_hop: (ConnectionId, StreamId),
    a_circuit: Option<ConnectionId>,
    b_circuit: Option<ConnectionId>,
}

pub struct NatNet {
    mono_ms: u64,
    peers: [PeerId; 2],
    relay_peers: [PeerId; 2],
    autonat_peers: [PeerId; 3],
    untrusted_peer: PeerId,
    third_peer: PeerId,
    agents: [NatAgent; 2],
    swarms: [SideSwarm; 2],
    relays: [SimRelay; 2],
    autonat_modes: [AutoNatMode; 3],
    autonat_streams: BTreeMap<(ConnectionId, StreamId), AutoNatStreamState>,
    pending_dials: VecDeque<PendingDial>,
    frames: VecDeque<WireFrame>,
    bridged_pending: Vec<BridgedPending>,
    circuit_pairs: BTreeMap<ConnectionId, ConnectionId>,
    circuit_pairs_rev: BTreeMap<ConnectionId, ConnectionId>,
    direct_pairs: BTreeMap<(usize, ConnectionId), ConnectionId>,
    dcutr_streams: BTreeMap<(usize, ConnectionId, StreamId), (usize, ConnectionId, StreamId)>,
    conn_streams: [BTreeMap<ConnectionId, BTreeSet<StreamId>>; 2],
    closed_conns: [BTreeSet<ConnectionId>; 2],
    stop_streams_on_b: BTreeSet<(ConnectionId, StreamId)>,
    stop_inbound_buf: BTreeMap<(ConnectionId, StreamId), Vec<u8>>,
    pending_stop_cap_refusals: BTreeMap<(ConnectionId, StreamId), StopCapRefusal>,
    next_connect_id: u64,
    attempts: BTreeMap<ConnectId, AttemptTrack>,
    autonat_oracle: AutoNatOracle,
    held_reservation: [Option<PeerId>; 2],
    inbound_epoch: [u64; 2],
    active_inbound_blast: [Option<(u64, PeerId, u32, Multiaddr)>; 2],
    punch_send_fail_seen: [BTreeSet<(u64, PeerId, u32)>; 2],
    events_seen: usize,
    blasts_seen: usize,
    punches_upgraded: usize,
    fallbacks_seen: usize,
    stop_refusals_at_cap: usize,
    violations: Violations,
}

impl NatNet {
    pub fn new(seed: u64) -> Self {
        let a_peer = make_peer(b"nat-sim-a");
        let b_peer = make_peer(b"nat-sim-b");
        let r0_peer = make_peer(b"nat-sim-r0");
        let r1_peer = make_peer(b"nat-sim-r1");
        let s0_peer = make_peer(b"nat-sim-s0");
        let s1_peer = make_peer(b"nat-sim-s1");
        let s2_peer = make_peer(b"nat-sim-s2");
        let untrusted_peer = make_peer(b"nat-sim-untrusted");
        let third_peer = make_peer(b"nat-sim-third");

        let r0 = PeerAddr::new(parse_maddr(R0_ADDR), r0_peer).expect("r0 addr");
        let r1 = PeerAddr::new(parse_maddr(R1_DNS_ADDR), r1_peer).expect("r1 addr");
        let s0 = PeerAddr::new(parse_maddr(S_ADDRS[0]), s0_peer).expect("s0 addr");
        let s1 = PeerAddr::new(parse_maddr(S_ADDRS[1]), s1_peer).expect("s1 addr");
        let s2 = PeerAddr::new(parse_maddr(S_ADDRS[2]), s2_peer).expect("s2 addr");

        let base_cfg = |autonat_servers: Vec<PeerAddr>, policy: ReservationPolicy| NatConfig {
            relays: vec![r0.clone(), r1.clone()],
            autonat_servers,
            relay_stagger_ms: 100,
            circuit_handshake_timeout_ms: 1_000,
            force_relay: false,
            dcutr: true,
            relay_timeout_ms: 1_000,
            punch_deadline_ms: 400,
            dcutr_start_timeout_ms: 800,
            dcutr_exchange_timeout_ms: 600,
            upgrade_timeout_ms: 2_000,
            blast_interval_ms: 100,
            blast_payload_len: 32,
            confidence_threshold: 2,
            confidence_window: 3,
            probe_interval_settled_ms: 5_000,
            probe_interval_unsettled_ms: 500,
            probe_deadline_ms: 800,
            reservation_default_ttl_secs: RESERVATION_TTL_SECS,
            reservation_retry_backoff_ms: 200,
            reservation_keep_alive_interval_ms: 1_000,
            reservation_policy: policy,
            max_circuits: MAX_CIRCUITS,
            allow_private_punch_targets: false,
        };

        let mut agent_a = NatAgent::new(a_peer, base_cfg(Vec::new(), ReservationPolicy::Never));
        agent_a.set_listen_addrs(&[parse_maddr(A_LISTEN)]);
        agent_a.seed_jitter(seed);

        let mut agent_b = NatAgent::new(
            b_peer,
            base_cfg(vec![s0, s1, s2], ReservationPolicy::WhenPrivate),
        );
        agent_b.set_listen_addrs(&[parse_maddr(B_ADDR_0), parse_maddr(B_ADDR_1)]);
        agent_b.seed_jitter(seed ^ 1);

        let mut net = Self {
            mono_ms: 0,
            peers: [a_peer, b_peer],
            relay_peers: [r0_peer, r1_peer],
            autonat_peers: [s0_peer, s1_peer, s2_peer],
            untrusted_peer,
            third_peer,
            agents: [agent_a, agent_b],
            swarms: [SideSwarm::new(), SideSwarm::new()],
            relays: [SimRelay::new(), SimRelay::new()],
            autonat_modes: [
                AutoNatMode::Private,
                AutoNatMode::Private,
                AutoNatMode::Private,
            ],
            autonat_streams: BTreeMap::new(),
            pending_dials: VecDeque::new(),
            frames: VecDeque::new(),
            bridged_pending: Vec::new(),
            circuit_pairs: BTreeMap::new(),
            circuit_pairs_rev: BTreeMap::new(),
            direct_pairs: BTreeMap::new(),
            dcutr_streams: BTreeMap::new(),
            conn_streams: [BTreeMap::new(), BTreeMap::new()],
            closed_conns: [BTreeSet::new(), BTreeSet::new()],
            stop_streams_on_b: BTreeSet::new(),
            stop_inbound_buf: BTreeMap::new(),
            pending_stop_cap_refusals: BTreeMap::new(),
            next_connect_id: 1,
            attempts: BTreeMap::new(),
            autonat_oracle: AutoNatOracle::new(3, 2),
            held_reservation: [None, None],
            inbound_epoch: [0, 0],
            active_inbound_blast: [None, None],
            punch_send_fail_seen: [BTreeSet::new(), BTreeSet::new()],
            events_seen: 0,
            blasts_seen: 0,
            punches_upgraded: 0,
            fallbacks_seen: 0,
            stop_refusals_at_cap: 0,
            violations: Violations::default(),
        };
        net.tick_both();
        net
    }

    fn now(&self) -> Now {
        Now::new(self.mono_ms, UNIX_EPOCH_BASE + self.mono_ms / 1_000)
    }

    fn unix_now(&self) -> u64 {
        UNIX_EPOCH_BASE + self.mono_ms / 1_000
    }

    fn relay_index(&self, peer: &PeerId) -> Option<usize> {
        self.relay_peers.iter().position(|p| p == peer)
    }

    fn autonat_index(&self, peer: &PeerId) -> Option<usize> {
        self.autonat_peers.iter().position(|p| p == peer)
    }

    fn target_peer(&self, side: usize, target: u8) -> PeerId {
        match target % 7 {
            0 => self.relay_peers[0],
            1 => self.relay_peers[1],
            2 => self.autonat_peers[0],
            3 => self.autonat_peers[1],
            4 => self.autonat_peers[2],
            5 => self.peers[1 - side],
            _ => self.untrusted_peer,
        }
    }

    fn concrete_addr_for_peer(&self, peer: &PeerId) -> Multiaddr {
        if *peer == self.peers[SIDE_A] {
            parse_maddr(A_LISTEN)
        } else if *peer == self.peers[SIDE_B] {
            parse_maddr(B_ADDR_0)
        } else if *peer == self.relay_peers[0] {
            parse_maddr(R0_ADDR)
        } else if *peer == self.relay_peers[1] {
            parse_maddr(R1_RESOLVED_ADDR)
        } else if *peer == self.autonat_peers[0] {
            parse_maddr(S_ADDRS[0])
        } else if *peer == self.autonat_peers[1] {
            parse_maddr(S_ADDRS[1])
        } else if *peer == self.autonat_peers[2] {
            parse_maddr(S_ADDRS[2])
        } else {
            parse_maddr(UNTRUSTED_ADDR)
        }
    }

    fn protocols_for_peer(&self, peer: &PeerId) -> Vec<String> {
        if self.relay_index(peer).is_some() {
            vec![HOP_PROTOCOL_ID.to_owned(), STOP_PROTOCOL_ID.to_owned()]
        } else if self.autonat_index(peer).is_some() {
            vec![AUTONAT_PROTOCOL_ID.to_owned()]
        } else if *peer == self.peers[SIDE_A] || *peer == self.peers[SIDE_B] {
            vec![DCUTR_PROTOCOL_ID.to_owned()]
        } else {
            Vec::new()
        }
    }

    fn observed_addr_for_side(&self, side: usize) -> Multiaddr {
        if side == SIDE_A {
            parse_maddr(A_OBSERVED)
        } else {
            parse_maddr(B_ADDR_0)
        }
    }

    fn circuit_remote_addr(relay: PeerId) -> Multiaddr {
        Multiaddr::from_protocols(vec![Protocol::P2p(relay), Protocol::P2pCircuit])
    }

    fn record_stream(&mut self, side: usize, conn_id: ConnectionId, stream_id: StreamId) {
        self.conn_streams[side]
            .entry(conn_id)
            .or_default()
            .insert(stream_id);
    }

    fn assert_conn_streams_unowned(&mut self, side: usize, conn_id: ConnectionId) {
        if let Some(streams) = self.conn_streams[side].remove(&conn_id) {
            for stream_id in streams {
                if self.agents[side].owns_stream(conn_id, stream_id)
                    && self.violations.stream_ownership_clean.is_none()
                {
                    self.violations.stream_ownership_clean = Some(format!(
                        "side {side} still owns stream {stream_id:?} after conn {conn_id:?} ended"
                    ));
                }
            }
        }
    }

    fn check_closed_not_punched(&mut self, side: usize, conn_id: ConnectionId) {
        self.closed_conns[side].insert(conn_id);
        if self.agents[side].is_punched(conn_id) && self.violations.punch_safety.is_none() {
            self.violations.punch_safety = Some(format!(
                "side {side} reports is_punched=true for closed/replaced conn {conn_id:?}"
            ));
        }
    }

    fn feed_event(
        &mut self,
        side: usize,
        event: SwarmEvent,
        is_circuit: bool,
        remote_addr: Option<Multiaddr>,
        expect_handled: bool,
    ) -> bool {
        let now = self.now();
        let was_owned_stream = match &event {
            SwarmEvent::StreamReady {
                conn_id, stream_id, ..
            }
            | SwarmEvent::StreamData {
                conn_id, stream_id, ..
            }
            | SwarmEvent::StreamWritable {
                conn_id, stream_id, ..
            }
            | SwarmEvent::StreamRemoteWriteClosed {
                conn_id, stream_id, ..
            }
            | SwarmEvent::StreamWriteStopped {
                conn_id, stream_id, ..
            }
            | SwarmEvent::StreamClosed {
                conn_id, stream_id, ..
            } => {
                self.record_stream(side, *conn_id, *stream_id);
                self.agents[side].owns_stream(*conn_id, *stream_id)
            }
            _ => false,
        };

        let mut ended_conn = None;
        let mut closed_stream = None;
        match &event {
            SwarmEvent::ConnectionEstablished {
                peer_id, conn_id, ..
            } => {
                self.swarms[side].connections.insert(*peer_id, *conn_id);
                self.swarms[side].ready.remove(peer_id);
                if let Some(addr) = remote_addr {
                    self.swarms[side].remote_addrs.insert(*conn_id, addr);
                }
            }
            SwarmEvent::ConnectionReplaced {
                peer_id, old, new, ..
            } => {
                self.swarms[side].connections.insert(*peer_id, *new);
                self.swarms[side].ready.remove(peer_id);
                self.swarms[side].remote_addrs.remove(old);
                if let Some(addr) = remote_addr {
                    self.swarms[side].remote_addrs.insert(*new, addr);
                }
                self.swarms[side].circuit_slots.remove(old);
                self.swarms[side].circuit_relays.remove(old);
                self.swarms[side].forget_blocked_conn(*old);
                ended_conn = Some(*old);
            }
            SwarmEvent::ConnectionClosed {
                peer_id, conn_id, ..
            } => {
                if self.swarms[side].connections.get(peer_id) == Some(conn_id) {
                    self.swarms[side].connections.remove(peer_id);
                    self.swarms[side].ready.remove(peer_id);
                }
                self.swarms[side].remote_addrs.remove(conn_id);
                self.swarms[side].circuit_slots.remove(conn_id);
                self.swarms[side].circuit_relays.remove(conn_id);
                self.swarms[side].forget_blocked_conn(*conn_id);
                ended_conn = Some(*conn_id);
            }
            SwarmEvent::PeerReady {
                peer_id,
                conn_id,
                protocols,
            } => {
                if self.swarms[side].connections.get(peer_id) == Some(conn_id) {
                    self.swarms[side]
                        .ready
                        .insert(*peer_id, (*conn_id, protocols.clone()));
                }
            }
            SwarmEvent::StreamClosed {
                conn_id, stream_id, ..
            } => {
                self.swarms[side].forget_blocked_stream(*conn_id, *stream_id);
                closed_stream = Some((*conn_id, *stream_id));
            }
            _ => {}
        }

        let mut stop_cap_key = None;
        if side == SIDE_B {
            match &event {
                SwarmEvent::StreamData {
                    conn_id,
                    stream_id,
                    data,
                    ..
                } if self.stop_streams_on_b.contains(&(*conn_id, *stream_id)) => {
                    let key = (*conn_id, *stream_id);
                    let buf = self.stop_inbound_buf.entry(key).or_default();
                    buf.extend_from_slice(data);
                    if matches!(
                        relay_decode_frame(buf),
                        minip2p_core::FrameDecode::Complete { .. }
                    ) {
                        self.stop_inbound_buf.remove(&key);
                        if self.swarms[SIDE_B].circuit_slots.len() >= MAX_CIRCUITS {
                            self.pending_stop_cap_refusals.entry(key).or_default();
                            stop_cap_key = Some(key);
                        }
                    }
                }
                SwarmEvent::StreamWritable {
                    conn_id, stream_id, ..
                } if self
                    .pending_stop_cap_refusals
                    .contains_key(&(*conn_id, *stream_id)) =>
                {
                    stop_cap_key = Some((*conn_id, *stream_id));
                }
                _ => {}
            }
        }

        let handled =
            self.agents[side].handle_event(&mut self.swarms[side], &event, is_circuit, now);

        if (was_owned_stream || expect_handled)
            && !handled
            && self.violations.stream_ownership_clean.is_none()
        {
            self.violations.stream_ownership_clean = Some(format!(
                "side {side} returned handled=false for NAT control stream event {event:?}"
            ));
        }
        if let Some((conn_id, stream_id)) = closed_stream {
            if side == SIDE_B {
                self.stop_streams_on_b.remove(&(conn_id, stream_id));
                self.stop_inbound_buf.remove(&(conn_id, stream_id));
                self.pending_stop_cap_refusals.remove(&(conn_id, stream_id));
            }
            if self.agents[side].owns_stream(conn_id, stream_id)
                && self.violations.stream_ownership_clean.is_none()
            {
                self.violations.stream_ownership_clean = Some(format!(
                    "side {side} still owns stream ({conn_id:?}, {stream_id:?}) after StreamClosed"
                ));
            }
        }
        if let Some(old_conn) = ended_conn {
            if side == SIDE_B {
                self.stop_streams_on_b.retain(|&(c, _)| c != old_conn);
                self.stop_inbound_buf.retain(|&(c, _), _| c != old_conn);
                self.pending_stop_cap_refusals
                    .retain(|&(c, _), _| c != old_conn);
            }
            self.assert_conn_streams_unowned(side, old_conn);
            self.check_closed_not_punched(side, old_conn);
        }

        if let Some((conn_id, stream_id)) = stop_cap_key {
            self.verify_stop_refused_at_cap(conn_id, stream_id);
        }

        self.drain_side(side);
        handled
    }

    fn verify_stop_refused_at_cap(&mut self, conn_id: ConnectionId, stream_id: StreamId) {
        let key = (conn_id, stream_id);
        let Some(refusal) = self.pending_stop_cap_refusals.get_mut(&key) else {
            return;
        };
        let cmds = &self.swarms[SIDE_B].cmds;
        let mut promoted = false;
        let mut reset = false;
        for cmd in cmds {
            match cmd {
                SwarmCmd::PromoteBridge { handoff, .. }
                    if handoff.inner_conn == conn_id && handoff.stream_id == stream_id =>
                {
                    promoted = true;
                }
                SwarmCmd::ResetStream { conn, stream, .. }
                    if *conn == conn_id && *stream == stream_id =>
                {
                    reset = true;
                }
                SwarmCmd::SendStream {
                    conn, stream, data, ..
                } if *conn == conn_id && *stream == stream_id => {
                    refusal.sent_bytes.extend_from_slice(data);
                }
                SwarmCmd::CloseStreamWrite { conn, stream, .. }
                    if *conn == conn_id && *stream == stream_id =>
                {
                    refusal.closed_write = true;
                }
                _ => {}
            }
        }
        if promoted && self.violations.circuit_limit_respected.is_none() {
            self.violations.circuit_limit_respected =
                Some("B promoted inbound STOP CONNECT while at max_circuits capacity".to_owned());
        }
        if reset && self.violations.circuit_limit_respected.is_none() {
            self.violations.circuit_limit_respected =
                Some("B reset inbound STOP CONNECT at max_circuits instead of refusing".to_owned());
        }
        let still_blocked = self.swarms[SIDE_B]
            .blocked_streams
            .iter()
            .any(|(_, c, s)| *c == conn_id && *s == stream_id);
        if still_blocked {
            return;
        }
        let Some(refusal) = self.pending_stop_cap_refusals.remove(&key) else {
            return;
        };
        if promoted || reset {
            return;
        }
        let status_ok = !refusal.sent_bytes.is_empty()
            && match relay_decode_frame(&refusal.sent_bytes) {
                minip2p_core::FrameDecode::Complete { payload, .. } => {
                    StopMessage::decode(payload).ok().is_some_and(|m| {
                        m.kind == StopMessageType::Status
                            && m.status == Some(Status::ResourceLimitExceeded)
                    })
                }
                _ => false,
            };
        if (!status_ok || !refusal.closed_write)
            && self.violations.circuit_limit_respected.is_none()
        {
            self.violations.circuit_limit_respected = Some(
                "B did not answer capacity-refused STOP CONNECT with ResourceLimitExceeded + CloseWrite"
                    .to_owned(),
            );
        } else {
            self.stop_refusals_at_cap += 1;
        }
    }

    fn drain_side(&mut self, side: usize) {
        let cmds = self.swarms[side].take_cmds();
        let mut actions = Vec::new();
        while let Some(action) = self.agents[side].poll_action() {
            actions.push(action);
        }
        let mut events = Vec::new();
        while let Some(event) = self.agents[side].poll_event() {
            events.push(event);
        }

        if self.swarms[side].circuit_slots.len() > MAX_CIRCUITS
            && self.violations.circuit_limit_respected.is_none()
        {
            self.violations.circuit_limit_respected = Some(format!(
                "side {side} circuit_slots={} exceeded max_circuits={MAX_CIRCUITS}",
                self.swarms[side].circuit_slots.len()
            ));
        }

        for event in events {
            self.observe_nat_event(side, event);
        }
        for cmd in cmds {
            self.process_swarm_cmd(side, cmd);
        }
        for action in actions {
            self.process_nat_action(side, action);
        }
    }

    fn observe_nat_event(&mut self, side: usize, event: NatEvent) {
        self.events_seen += 1;
        match &event {
            NatEvent::RelayReserved {
                relay,
                expires_unix_secs,
                renew_at_mono_ms,
            } => {
                if side == SIDE_A && self.violations.reservation_lifecycle.is_none() {
                    self.violations.reservation_lifecycle =
                        Some("side A (ReservationPolicy::Never) emitted RelayReserved".to_owned());
                }
                let unix_now = self.unix_now();
                let lifetime_secs = match *expires_unix_secs {
                    Some(exp) if exp > unix_now => (exp - unix_now).min(RESERVATION_TTL_SECS),
                    _ => RESERVATION_TTL_SECS,
                };
                let expected_delay = lifetime_secs.max(1).saturating_mul(1_000) / 2;
                let expected_renew = self.mono_ms.saturating_add(expected_delay);
                if (*renew_at_mono_ms != expected_renew || *renew_at_mono_ms < self.mono_ms + 500)
                    && self.violations.reservation_lifecycle.is_none()
                {
                    self.violations.reservation_lifecycle = Some(format!(
                        "side {side} RelayReserved renew_at_mono_ms={renew_at_mono_ms} expected {expected_renew} at mono={}",
                        self.mono_ms
                    ));
                }
                self.held_reservation[side] = Some(*relay);
            }
            NatEvent::RelayReservationLost { relay } => {
                if self.held_reservation[side] != Some(*relay)
                    && self.violations.reservation_lifecycle.is_none()
                {
                    self.violations.reservation_lifecycle = Some(format!(
                        "side {side} RelayReservationLost({relay}) while held={:?}",
                        self.held_reservation[side]
                    ));
                }
                self.held_reservation[side] = None;
            }
            NatEvent::ReachabilityChanged {
                new,
                confirmed_addrs,
                ..
            } => {
                if side == SIDE_B
                    && (*new != self.autonat_oracle.verdict
                        || *confirmed_addrs != self.autonat_oracle.public_addrs)
                    && self.violations.autonat_quorum_and_policy.is_none()
                {
                    self.violations.autonat_quorum_and_policy = Some(format!(
                        "B ReachabilityChanged(new={new:?}, addrs={confirmed_addrs:?}) != oracle ({:?}, {:?})",
                        self.autonat_oracle.verdict, self.autonat_oracle.public_addrs
                    ));
                }
            }
            NatEvent::PublicAddressesChanged { addrs } => {
                if side == SIDE_B
                    && *addrs != self.autonat_oracle.public_addrs
                    && self.violations.autonat_quorum_and_policy.is_none()
                {
                    self.violations.autonat_quorum_and_policy = Some(format!(
                        "B PublicAddressesChanged({addrs:?}) != oracle {:?}",
                        self.autonat_oracle.public_addrs
                    ));
                }
            }
            NatEvent::InboundPathEstablished { .. } => {
                self.inbound_epoch[side] += 1;
                self.active_inbound_blast[side] = None;
            }
            NatEvent::InboundDirectUpgrade {
                old_conn_id,
                new_conn_id,
                ..
            } => {
                self.active_inbound_blast[side] = None;
                if (!old_conn_id.is_circuit() || new_conn_id.is_circuit())
                    && self.violations.punch_safety.is_none()
                {
                    self.violations.punch_safety = Some(format!(
                        "side {side} InboundDirectUpgrade invalid conns old={old_conn_id:?} new={new_conn_id:?}"
                    ));
                }
            }
            NatEvent::InboundHolePunchSendFailed { peer, attempt, .. } => {
                let key = (self.inbound_epoch[side], *peer, *attempt);
                if !self.punch_send_fail_seen[side].insert(key)
                    && self.violations.punch_safety.is_none()
                {
                    self.violations.punch_safety = Some(format!(
                        "side {side} emitted duplicate InboundHolePunchSendFailed for peer={peer} attempt={attempt}"
                    ));
                }
            }
            _ => {}
        }

        if let Some(connect_id) = event.connect_id() {
            self.observe_attempt_event(connect_id, &event);
        }
    }

    fn observe_attempt_event(&mut self, id: ConnectId, event: &NatEvent) {
        let Some(track) = self.attempts.get_mut(&id) else {
            if self.violations.attempt_state_machine.is_none() {
                self.violations.attempt_state_machine =
                    Some(format!("event {event:?} for unknown ConnectId {id:?}"));
            }
            return;
        };

        let is_upgrade = matches!(event, NatEvent::PathUpgraded { .. });
        if track.cancelled {
            if self.violations.attempt_state_machine.is_none() {
                self.violations.attempt_state_machine = Some(format!(
                    "event {event:?} emitted for cancelled ConnectId {id:?}"
                ));
            }
            return;
        }
        if track.settled.is_some() && !(is_upgrade && track.allows_post_settle_upgrade()) {
            if self.violations.attempt_state_machine.is_none() {
                self.violations.attempt_state_machine = Some(format!(
                    "event {event:?} emitted for settled ConnectId {id:?}"
                ));
            }
            return;
        }
        if track.is_terminal() {
            if self.violations.attempt_state_machine.is_none() {
                self.violations.attempt_state_machine = Some(format!(
                    "event {event:?} emitted after terminal event for ConnectId {id:?}"
                ));
            }
            return;
        }
        if track.fell_back_count > 0 && !is_upgrade {
            if self.violations.attempt_state_machine.is_none() {
                self.violations.attempt_state_machine = Some(format!(
                    "non-upgrade event {event:?} emitted after FellBackToRelay for ConnectId {id:?}"
                ));
            }
            return;
        }

        match event {
            NatEvent::PathEstablished { path, .. } => {
                track.path_established_count += 1;
                if track.path_established_count > 1
                    && self.violations.attempt_state_machine.is_none()
                {
                    self.violations.attempt_state_machine = Some(format!(
                        "multiple PathEstablished events for ConnectId {id:?}"
                    ));
                }
                track.established_path = Some(*path);
            }
            NatEvent::PathUpgraded { from, to, .. } => {
                track.upgraded_count += 1;
                if (!matches!(track.established_path, Some(Path::Relayed { .. }))
                    || !matches!(from, Path::Relayed { .. })
                    || matches!(to, Path::Relayed { .. })
                    || track.upgraded_count > 1)
                    && self.violations.attempt_state_machine.is_none()
                {
                    self.violations.attempt_state_machine = Some(format!(
                        "invalid PathUpgraded({from:?} -> {to:?}) for ConnectId {id:?} (established={:?}, count={})",
                        track.established_path, track.upgraded_count
                    ));
                }
                if matches!(to, Path::Punched) {
                    self.punches_upgraded += 1;
                }
            }
            NatEvent::FellBackToRelay { .. } => {
                track.fell_back_count += 1;
                self.fallbacks_seen += 1;
                if (!matches!(track.established_path, Some(Path::Relayed { .. }))
                    || track.fell_back_count > 1)
                    && self.violations.attempt_state_machine.is_none()
                {
                    self.violations.attempt_state_machine = Some(format!(
                        "invalid FellBackToRelay for ConnectId {id:?} (established={:?}, count={})",
                        track.established_path, track.fell_back_count
                    ));
                }
            }
            NatEvent::ConnectFailed { .. } => {
                track.failed_count += 1;
                if track.failed_count > 1 && self.violations.attempt_state_machine.is_none() {
                    self.violations.attempt_state_machine =
                        Some(format!("multiple ConnectFailed for ConnectId {id:?}"));
                }
            }
            NatEvent::HolePunchFailed { attempt, .. } => {
                if (!matches!(track.established_path, Some(Path::Relayed { .. }))
                    || *attempt < 1
                    || *attempt > MAX_DCUTR_ROUNDS
                    || track.punch_failed_rounds.len() >= MAX_DCUTR_ROUNDS as usize
                    || track.punch_failed_rounds.contains(attempt))
                    && self.violations.attempt_state_machine.is_none()
                {
                    self.violations.attempt_state_machine = Some(format!(
                        "invalid HolePunchFailed(attempt={attempt}) for ConnectId {id:?} (rounds={:?}, established={:?})",
                        track.punch_failed_rounds, track.established_path
                    ));
                }
                track.punch_failed_rounds.push(*attempt);
            }
            NatEvent::RelayStarted { .. } | NatEvent::RelayFailed { .. } => {}
            _ => {}
        }
    }

    fn process_swarm_cmd(&mut self, side: usize, cmd: SwarmCmd) {
        match cmd {
            SwarmCmd::Dial { token, addr, conn } => {
                let is_deferred = conn.is_none();
                self.pending_dials.push_back(PendingDial {
                    side,
                    token: Some(token),
                    connect_id: None,
                    addr,
                    conn,
                    is_deferred,
                });
            }
            SwarmCmd::OpenStream {
                peer,
                conn,
                stream,
                protocol_id,
            } => {
                self.record_stream(side, conn, stream);
                if let Some(relay_idx) = self.relay_index(&peer) {
                    if protocol_id == HOP_PROTOCOL_ID {
                        self.relays[relay_idx].hop_streams.insert(
                            (side, conn, stream),
                            RelayHopStream {
                                machine: HopResponder::new(),
                                state: HopStreamState::Active,
                            },
                        );
                    }
                    self.frames.push_back(WireFrame::OutboundStreamReady {
                        side,
                        peer,
                        conn_id: conn,
                        stream_id: stream,
                        protocol_id,
                    });
                } else if let Some(server_idx) = self.autonat_index(&peer) {
                    let observed = self.observed_addr_for_side(side);
                    let mode_used = self.autonat_modes[server_idx];
                    self.autonat_streams.insert(
                        (conn, stream),
                        AutoNatStreamState {
                            server_idx,
                            machine: AutoNatServer::new(self.peers[side], &observed),
                            mode_used,
                            response_len: 0,
                            delivered_len: 0,
                            vote_addrs: None,
                            vote_conclusive: false,
                            answered: false,
                        },
                    );
                    self.frames.push_back(WireFrame::OutboundStreamReady {
                        side,
                        peer,
                        conn_id: conn,
                        stream_id: stream,
                        protocol_id,
                    });
                } else if peer == self.peers[1 - side] {
                    let other = 1 - side;
                    self.frames.push_back(WireFrame::OutboundStreamReady {
                        side,
                        peer,
                        conn_id: conn,
                        stream_id: stream,
                        protocol_id: protocol_id.clone(),
                    });
                    let remote_conn = if side == SIDE_A {
                        self.circuit_pairs.get(&conn).copied()
                    } else {
                        self.circuit_pairs_rev.get(&conn).copied()
                    };
                    if let Some(remote_conn) = remote_conn {
                        let remote_stream = self.swarms[other].alloc_stream_id();
                        self.dcutr_streams
                            .insert((side, conn, stream), (other, remote_conn, remote_stream));
                        self.dcutr_streams
                            .insert((other, remote_conn, remote_stream), (side, conn, stream));
                        self.frames.push_back(WireFrame::InboundStreamReady {
                            side: other,
                            peer: self.peers[side],
                            conn_id: remote_conn,
                            stream_id: remote_stream,
                            protocol_id,
                        });
                    }
                }
            }
            SwarmCmd::SendStream {
                peer,
                conn,
                stream,
                data,
            } => {
                if data.is_empty() {
                    return;
                }
                if let Some(relay_idx) = self.relay_index(&peer) {
                    if self.relays[relay_idx]
                        .hop_streams
                        .contains_key(&(side, conn, stream))
                    {
                        self.frames.push_back(WireFrame::ToRelayHopData {
                            relay: relay_idx,
                            from_side: side,
                            conn_id: conn,
                            stream_id: stream,
                            data,
                        });
                    } else if self.relays[relay_idx]
                        .stop_to_hop
                        .contains_key(&(side, conn, stream))
                        || self.relays[relay_idx]
                            .third_party_stops
                            .contains_key(&(side, conn, stream))
                    {
                        self.frames.push_back(WireFrame::ToRelayStopData {
                            relay: relay_idx,
                            from_side: side,
                            conn_id: conn,
                            stream_id: stream,
                            data,
                        });
                    }
                } else if let Some(server_idx) = self.autonat_index(&peer) {
                    self.frames.push_back(WireFrame::ToAutoNatData {
                        server: server_idx,
                        conn_id: conn,
                        stream_id: stream,
                        data,
                    });
                } else if let Some(&(other, remote_conn, remote_stream)) =
                    self.dcutr_streams.get(&(side, conn, stream))
                {
                    self.frames.push_back(WireFrame::ToAgentData {
                        side: other,
                        peer: self.peers[side],
                        conn_id: remote_conn,
                        stream_id: remote_stream,
                        data,
                    });
                }
            }
            SwarmCmd::CloseStreamWrite { peer, conn, stream } => {
                if let Some(relay_idx) = self.relay_index(&peer) {
                    if self.relays[relay_idx]
                        .hop_streams
                        .contains_key(&(side, conn, stream))
                    {
                        self.frames.push_back(WireFrame::ToRelayHopCloseWrite {
                            relay: relay_idx,
                            from_side: side,
                            conn_id: conn,
                            stream_id: stream,
                        });
                    } else if self.relays[relay_idx]
                        .stop_to_hop
                        .contains_key(&(side, conn, stream))
                        || self.relays[relay_idx]
                            .third_party_stops
                            .contains_key(&(side, conn, stream))
                    {
                        self.frames.push_back(WireFrame::ToRelayStopCloseWrite {
                            relay: relay_idx,
                            from_side: side,
                            conn_id: conn,
                            stream_id: stream,
                        });
                    }
                } else if let Some(&(other, remote_conn, remote_stream)) =
                    self.dcutr_streams.get(&(side, conn, stream))
                {
                    self.frames.push_back(WireFrame::ToAgentRemoteWriteClosed {
                        side: other,
                        peer: self.peers[side],
                        conn_id: remote_conn,
                        stream_id: remote_stream,
                    });
                }
            }
            SwarmCmd::ResetStream { peer, conn, stream } => {
                if let Some(relay_idx) = self.relay_index(&peer) {
                    if self.relays[relay_idx]
                        .hop_streams
                        .contains_key(&(side, conn, stream))
                    {
                        self.frames.push_back(WireFrame::ToRelayHopReset {
                            relay: relay_idx,
                            from_side: side,
                            conn_id: conn,
                            stream_id: stream,
                        });
                    } else if self.relays[relay_idx]
                        .stop_to_hop
                        .contains_key(&(side, conn, stream))
                        || self.relays[relay_idx]
                            .third_party_stops
                            .contains_key(&(side, conn, stream))
                    {
                        self.frames.push_back(WireFrame::ToRelayStopReset {
                            relay: relay_idx,
                            from_side: side,
                            conn_id: conn,
                            stream_id: stream,
                        });
                    }
                } else if let Some(&(other, remote_conn, remote_stream)) =
                    self.dcutr_streams.get(&(side, conn, stream))
                {
                    self.frames.push_back(WireFrame::ToAgentStreamClosed {
                        side: other,
                        peer: self.peers[side],
                        conn_id: remote_conn,
                        stream_id: remote_stream,
                    });
                }
            }
            SwarmCmd::PromoteBridge { handoff, result } => {
                let Some(relay_idx) = self.relay_index(&handoff.relay) else {
                    return;
                };
                if !handoff.unsent_data.is_empty() && handoff.role == BridgeRole::Responder {
                    self.frames.push_back(WireFrame::ToRelayStopData {
                        relay: relay_idx,
                        from_side: side,
                        conn_id: handoff.inner_conn,
                        stream_id: handoff.stream_id,
                        data: handoff.unsent_data.clone(),
                    });
                }
                let Ok(circuit_id) = result else {
                    return;
                };
                match handoff.role {
                    BridgeRole::Responder => {
                        if let Some(&(_, hop_conn, hop_stream)) = self.relays[relay_idx]
                            .stop_to_hop
                            .get(&(side, handoff.inner_conn, handoff.stream_id))
                        {
                            self.bridged_pending.push(BridgedPending {
                                relay: relay_idx,
                                a_hop: (hop_conn, hop_stream),
                                a_circuit: None,
                                b_circuit: Some(circuit_id),
                            });
                        }
                    }
                    BridgeRole::Initiator => {
                        if let Some(entry) = self.bridged_pending.iter_mut().find(|e| {
                            e.relay == relay_idx
                                && e.a_hop == (handoff.inner_conn, handoff.stream_id)
                                && e.a_circuit.is_none()
                        }) {
                            entry.a_circuit = Some(circuit_id);
                            if let Some(b_circuit) = entry.b_circuit {
                                self.frames.push_back(WireFrame::CircuitEstablished {
                                    relay: relay_idx,
                                    a_circuit: circuit_id,
                                    b_circuit,
                                });
                            }
                        }
                    }
                }
            }
        }
    }

    fn process_nat_action(&mut self, side: usize, action: NatAction) {
        match action {
            NatAction::SendRandomUdp {
                peer,
                attempt,
                target,
                ..
            } => {
                self.blasts_seen += 1;
                if !is_valid_global_quic_unicast(&target) && self.violations.punch_safety.is_none()
                {
                    self.violations.punch_safety = Some(format!(
                        "side {side} emitted SendRandomUdp with invalid target {target}"
                    ));
                }
                self.active_inbound_blast[side] =
                    Some((self.inbound_epoch[side], peer, attempt, target));
            }
            NatAction::CloseConnection { conn_id } => {
                self.close_local_connection(side, conn_id, ConnectionCloseReason::Local);
            }
        }
    }

    fn close_local_connection(
        &mut self,
        side: usize,
        conn_id: ConnectionId,
        reason: ConnectionCloseReason,
    ) {
        self.pending_dials
            .retain(|d| !(d.side == side && d.conn == Some(conn_id)));

        if let Some(peer) = self.swarms[side].peer_for_conn(conn_id) {
            self.on_conn_lost_relay_cleanup(side, peer, conn_id);
            let other_pair = self.unlink_peer_conn(side, conn_id);
            self.feed_event(
                side,
                SwarmEvent::ConnectionClosed {
                    peer_id: peer,
                    conn_id,
                    reason,
                },
                conn_id.is_circuit(),
                None,
                false,
            );
            if let Some(other_conn) = other_pair {
                let other = 1 - side;
                if self.swarms[other].peer_for_conn(other_conn) == Some(self.peers[side]) {
                    self.feed_event(
                        other,
                        SwarmEvent::ConnectionClosed {
                            peer_id: self.peers[side],
                            conn_id: other_conn,
                            reason: ConnectionCloseReason::Remote { code: 0 },
                        },
                        other_conn.is_circuit(),
                        None,
                        false,
                    );
                }
            }
        } else if self.swarms[side].circuit_slots.remove(&conn_id) {
            self.swarms[side].circuit_relays.remove(&conn_id);
            self.swarms[side].remote_addrs.remove(&conn_id);
            self.swarms[side].forget_blocked_conn(conn_id);
            self.check_closed_not_punched(side, conn_id);
        }
    }

    fn unlink_peer_conn(&mut self, side: usize, conn_id: ConnectionId) -> Option<ConnectionId> {
        if side == SIDE_A
            && let Some(b_c) = self.circuit_pairs.remove(&conn_id)
        {
            self.circuit_pairs_rev.remove(&b_c);
            return Some(b_c);
        }
        if side == SIDE_B
            && let Some(a_c) = self.circuit_pairs_rev.remove(&conn_id)
        {
            self.circuit_pairs.remove(&a_c);
            return Some(a_c);
        }
        if let Some(other_c) = self.direct_pairs.remove(&(side, conn_id)) {
            self.direct_pairs.remove(&(1 - side, other_c));
            return Some(other_c);
        }
        None
    }

    fn on_conn_lost_relay_cleanup(&mut self, side: usize, peer: PeerId, conn_id: ConnectionId) {
        if let Some(relay_idx) = self.relay_index(&peer) {
            let side_peer = self.peers[side];
            if self.relays[relay_idx]
                .reservations
                .get(&side_peer)
                .is_some_and(|r| r.conn_id == conn_id)
            {
                self.relays[relay_idx].reservations.remove(&side_peer);
            }
            let affected_hops: Vec<(usize, ConnectionId, StreamId)> = self.relays[relay_idx]
                .hop_streams
                .keys()
                .filter(|&&(s, c, _)| s == side && c == conn_id)
                .copied()
                .collect();
            for key in affected_hops {
                if let Some(mut hop) = self.relays[relay_idx].hop_streams.remove(&key) {
                    hop.machine.on_remote_reset();
                    if let HopStreamState::AwaitingStop {
                        dest_side,
                        dest_conn,
                        stop_stream,
                        ..
                    } = hop.state
                    {
                        self.relays[relay_idx].stop_to_hop.remove(&(
                            dest_side,
                            dest_conn,
                            stop_stream,
                        ));
                        self.frames.push_back(WireFrame::ToAgentStreamClosed {
                            side: dest_side,
                            peer: self.relay_peers[relay_idx],
                            conn_id: dest_conn,
                            stream_id: stop_stream,
                        });
                    }
                }
            }
            let affected_stops: Vec<(usize, ConnectionId, StreamId)> = self.relays[relay_idx]
                .stop_to_hop
                .keys()
                .filter(|&&(s, c, _)| s == side && c == conn_id)
                .copied()
                .collect();
            for stop_key in affected_stops {
                if let Some(hop_key) = self.relays[relay_idx].stop_to_hop.remove(&stop_key) {
                    self.handle_relay_stop_reset(relay_idx, hop_key);
                }
            }
            self.relays[relay_idx]
                .third_party_stops
                .retain(|&(s, c, _), _| !(s == side && c == conn_id));
            if side == SIDE_B {
                self.stop_streams_on_b.retain(|&(c, _)| c != conn_id);
                self.stop_inbound_buf.retain(|&(c, _), _| c != conn_id);
                self.pending_stop_cap_refusals
                    .retain(|&(c, _), _| c != conn_id);
            }
        }
        if side == SIDE_B && self.autonat_index(&peer).is_some() {
            self.autonat_streams.retain(|&(c, _), _| c != conn_id);
        }
    }

    fn establish_conn(
        &mut self,
        side: usize,
        peer: PeerId,
        conn_id: ConnectionId,
        outbound: bool,
        remote_addr: Multiaddr,
        send_identify: bool,
    ) {
        let is_circuit = conn_id.is_circuit();
        if let Some(old) = self.swarms[side].connection(&peer) {
            let old_path = if old.is_circuit() {
                let relay = self.swarms[side]
                    .circuit_relays
                    .get(&old)
                    .copied()
                    .unwrap_or(self.relay_peers[0]);
                Path::Relayed { relay }
            } else {
                Path::Direct
            };
            let new_path = if is_circuit {
                let relay = self.swarms[side]
                    .circuit_relays
                    .get(&conn_id)
                    .copied()
                    .unwrap_or(self.relay_peers[0]);
                Path::Relayed { relay }
            } else {
                Path::Direct
            };
            self.on_conn_lost_relay_cleanup(side, peer, old);
            self.unlink_peer_conn(side, old);
            self.feed_event(
                side,
                SwarmEvent::ConnectionReplaced {
                    peer_id: peer,
                    old,
                    new: conn_id,
                    old_path,
                    new_path,
                    new_outbound: outbound,
                },
                is_circuit,
                Some(remote_addr),
                false,
            );
        } else {
            self.feed_event(
                side,
                SwarmEvent::ConnectionEstablished {
                    peer_id: peer,
                    conn_id,
                    outbound,
                },
                is_circuit,
                Some(remote_addr),
                false,
            );
        }

        if self.swarms[side].connection(&peer) != Some(conn_id) {
            return;
        }
        if send_identify {
            let obs = self.observed_addr_for_side(side);
            self.feed_event(
                side,
                SwarmEvent::IdentifyReceived {
                    peer_id: peer,
                    conn_id,
                    info: IdentifyMessage {
                        observed_addr: Some(obs.to_bytes()),
                        ..IdentifyMessage::default()
                    },
                },
                is_circuit,
                None,
                false,
            );
        }
        if self.swarms[side].connection(&peer) != Some(conn_id) {
            return;
        }
        let protocols = self.protocols_for_peer(&peer);
        self.feed_event(
            side,
            SwarmEvent::PeerReady {
                peer_id: peer,
                conn_id,
                protocols,
            },
            is_circuit,
            None,
            false,
        );
    }

    fn establish_direct_between_agents(&mut self, dialer: usize, dialer_conn: ConnectionId) {
        let listener = 1 - dialer;
        let listener_conn = self.swarms[listener].alloc_conn_id();
        self.direct_pairs
            .insert((dialer, dialer_conn), listener_conn);
        self.direct_pairs
            .insert((listener, listener_conn), dialer_conn);

        let listener_addr = self.concrete_addr_for_peer(&self.peers[listener]);
        let dialer_addr = self.concrete_addr_for_peer(&self.peers[dialer]);

        self.establish_conn(
            dialer,
            self.peers[listener],
            dialer_conn,
            true,
            listener_addr,
            false,
        );
        self.establish_conn(
            listener,
            self.peers[dialer],
            listener_conn,
            false,
            dialer_addr,
            false,
        );
    }

    fn tick_both(&mut self) {
        let now = self.now();
        self.active_inbound_blast = [None, None];
        self.agents[SIDE_A].handle_tick(&mut self.swarms[SIDE_A], now);
        self.drain_side(SIDE_A);
        self.agents[SIDE_B].handle_tick(&mut self.swarms[SIDE_B], now);
        self.autonat_oracle.settle(now.monotonic_ms);
        self.drain_side(SIDE_B);
    }

    pub fn apply(&mut self, action: NatSimAction) {
        match action {
            NatSimAction::StartConnect {
                direct_racing,
                allow_relay,
                with_deadline,
            } => {
                let id = ConnectId::from_u64(self.next_connect_id);
                self.next_connect_id += 1;
                let mut target_addrs = Vec::new();
                if self.next_connect_id.is_multiple_of(2)
                    && let Some(info) = self.agents[SIDE_B].active_reservation()
                {
                    target_addrs.push(Self::circuit_remote_addr(info.relay));
                }
                let legs = ConnectLegs {
                    direct_racing,
                    allow_relay,
                    target_addrs,
                    deadline_ms: with_deadline.then_some(self.mono_ms + 3_000),
                };
                self.attempts.insert(id, AttemptTrack::default());
                let now = self.now();
                let b_peer = self.peers[SIDE_B];
                self.agents[SIDE_A].connect(&mut self.swarms[SIDE_A], id, b_peer, legs, now);
                self.drain_side(SIDE_A);

                if direct_racing {
                    let conn = self.swarms[SIDE_A].alloc_conn_id();
                    let addr =
                        PeerAddr::new(parse_maddr(B_ADDR_0), b_peer).expect("valid B peer addr");
                    self.pending_dials.push_back(PendingDial {
                        side: SIDE_A,
                        token: None,
                        connect_id: Some(id),
                        addr,
                        conn: Some(conn),
                        is_deferred: false,
                    });
                }
            }
            NatSimAction::CancelConnect => {
                let active_id = self
                    .attempts
                    .iter()
                    .find_map(|(id, t)| t.is_active_for_action().then_some(*id));
                if let Some(id) = active_id {
                    let now = self.now();
                    if let Some(t) = self.attempts.get_mut(&id) {
                        t.cancelled = true;
                    }
                    self.pending_dials.retain(|d| d.connect_id != Some(id));
                    self.agents[SIDE_A].cancel(&mut self.swarms[SIDE_A], id, now);
                    self.drain_side(SIDE_A);
                }
            }
            NatSimAction::SettleConnect { keep_current } => {
                let active_id = self
                    .attempts
                    .iter()
                    .find_map(|(id, t)| t.is_active_for_action().then_some(*id));
                if let Some(id) = active_id {
                    let now = self.now();
                    let b_peer = self.peers[SIDE_B];
                    let kept = if keep_current {
                        self.swarms[SIDE_A].connection(&b_peer)
                    } else {
                        None
                    };
                    if let Some(t) = self.attempts.get_mut(&id) {
                        t.settled = Some(kept);
                    }
                    self.agents[SIDE_A].settled(&mut self.swarms[SIDE_A], id, kept, now);
                    self.drain_side(SIDE_A);
                }
            }
            NatSimAction::CompleteDial { side, succeed } => {
                let side = (side as usize) % 2;
                self.complete_one_dial(side, succeed);
            }
            NatSimAction::DeliverNext { split_half } => {
                self.deliver_one_frame(split_half);
            }
            NatSimAction::ArmBackpressure { side } => {
                let side = (side as usize) % 2;
                self.swarms[side].arm_full = true;
            }
            NatSimAction::DeliverWritable { side } => {
                let side = (side as usize) % 2;
                self.deliver_one_writable(side);
            }
            NatSimAction::ResetSomeStream { side } => {
                let side = (side as usize) % 2;
                self.reset_one_owned_stream(side);
            }
            NatSimAction::DropConn { side, target } => {
                let side = (side as usize) % 2;
                let peer = self.target_peer(side, target);
                if let Some(conn_id) = self.swarms[side].connection(&peer) {
                    self.close_local_connection(
                        side,
                        conn_id,
                        ConnectionCloseReason::Remote { code: 0 },
                    );
                }
            }
            NatSimAction::ReplaceConn { side, target } => {
                let side = (side as usize) % 2;
                let peer = self.target_peer(side, target);
                if self.swarms[side].connection(&peer).is_some() {
                    let new_conn = self.swarms[side].alloc_conn_id();
                    if peer == self.peers[1 - side] {
                        self.establish_direct_between_agents(side, new_conn);
                    } else {
                        let remote_addr = self.concrete_addr_for_peer(&peer);
                        let send_identify = self.relay_index(&peer).is_some()
                            || self.autonat_index(&peer).is_some();
                        self.establish_conn(side, peer, new_conn, true, remote_addr, send_identify);
                    }
                }
            }
            NatSimAction::SetAutoNatAnswer { server, mode } => {
                let idx = (server as usize) % 3;
                self.autonat_modes[idx] = AutoNatMode::from_u8(mode);
            }
            NatSimAction::SetRelayMode {
                relay,
                allow_reserve,
                allow_connect,
            } => {
                let idx = (relay as usize) % 2;
                self.relays[idx].allow_reserve = allow_reserve;
                self.relays[idx].allow_connect = allow_connect;
            }
            NatSimAction::InboundStopFromThirdPeer { relay } => {
                let relay_idx = (relay as usize) % 2;
                self.inject_third_party_stop(relay_idx);
            }
            NatSimAction::InjectUntrustedControl { side, proto } => {
                let side = (side as usize) % 2;
                self.inject_untrusted_control(side, proto);
            }
            NatSimAction::PunchSendFail { side } => {
                let side = (side as usize) % 2;
                if let Some((_, peer, attempt, target)) = self.active_inbound_blast[side].clone() {
                    self.agents[side].punch_send_failed(
                        peer,
                        attempt,
                        target.clone(),
                        "udp send failed".to_owned(),
                    );
                    self.agents[side].punch_send_failed(
                        peer,
                        attempt,
                        target,
                        "udp send failed again".to_owned(),
                    );
                    self.drain_side(side);
                }
            }
            NatSimAction::Resume { side } => {
                let side = (side as usize) % 2;
                let now = self.now();
                self.agents[side].resume(&mut self.swarms[side], now);
                self.drain_side(side);
            }
            NatSimAction::Tick { delta_ms } => {
                self.mono_ms = self.mono_ms.saturating_add(delta_ms);
                self.tick_both();
            }
            NatSimAction::Quiesce => {
                self.quiesce();
            }
        }
    }

    fn complete_one_dial(&mut self, side: usize, succeed: bool) -> bool {
        let Some(pos) = self.pending_dials.iter().position(|d| d.side == side) else {
            return false;
        };
        let dial = self.pending_dials.remove(pos).expect("position valid");
        let now = self.now();
        let peer = *dial.addr.peer_id();

        if dial.is_deferred {
            let Some(token) = dial.token else {
                return true;
            };
            if !self.agents[side].deferred_dial_wanted(token, now) {
                return true;
            }
            if !succeed {
                self.agents[side].dial_result(
                    &mut self.swarms[side],
                    token,
                    Err("dns failed".to_owned()),
                    now,
                );
                self.drain_side(side);
                return true;
            }
            let conn_id = self.swarms[side].alloc_conn_id();
            self.agents[side].dial_result(&mut self.swarms[side], token, Ok(conn_id), now);
            let mut immediately_closed = false;
            let mut actions = Vec::new();
            while let Some(a) = self.agents[side].poll_action() {
                if matches!(a, NatAction::CloseConnection { conn_id: c } if c == conn_id) {
                    immediately_closed = true;
                }
                actions.push(a);
            }
            let cmds = self.swarms[side].take_cmds();
            let mut events = Vec::new();
            while let Some(ev) = self.agents[side].poll_event() {
                events.push(ev);
            }
            for ev in events {
                self.observe_nat_event(side, ev);
            }
            for cmd in cmds {
                self.process_swarm_cmd(side, cmd);
            }
            for a in actions {
                self.process_nat_action(side, a);
            }
            if immediately_closed {
                return true;
            }
            let remote_addr = self.concrete_addr_for_peer(&peer);
            let send_identify =
                self.relay_index(&peer).is_some() || self.autonat_index(&peer).is_some();
            self.establish_conn(side, peer, conn_id, true, remote_addr, send_identify);
            return true;
        }

        let Some(conn_id) = dial.conn else {
            return true;
        };
        if !succeed {
            self.feed_event(
                side,
                SwarmEvent::DialFailed {
                    conn_id,
                    addr: dial.addr,
                    reason: "dial failed".to_owned(),
                },
                false,
                None,
                false,
            );
            return true;
        }

        if peer == self.peers[1 - side] {
            self.establish_direct_between_agents(side, conn_id);
        } else {
            let remote_addr = self.concrete_addr_for_peer(&peer);
            let send_identify =
                self.relay_index(&peer).is_some() || self.autonat_index(&peer).is_some();
            self.establish_conn(side, peer, conn_id, true, remote_addr, send_identify);
        }
        true
    }

    fn deliver_one_writable(&mut self, side: usize) -> bool {
        let Some((peer_id, conn_id, stream_id)) = self.swarms[side].blocked_streams.pop_front()
        else {
            return false;
        };
        if self.swarms[side].connection(&peer_id) != Some(conn_id) {
            return false;
        }
        self.feed_event(
            side,
            SwarmEvent::StreamWritable {
                peer_id,
                conn_id,
                stream_id,
            },
            conn_id.is_circuit(),
            None,
            false,
        );
        true
    }

    fn reset_one_owned_stream(&mut self, side: usize) {
        let candidate = self.conn_streams[side]
            .iter()
            .find_map(|(&conn_id, streams)| {
                let peer = self.swarms[side].peer_for_conn(conn_id)?;
                streams
                    .iter()
                    .find(|&&s| self.agents[side].owns_stream(conn_id, s))
                    .map(|&s| (peer, conn_id, s))
            });
        let Some((peer_id, conn_id, stream_id)) = candidate else {
            return;
        };
        if stream_id.as_u64().is_multiple_of(2) {
            self.feed_event(
                side,
                SwarmEvent::StreamWriteStopped {
                    peer_id,
                    conn_id,
                    stream_id,
                    error_code: 0,
                },
                conn_id.is_circuit(),
                None,
                true,
            );
        }
        self.feed_event(
            side,
            SwarmEvent::StreamClosed {
                peer_id,
                conn_id,
                stream_id,
            },
            conn_id.is_circuit(),
            None,
            true,
        );
        if let Some(relay_idx) = self.relay_index(&peer_id) {
            if self.relays[relay_idx]
                .hop_streams
                .contains_key(&(side, conn_id, stream_id))
            {
                self.handle_relay_hop_reset(relay_idx, side, conn_id, stream_id);
            } else if let Some(hop_key) = self.relays[relay_idx]
                .stop_to_hop
                .remove(&(side, conn_id, stream_id))
            {
                self.handle_relay_stop_reset(relay_idx, hop_key);
            } else {
                self.relays[relay_idx]
                    .third_party_stops
                    .remove(&(side, conn_id, stream_id));
            }
        } else if self.autonat_index(&peer_id).is_some() {
            self.autonat_streams.remove(&(conn_id, stream_id));
        } else if let Some((other, remote_conn, remote_stream)) =
            self.dcutr_streams.remove(&(side, conn_id, stream_id))
        {
            self.dcutr_streams
                .remove(&(other, remote_conn, remote_stream));
            if self.swarms[other].connection(&self.peers[side]) == Some(remote_conn) {
                self.feed_event(
                    other,
                    SwarmEvent::StreamClosed {
                        peer_id: self.peers[side],
                        conn_id: remote_conn,
                        stream_id: remote_stream,
                    },
                    remote_conn.is_circuit(),
                    None,
                    false,
                );
            }
        }
    }

    fn inject_third_party_stop(&mut self, relay_idx: usize) {
        let b_peer = self.peers[SIDE_B];
        let unix_now = self.unix_now();
        let Some(res) = self.relays[relay_idx].reservations.get(&b_peer).cloned() else {
            return;
        };
        if unix_now >= res.expires_unix_secs {
            return;
        }
        let relay_peer = self.relay_peers[relay_idx];
        if self.swarms[SIDE_B].connection(&relay_peer) != Some(res.conn_id) {
            return;
        }
        let stop_stream = self.swarms[SIDE_B].alloc_stream_id();
        let mut stop = StopInitiator::new(self.third_peer, None);
        let mut stop_bytes = Vec::new();
        while let Some(out) = stop.poll_output() {
            if let StopInitiatorOutput::Outbound(data) = out {
                stop_bytes.extend_from_slice(&data);
            }
        }
        self.relays[relay_idx]
            .third_party_stops
            .insert((SIDE_B, res.conn_id, stop_stream), stop);
        self.stop_streams_on_b.insert((res.conn_id, stop_stream));
        self.frames.push_back(WireFrame::InboundStreamReady {
            side: SIDE_B,
            peer: relay_peer,
            conn_id: res.conn_id,
            stream_id: stop_stream,
            protocol_id: STOP_PROTOCOL_ID.to_owned(),
        });
        self.frames.push_back(WireFrame::ToAgentData {
            side: SIDE_B,
            peer: relay_peer,
            conn_id: res.conn_id,
            stream_id: stop_stream,
            data: stop_bytes,
        });
    }

    fn inject_untrusted_control(&mut self, side: usize, proto: u8) {
        let peer = self.untrusted_peer;
        let conn_id = match self.swarms[side].connection(&peer) {
            Some(c) => c,
            None => {
                let c = self.swarms[side].alloc_conn_id();
                self.establish_conn(side, peer, c, false, parse_maddr(UNTRUSTED_ADDR), false);
                c
            }
        };
        let protocol_id = match proto % 4 {
            0 => HOP_PROTOCOL_ID,
            1 => STOP_PROTOCOL_ID,
            2 => DCUTR_PROTOCOL_ID,
            _ => AUTONAT_PROTOCOL_ID,
        };
        let stream_id = self.swarms[side].alloc_stream_id();

        let handled_ready = self.feed_event(
            side,
            SwarmEvent::StreamReady {
                peer_id: peer,
                conn_id,
                stream_id,
                protocol_id: protocol_id.to_owned(),
                initiated_locally: false,
            },
            false,
            None,
            true,
        );
        if (!handled_ready || !self.agents[side].owns_stream(conn_id, stream_id))
            && self.violations.stream_ownership_clean.is_none()
        {
            self.violations.stream_ownership_clean = Some(format!(
                "side {side} failed to claim untrusted inbound {protocol_id} stream"
            ));
        }

        self.feed_event(
            side,
            SwarmEvent::StreamData {
                peer_id: peer,
                conn_id,
                stream_id,
                data: Bytes::from_static(b"\x01\x00"),
            },
            false,
            None,
            true,
        );
        self.feed_event(
            side,
            SwarmEvent::StreamClosed {
                peer_id: peer,
                conn_id,
                stream_id,
            },
            false,
            None,
            true,
        );
    }

    fn deliver_one_frame(&mut self, split_half: bool) -> bool {
        let Some(frame) = self.frames.pop_front() else {
            return false;
        };
        match frame {
            WireFrame::OutboundStreamReady {
                side,
                peer,
                conn_id,
                stream_id,
                protocol_id,
            } => {
                if self.swarms[side].connection(&peer) != Some(conn_id) {
                    return true;
                }
                self.feed_event(
                    side,
                    SwarmEvent::StreamReady {
                        peer_id: peer,
                        conn_id,
                        stream_id,
                        protocol_id,
                        initiated_locally: true,
                    },
                    conn_id.is_circuit(),
                    None,
                    false,
                );
            }
            WireFrame::InboundStreamReady {
                side,
                peer,
                conn_id,
                stream_id,
                protocol_id,
            } => {
                if self.swarms[side].connection(&peer) != Some(conn_id) {
                    return true;
                }
                self.feed_event(
                    side,
                    SwarmEvent::StreamReady {
                        peer_id: peer,
                        conn_id,
                        stream_id,
                        protocol_id,
                        initiated_locally: false,
                    },
                    conn_id.is_circuit(),
                    None,
                    true,
                );
            }
            WireFrame::ToAgentData {
                side,
                peer,
                conn_id,
                stream_id,
                data,
            } => {
                if self.swarms[side].connection(&peer) != Some(conn_id) {
                    return true;
                }
                let chunk = if split_half && data.len() > 1 {
                    let cut = data.len() / 2;
                    let head = data[..cut].to_vec();
                    let tail = data[cut..].to_vec();
                    self.frames.push_front(WireFrame::ToAgentData {
                        side,
                        peer,
                        conn_id,
                        stream_id,
                        data: tail,
                    });
                    head
                } else {
                    data
                };
                let was_owned = self.agents[side].owns_stream(conn_id, stream_id);
                let autonat_vote = if side == SIDE_B
                    && was_owned
                    && let Some(st) = self.autonat_streams.get_mut(&(conn_id, stream_id))
                    && st.answered
                {
                    st.delivered_len += chunk.len();
                    if st.delivered_len >= st.response_len && st.vote_conclusive {
                        let server_peer = self.autonat_peers[st.server_idx];
                        let addrs = st.vote_addrs.take().unwrap_or_default();
                        st.vote_conclusive = false;
                        Some((server_peer, addrs))
                    } else {
                        None
                    }
                } else {
                    None
                };

                if let Some((server_peer, addrs)) = autonat_vote {
                    self.autonat_oracle
                        .record_vote(server_peer, addrs, self.mono_ms);
                }

                self.feed_event(
                    side,
                    SwarmEvent::StreamData {
                        peer_id: peer,
                        conn_id,
                        stream_id,
                        data: Bytes::from(chunk),
                    },
                    conn_id.is_circuit(),
                    None,
                    false,
                );
            }
            WireFrame::ToAgentRemoteWriteClosed {
                side,
                peer,
                conn_id,
                stream_id,
            } => {
                if self.swarms[side].connection(&peer) != Some(conn_id) {
                    return true;
                }
                self.feed_event(
                    side,
                    SwarmEvent::StreamRemoteWriteClosed {
                        peer_id: peer,
                        conn_id,
                        stream_id,
                    },
                    conn_id.is_circuit(),
                    None,
                    false,
                );
            }
            WireFrame::ToAgentStreamClosed {
                side,
                peer,
                conn_id,
                stream_id,
            } => {
                if self.swarms[side].connection(&peer) != Some(conn_id) {
                    return true;
                }
                self.feed_event(
                    side,
                    SwarmEvent::StreamClosed {
                        peer_id: peer,
                        conn_id,
                        stream_id,
                    },
                    conn_id.is_circuit(),
                    None,
                    false,
                );
            }
            WireFrame::ToRelayHopData {
                relay,
                from_side,
                conn_id,
                stream_id,
                data,
            } => {
                let chunk = if split_half && data.len() > 1 {
                    let cut = data.len() / 2;
                    let head = data[..cut].to_vec();
                    let tail = data[cut..].to_vec();
                    self.frames.push_front(WireFrame::ToRelayHopData {
                        relay,
                        from_side,
                        conn_id,
                        stream_id,
                        data: tail,
                    });
                    head
                } else {
                    data
                };
                self.handle_relay_hop_data(relay, from_side, conn_id, stream_id, &chunk);
            }
            WireFrame::ToRelayHopCloseWrite {
                relay,
                from_side,
                conn_id,
                stream_id,
            } => {
                if let Some(hop) = self.relays[relay]
                    .hop_streams
                    .get_mut(&(from_side, conn_id, stream_id))
                {
                    hop.machine.on_remote_write_closed();
                }
            }
            WireFrame::ToRelayHopReset {
                relay,
                from_side,
                conn_id,
                stream_id,
            } => {
                self.handle_relay_hop_reset(relay, from_side, conn_id, stream_id);
            }
            WireFrame::ToRelayStopData {
                relay,
                from_side,
                conn_id,
                stream_id,
                data,
            } => {
                let chunk = if split_half && data.len() > 1 {
                    let cut = data.len() / 2;
                    let head = data[..cut].to_vec();
                    let tail = data[cut..].to_vec();
                    self.frames.push_front(WireFrame::ToRelayStopData {
                        relay,
                        from_side,
                        conn_id,
                        stream_id,
                        data: tail,
                    });
                    head
                } else {
                    data
                };
                self.handle_relay_stop_data(relay, from_side, conn_id, stream_id, &chunk);
            }
            WireFrame::ToRelayStopCloseWrite {
                relay,
                from_side,
                conn_id,
                stream_id,
            } => {
                if let Some(&hop_key) = self.relays[relay]
                    .stop_to_hop
                    .get(&(from_side, conn_id, stream_id))
                {
                    let outcomes = self.feed_stop_initiator(relay, hop_key, |stop| {
                        stop.on_remote_write_closed();
                    });
                    self.apply_stop_outcomes(relay, hop_key, outcomes);
                } else if let Some(stop) = self.relays[relay]
                    .third_party_stops
                    .get_mut(&(from_side, conn_id, stream_id))
                {
                    stop.on_remote_write_closed();
                }
            }
            WireFrame::ToRelayStopReset {
                relay,
                from_side,
                conn_id,
                stream_id,
            } => {
                if let Some(hop_key) = self.relays[relay]
                    .stop_to_hop
                    .remove(&(from_side, conn_id, stream_id))
                {
                    self.handle_relay_stop_reset(relay, hop_key);
                } else {
                    self.relays[relay]
                        .third_party_stops
                        .remove(&(from_side, conn_id, stream_id));
                }
            }
            WireFrame::ToAutoNatData {
                server,
                conn_id,
                stream_id,
                data,
            } => {
                let chunk = if split_half && data.len() > 1 {
                    let cut = data.len() / 2;
                    let head = data[..cut].to_vec();
                    let tail = data[cut..].to_vec();
                    self.frames.push_front(WireFrame::ToAutoNatData {
                        server,
                        conn_id,
                        stream_id,
                        data: tail,
                    });
                    head
                } else {
                    data
                };
                self.handle_autonat_data(server, conn_id, stream_id, &chunk);
            }
            WireFrame::CircuitEstablished {
                relay,
                a_circuit,
                b_circuit,
            } => {
                let a_alive = self.swarms[SIDE_A].circuit_slots.contains(&a_circuit);
                let b_alive = self.swarms[SIDE_B].circuit_slots.contains(&b_circuit);
                if !a_alive || !b_alive {
                    return true;
                }
                self.circuit_pairs.insert(a_circuit, b_circuit);
                self.circuit_pairs_rev.insert(b_circuit, a_circuit);
                let circuit_addr = Self::circuit_remote_addr(self.relay_peers[relay]);
                self.establish_conn(
                    SIDE_A,
                    self.peers[SIDE_B],
                    a_circuit,
                    true,
                    circuit_addr.clone(),
                    false,
                );
                self.establish_conn(
                    SIDE_B,
                    self.peers[SIDE_A],
                    b_circuit,
                    false,
                    circuit_addr,
                    false,
                );
            }
        }
        true
    }

    fn handle_relay_hop_data(
        &mut self,
        relay: usize,
        from_side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: &[u8],
    ) {
        let key = (from_side, conn_id, stream_id);
        let outputs = {
            let Some(hop) = self.relays[relay].hop_streams.get_mut(&key) else {
                return;
            };
            if hop.machine.on_data(data).is_err() {
                return;
            }
            let mut out = Vec::new();
            while let Some(o) = hop.machine.poll_output() {
                out.push(o);
            }
            out
        };

        let relay_peer = self.relay_peers[relay];
        for output in outputs {
            match output {
                HopResponderOutput::Request(HopRequest::Reserve) => {
                    let allow = self.relays[relay].allow_reserve
                        && self.swarms[from_side].connection(&relay_peer) == Some(conn_id);
                    let expire = self.unix_now() + RESERVATION_TTL_SECS;
                    let from_peer = self.peers[from_side];
                    let resp_outputs = {
                        if allow {
                            self.relays[relay].reservations.insert(
                                from_peer,
                                RelayReservation {
                                    conn_id,
                                    expires_unix_secs: expire,
                                },
                            );
                        }
                        let Some(hop) = self.relays[relay].hop_streams.get_mut(&key) else {
                            continue;
                        };
                        if allow {
                            let _ = hop.machine.accept_reservation(
                                Reservation {
                                    expire: Some(expire),
                                    addrs: Vec::new(),
                                    voucher: None,
                                },
                                None,
                            );
                        } else {
                            let _ = hop.machine.reject(Status::PermissionDenied);
                        }
                        hop.state = HopStreamState::Done;
                        let mut out = Vec::new();
                        while let Some(o) = hop.machine.poll_output() {
                            out.push(o);
                        }
                        out
                    };
                    self.queue_hop_outputs(relay_peer, from_side, conn_id, stream_id, resp_outputs);
                }
                HopResponderOutput::Request(HopRequest::Connect {
                    destination_peer_id,
                }) => {
                    let dest_side = self.peers.iter().position(|p| *p == destination_peer_id);
                    let valid_res = dest_side.and_then(|ds| {
                        let res = self.relays[relay]
                            .reservations
                            .get(&destination_peer_id)
                            .cloned()?;
                        if self.unix_now() < res.expires_unix_secs
                            && self.swarms[ds].connection(&relay_peer) == Some(res.conn_id)
                        {
                            Some((ds, res.conn_id))
                        } else {
                            None
                        }
                    });

                    if !self.relays[relay].allow_connect {
                        let resp_outputs = self.reject_hop(relay, key, Status::PermissionDenied);
                        self.queue_hop_outputs(
                            relay_peer,
                            from_side,
                            conn_id,
                            stream_id,
                            resp_outputs,
                        );
                    } else if let Some((dest_side, dest_conn)) = valid_res {
                        let stop_stream = self.swarms[dest_side].alloc_stream_id();
                        let mut stop = StopInitiator::new(self.peers[from_side], None);
                        let mut stop_bytes = Vec::new();
                        while let Some(o) = stop.poll_output() {
                            if let StopInitiatorOutput::Outbound(bytes) = o {
                                stop_bytes.extend_from_slice(&bytes);
                            }
                        }
                        if let Some(hop) = self.relays[relay].hop_streams.get_mut(&key) {
                            hop.state = HopStreamState::AwaitingStop {
                                dest_side,
                                dest_conn,
                                stop_stream,
                                stop,
                            };
                        }
                        self.relays[relay]
                            .stop_to_hop
                            .insert((dest_side, dest_conn, stop_stream), key);
                        if dest_side == SIDE_B {
                            self.stop_streams_on_b.insert((dest_conn, stop_stream));
                        }
                        self.frames.push_back(WireFrame::InboundStreamReady {
                            side: dest_side,
                            peer: relay_peer,
                            conn_id: dest_conn,
                            stream_id: stop_stream,
                            protocol_id: STOP_PROTOCOL_ID.to_owned(),
                        });
                        self.frames.push_back(WireFrame::ToAgentData {
                            side: dest_side,
                            peer: relay_peer,
                            conn_id: dest_conn,
                            stream_id: stop_stream,
                            data: stop_bytes,
                        });
                    } else {
                        let resp_outputs = self.reject_hop(relay, key, Status::NoReservation);
                        self.queue_hop_outputs(
                            relay_peer,
                            from_side,
                            conn_id,
                            stream_id,
                            resp_outputs,
                        );
                    }
                }
                other => {
                    self.queue_hop_outputs(relay_peer, from_side, conn_id, stream_id, vec![other]);
                }
            }
        }
    }

    fn reject_hop(
        &mut self,
        relay: usize,
        key: (usize, ConnectionId, StreamId),
        status: Status,
    ) -> Vec<HopResponderOutput> {
        let Some(hop) = self.relays[relay].hop_streams.get_mut(&key) else {
            return Vec::new();
        };
        let _ = hop.machine.reject(status);
        hop.state = HopStreamState::Done;
        let mut out = Vec::new();
        while let Some(o) = hop.machine.poll_output() {
            out.push(o);
        }
        out
    }

    fn queue_hop_outputs(
        &mut self,
        relay_peer: PeerId,
        side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        outputs: Vec<HopResponderOutput>,
    ) {
        for output in outputs {
            match output {
                HopResponderOutput::Outbound(data) => {
                    self.frames.push_back(WireFrame::ToAgentData {
                        side,
                        peer: relay_peer,
                        conn_id,
                        stream_id,
                        data,
                    });
                }
                HopResponderOutput::CloseWrite => {
                    self.frames.push_back(WireFrame::ToAgentRemoteWriteClosed {
                        side,
                        peer: relay_peer,
                        conn_id,
                        stream_id,
                    });
                }
                HopResponderOutput::Reset => {
                    self.frames.push_back(WireFrame::ToAgentStreamClosed {
                        side,
                        peer: relay_peer,
                        conn_id,
                        stream_id,
                    });
                }
                HopResponderOutput::Request(_) | HopResponderOutput::BridgeData(_) => {}
            }
        }
    }

    fn handle_relay_hop_reset(
        &mut self,
        relay: usize,
        from_side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
    ) {
        let key = (from_side, conn_id, stream_id);
        if let Some(mut hop) = self.relays[relay].hop_streams.remove(&key) {
            hop.machine.on_remote_reset();
            if let HopStreamState::AwaitingStop {
                dest_side,
                dest_conn,
                stop_stream,
                ..
            } = hop.state
            {
                self.relays[relay]
                    .stop_to_hop
                    .remove(&(dest_side, dest_conn, stop_stream));
                self.frames.push_back(WireFrame::ToAgentStreamClosed {
                    side: dest_side,
                    peer: self.relay_peers[relay],
                    conn_id: dest_conn,
                    stream_id: stop_stream,
                });
            }
        }
    }

    fn feed_stop_initiator(
        &mut self,
        relay: usize,
        hop_key: (usize, ConnectionId, StreamId),
        f: impl FnOnce(&mut StopInitiator),
    ) -> Vec<StopInitiatorOutput> {
        let Some(hop) = self.relays[relay].hop_streams.get_mut(&hop_key) else {
            return Vec::new();
        };
        let HopStreamState::AwaitingStop { stop, .. } = &mut hop.state else {
            return Vec::new();
        };
        f(stop);
        let mut out = Vec::new();
        while let Some(o) = stop.poll_output() {
            out.push(o);
        }
        out
    }

    fn apply_stop_outcomes(
        &mut self,
        relay: usize,
        hop_key: (usize, ConnectionId, StreamId),
        outputs: Vec<StopInitiatorOutput>,
    ) {
        let relay_peer = self.relay_peers[relay];
        let (from_side, hop_conn, hop_stream) = hop_key;
        for output in outputs {
            if let StopInitiatorOutput::Outcome(outcome) = output {
                let hop_outputs = {
                    let Some(hop) = self.relays[relay].hop_streams.get_mut(&hop_key) else {
                        continue;
                    };
                    match outcome {
                        StopInitiatorOutcome::Accepted => {
                            let _ = hop.machine.accept_connect(None);
                            if matches!(hop.state, HopStreamState::AwaitingStop { .. }) {
                                hop.state = HopStreamState::Bridged;
                            }
                        }
                        other => {
                            let _ = hop.machine.reject(other.hop_status());
                            hop.state = HopStreamState::Done;
                        }
                    }
                    let mut out = Vec::new();
                    while let Some(o) = hop.machine.poll_output() {
                        out.push(o);
                    }
                    out
                };
                self.queue_hop_outputs(relay_peer, from_side, hop_conn, hop_stream, hop_outputs);
            }
        }
    }

    fn handle_relay_stop_data(
        &mut self,
        relay: usize,
        from_side: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: &[u8],
    ) {
        if let Some(&hop_key) = self.relays[relay]
            .stop_to_hop
            .get(&(from_side, conn_id, stream_id))
        {
            let outcomes = self.feed_stop_initiator(relay, hop_key, |stop| stop.on_data(data));
            self.apply_stop_outcomes(relay, hop_key, outcomes);
        } else if let Some(stop) = self.relays[relay]
            .third_party_stops
            .get_mut(&(from_side, conn_id, stream_id))
        {
            stop.on_data(data);
            while stop.poll_output().is_some() {}
        }
    }

    fn handle_relay_stop_reset(&mut self, relay: usize, hop_key: (usize, ConnectionId, StreamId)) {
        let outcomes = self.feed_stop_initiator(relay, hop_key, |stop| stop.on_remote_reset());
        self.apply_stop_outcomes(relay, hop_key, outcomes);
    }

    fn handle_autonat_data(
        &mut self,
        server_idx: usize,
        conn_id: ConnectionId,
        stream_id: StreamId,
        data: &[u8],
    ) {
        let Some(st) = self.autonat_streams.get_mut(&(conn_id, stream_id)) else {
            return;
        };
        if st.machine.on_data(data).is_err() {
            return;
        }
        let mut saw_request = false;
        let mut outbound = Vec::new();
        while let Some(out) = st.machine.poll_output() {
            match out {
                AutoNatServerOutput::Request(_) => saw_request = true,
                AutoNatServerOutput::Outbound(bytes) => outbound.extend_from_slice(&bytes),
            }
        }
        if saw_request && !st.answered {
            match st.mode_used {
                AutoNatMode::PublicAddr0 => {
                    let a = parse_maddr(B_ADDR_0);
                    st.machine.respond_public(std::slice::from_ref(&a));
                    st.vote_addrs = Some(vec![a]);
                    st.vote_conclusive = true;
                }
                AutoNatMode::PublicAddr1 => {
                    let a = parse_maddr(B_ADDR_1);
                    st.machine.respond_public(std::slice::from_ref(&a));
                    st.vote_addrs = Some(vec![a]);
                    st.vote_conclusive = true;
                }
                AutoNatMode::Private => {
                    st.machine
                        .respond_error(ResponseStatus::DialError, "dial-back failed");
                    st.vote_addrs = Some(Vec::new());
                    st.vote_conclusive = true;
                }
                AutoNatMode::DialRefused => {
                    st.machine
                        .respond_error(ResponseStatus::DialRefused, "refused");
                    st.vote_addrs = None;
                    st.vote_conclusive = false;
                }
                AutoNatMode::Silent => {
                    st.vote_addrs = None;
                    st.vote_conclusive = false;
                }
            }
            while let Some(out) = st.machine.poll_output() {
                if let AutoNatServerOutput::Outbound(bytes) = out {
                    outbound.extend_from_slice(&bytes);
                }
            }
            if !outbound.is_empty() {
                st.answered = true;
                st.response_len = outbound.len();
                let server_peer = self.autonat_peers[server_idx];
                self.frames.push_back(WireFrame::ToAgentData {
                    side: SIDE_B,
                    peer: server_peer,
                    conn_id,
                    stream_id,
                    data: outbound,
                });
                self.frames.push_back(WireFrame::ToAgentRemoteWriteClosed {
                    side: SIDE_B,
                    peer: server_peer,
                    conn_id,
                    stream_id,
                });
            }
        }
    }

    fn quiesce(&mut self) {
        if self.pending_dials.is_empty()
            && self.frames.is_empty()
            && self.swarms[SIDE_A].blocked_streams.is_empty()
            && self.swarms[SIDE_B].blocked_streams.is_empty()
        {
            self.mono_ms = self.mono_ms.saturating_add(100);
            self.tick_both();
        }
        for _ in 0..QUIESCE_LIMIT {
            if self.deliver_one_writable(SIDE_A) || self.deliver_one_writable(SIDE_B) {
                continue;
            }
            if let Some(side) = self.pending_dials.front().map(|d| d.side) {
                self.complete_one_dial(side, true);
                continue;
            }
            if self.deliver_one_frame(false) {
                continue;
            }
            break;
        }
    }

    fn has_active_attempt(&self) -> bool {
        self.attempts
            .values()
            .any(AttemptTrack::is_active_for_action)
    }

    fn has_pending_dial(&self, side: usize) -> bool {
        self.pending_dials.iter().any(|d| d.side == side)
    }

    fn has_owned_stream(&self, side: usize) -> bool {
        self.conn_streams[side].iter().any(|(&conn_id, streams)| {
            self.swarms[side].peer_for_conn(conn_id).is_some()
                && streams
                    .iter()
                    .any(|&s| self.agents[side].owns_stream(conn_id, s))
        })
    }

    pub fn check_invariants(&self) -> Result<(), Failure> {
        if self.agents[SIDE_B].reachability() != self.autonat_oracle.verdict {
            return Err(Failure::assert(
                "autonat-quorum-and-policy",
                format!(
                    "B reachability {:?} != oracle {:?} at mono={}",
                    self.agents[SIDE_B].reachability(),
                    self.autonat_oracle.verdict,
                    self.mono_ms
                ),
            ));
        }
        if self.agents[SIDE_B].reachability() == ReachabilityState::Public
            && self.agents[SIDE_B].active_reservation().is_some()
        {
            return Err(Failure::assert(
                "autonat-quorum-and-policy",
                "B holds reservation while Public under ReservationPolicy::WhenPrivate",
            ));
        }
        if let Some(msg) = &self.violations.autonat_quorum_and_policy {
            return Err(Failure::assert("autonat-quorum-and-policy", msg.clone()));
        }

        if self.agents[SIDE_A].active_reservation().is_some() {
            return Err(Failure::assert(
                "reservation-lifecycle",
                "A holds reservation under ReservationPolicy::Never",
            ));
        }
        if let Some(info) = self.agents[SIDE_B].active_reservation()
            && self.held_reservation[SIDE_B] != Some(info.relay)
        {
            return Err(Failure::assert(
                "reservation-lifecycle",
                format!(
                    "B active_reservation({}) does not match event-tracked {:?}",
                    info.relay, self.held_reservation[SIDE_B]
                ),
            ));
        }
        if let Some(msg) = &self.violations.reservation_lifecycle {
            return Err(Failure::assert("reservation-lifecycle", msg.clone()));
        }

        if let Some(msg) = &self.violations.attempt_state_machine {
            return Err(Failure::assert("attempt-state-machine", msg.clone()));
        }

        for side in [SIDE_A, SIDE_B] {
            if self.swarms[side].circuit_slots.len() > MAX_CIRCUITS {
                return Err(Failure::assert(
                    "circuit-limit-respected",
                    format!(
                        "side {side} circuit_slots={} > max_circuits={MAX_CIRCUITS}",
                        self.swarms[side].circuit_slots.len()
                    ),
                ));
            }
        }
        if let Some(msg) = &self.violations.circuit_limit_respected {
            return Err(Failure::assert("circuit-limit-respected", msg.clone()));
        }

        if let Some(msg) = &self.violations.stream_ownership_clean {
            return Err(Failure::assert("stream-ownership-clean", msg.clone()));
        }

        for side in [SIDE_A, SIDE_B] {
            for &closed_conn in &self.closed_conns[side] {
                if self.agents[side].is_punched(closed_conn) {
                    return Err(Failure::assert(
                        "punch-safety",
                        format!("side {side} is_punched=true for closed conn {closed_conn:?}"),
                    ));
                }
            }
        }
        if let Some(msg) = &self.violations.punch_safety {
            return Err(Failure::assert("punch-safety", msg.clone()));
        }

        Ok(())
    }

    fn snapshot(&self) -> Value {
        let active_attempts = self
            .attempts
            .values()
            .filter(|t| t.is_active_for_action())
            .count();
        json!({
            "mono_ms": self.mono_ms,
            "b_reachability": format!("{:?}", self.agents[SIDE_B].reachability()),
            "b_reservation": self.agents[SIDE_B].active_reservation().map(|r| r.relay.to_string()),
            "active_attempts": active_attempts,
            "total_attempts": self.attempts.len(),
            "circuits": [
                self.swarms[SIDE_A].circuit_slots.len(),
                self.swarms[SIDE_B].circuit_slots.len()
            ],
            "pending_dials": self.pending_dials.len(),
            "pending_frames": self.frames.len(),
            "events_seen": self.events_seen,
            "blasts_seen": self.blasts_seen,
            "punches_upgraded": self.punches_upgraded,
            "fallbacks_seen": self.fallbacks_seen,
        })
    }
}

pub struct NatHost;

impl Host for NatHost {
    type App = NatNet;
    type Action = NatSimAction;
    type Reply = ();
    type Snap = Value;

    fn open(&self, ctx: &HostCtx) -> Result<Self::App, Failure> {
        Ok(NatNet::new(ctx.seed))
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

pub struct NatTest;

impl Test for NatTest {
    type State = ();
    type Action = NatSimAction;

    fn info(&self) -> TestInfo {
        TestInfo {
            id: "nat".to_owned(),
            description: Some(
                "Deterministic minip2p-nat model (AutoNAT, Relay v2, DCUtR, circuits, streams)"
                    .to_owned(),
            ),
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
        Hosts::new().host("net", NatHost)
    }

    fn state(&self) -> Self::State {}

    fn choices(&self, w: &World<'_, Self::State>) -> Vec<Choice<Self::Action>> {
        let net = w.app::<NatNet>("net");
        let mut out = Vec::new();

        let active_attempts = net
            .attempts
            .values()
            .filter(|t| t.is_active_for_action())
            .count();
        let connect_w = if active_attempts < 2 { 4 } else { 1 };
        out.push(
            Choice::exact(NatSimAction::StartConnect {
                direct_racing: false,
                allow_relay: true,
                with_deadline: false,
            })
            .weight(connect_w),
        );
        out.push(
            Choice::exact(NatSimAction::StartConnect {
                direct_racing: true,
                allow_relay: true,
                with_deadline: true,
            })
            .weight(2),
        );
        out.push(
            Choice::exact(NatSimAction::StartConnect {
                direct_racing: true,
                allow_relay: false,
                with_deadline: false,
            })
            .weight(1),
        );

        if net.has_active_attempt() {
            out.push(Choice::exact(NatSimAction::CancelConnect).weight(2));
            out.push(Choice::exact(NatSimAction::SettleConnect { keep_current: true }).weight(2));
            out.push(
                Choice::exact(NatSimAction::SettleConnect {
                    keep_current: false,
                })
                .weight(1),
            );
        }

        for side in [SIDE_A, SIDE_B] {
            if net.has_pending_dial(side) {
                out.push(
                    Choice::exact(NatSimAction::CompleteDial {
                        side: side as u8,
                        succeed: true,
                    })
                    .weight(6),
                );
                out.push(
                    Choice::exact(NatSimAction::CompleteDial {
                        side: side as u8,
                        succeed: false,
                    })
                    .weight(2),
                );
            }
            if !net.swarms[side].blocked_streams.is_empty() {
                out.push(
                    Choice::exact(NatSimAction::DeliverWritable { side: side as u8 }).weight(5),
                );
            } else if !net.swarms[side].arm_full && !net.swarms[side].connections.is_empty() {
                out.push(
                    Choice::exact(NatSimAction::ArmBackpressure { side: side as u8 }).weight(2),
                );
            }
            if net.has_owned_stream(side) {
                out.push(
                    Choice::exact(NatSimAction::ResetSomeStream { side: side as u8 }).weight(2),
                );
            }
            if net.active_inbound_blast[side].is_some() {
                out.push(Choice::exact(NatSimAction::PunchSendFail { side: side as u8 }).weight(5));
            }
            for target in 0u8..7 {
                let peer = net.target_peer(side, target);
                if net.swarms[side].connection(&peer).is_some() {
                    out.push(
                        Choice::exact(NatSimAction::DropConn {
                            side: side as u8,
                            target,
                        })
                        .weight(1),
                    );
                    out.push(
                        Choice::exact(NatSimAction::ReplaceConn {
                            side: side as u8,
                            target,
                        })
                        .weight(1),
                    );
                }
            }
        }

        if !net.frames.is_empty() {
            out.push(Choice::exact(NatSimAction::DeliverNext { split_half: false }).weight(7));
            out.push(Choice::exact(NatSimAction::DeliverNext { split_half: true }).weight(4));
        }

        for server in 0u8..3 {
            let cur = net.autonat_modes[server as usize].as_u8();
            let next_a = (cur + 1) % 5;
            let next_b = (cur + 2) % 5;
            out.push(
                Choice::exact(NatSimAction::SetAutoNatAnswer {
                    server,
                    mode: next_a,
                })
                .weight(2),
            );
            out.push(
                Choice::exact(NatSimAction::SetAutoNatAnswer {
                    server,
                    mode: next_b,
                })
                .weight(1),
            );
        }

        for relay in 0u8..2 {
            let r = &net.relays[relay as usize];
            out.push(
                Choice::exact(NatSimAction::SetRelayMode {
                    relay,
                    allow_reserve: !r.allow_reserve,
                    allow_connect: r.allow_connect,
                })
                .weight(2),
            );
            out.push(
                Choice::exact(NatSimAction::SetRelayMode {
                    relay,
                    allow_reserve: r.allow_reserve,
                    allow_connect: !r.allow_connect,
                })
                .weight(2),
            );
            if r.reservations.contains_key(&net.peers[SIDE_B]) {
                let stop_w = if !net.swarms[SIDE_B].circuit_slots.is_empty() {
                    4
                } else {
                    2
                };
                out.push(
                    Choice::exact(NatSimAction::InboundStopFromThirdPeer { relay }).weight(stop_w),
                );
            }
        }

        out.push(
            Choice::exact(NatSimAction::InjectUntrustedControl {
                side: (w.step % 2) as u8,
                proto: (w.step % 4) as u8,
            })
            .weight(2),
        );
        out.push(Choice::exact(NatSimAction::Resume { side: SIDE_B as u8 }).weight(2));

        out.push(Choice::exact(NatSimAction::Tick { delta_ms: 200 }).weight(5));
        out.push(Choice::exact(NatSimAction::Tick { delta_ms: 1_000 }).weight(5));
        out.push(Choice::exact(NatSimAction::Tick { delta_ms: 3_000 }).weight(3));
        out.push(
            Choice::exact(NatSimAction::Tick {
                delta_ms: AUTONAT_VOTE_TTL_MS + 1_000,
            })
            .weight(1),
        );
        out.push(Choice::exact(NatSimAction::Quiesce).weight(7));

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
        w.app::<NatNet>("net").check_invariants()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn autonat_private_reserve_connect_dcutr_punch_and_fallback_hold_invariants() {
        let mut net = NatNet::new(42);
        for _ in 0..4 {
            net.apply(NatSimAction::Quiesce);
            net.apply(NatSimAction::Tick { delta_ms: 600 });
        }
        net.apply(NatSimAction::Quiesce);
        assert_eq!(
            net.agents[SIDE_B].reachability(),
            ReachabilityState::Private
        );
        assert!(net.agents[SIDE_B].active_reservation().is_some());

        net.apply(NatSimAction::StartConnect {
            direct_racing: false,
            allow_relay: true,
            with_deadline: false,
        });
        net.apply(NatSimAction::Quiesce);
        assert!(net.punches_upgraded >= 1);
        assert!(net.blasts_seen >= 1);
        net.check_invariants().expect("invariants hold after punch");

        net.apply(NatSimAction::DropConn {
            side: SIDE_A as u8,
            target: 5,
        });
        net.apply(NatSimAction::StartConnect {
            direct_racing: false,
            allow_relay: true,
            with_deadline: false,
        });
        for step in 0..120 {
            if net.fallbacks_seen >= 1 {
                break;
            }
            if net.has_pending_dial(SIDE_A) {
                let is_punch = net
                    .pending_dials
                    .iter()
                    .find(|d| d.side == SIDE_A)
                    .is_some_and(|d| *d.addr.peer_id() == net.peers[SIDE_B]);
                net.apply(NatSimAction::CompleteDial {
                    side: SIDE_A as u8,
                    succeed: !is_punch,
                });
            } else if net.has_pending_dial(SIDE_B) {
                net.apply(NatSimAction::CompleteDial {
                    side: SIDE_B as u8,
                    succeed: true,
                });
            } else if !net.frames.is_empty() {
                net.apply(NatSimAction::DeliverNext {
                    split_half: step % 2 == 0,
                });
            } else {
                net.apply(NatSimAction::Tick { delta_ms: 500 });
            }
        }
        assert!(
            net.fallbacks_seen >= 1,
            "expected fallback, snapshot={}",
            net.snapshot()
        );
        net.check_invariants()
            .expect("invariants hold after fallback");

        for s in 0u8..3 {
            net.apply(NatSimAction::SetAutoNatAnswer { server: s, mode: 0 });
        }
        for _ in 0..4 {
            net.apply(NatSimAction::Tick { delta_ms: 5_000 });
            net.apply(NatSimAction::Quiesce);
        }
        assert_eq!(net.agents[SIDE_B].reachability(), ReachabilityState::Public);
        assert!(net.agents[SIDE_B].active_reservation().is_none());
        net.check_invariants()
            .expect("invariants hold after Public release");
    }

    #[test]
    fn max_circuits_saturation_dns_failover_and_backpressure_hold_invariants() {
        let mut net = NatNet::new(7);
        net.apply(NatSimAction::SetRelayMode {
            relay: 0,
            allow_reserve: false,
            allow_connect: false,
        });
        for _ in 0..4 {
            net.apply(NatSimAction::Quiesce);
            net.apply(NatSimAction::Tick { delta_ms: 400 });
        }
        net.apply(NatSimAction::Quiesce);
        assert_eq!(
            net.agents[SIDE_B].active_reservation().map(|r| r.relay),
            Some(net.relay_peers[1])
        );

        net.apply(NatSimAction::ArmBackpressure { side: SIDE_B as u8 });
        net.apply(NatSimAction::InboundStopFromThirdPeer { relay: 1 });
        net.apply(NatSimAction::Quiesce);
        net.apply(NatSimAction::InboundStopFromThirdPeer { relay: 1 });
        net.apply(NatSimAction::Quiesce);
        assert_eq!(net.swarms[SIDE_B].circuit_slots.len(), MAX_CIRCUITS);

        net.apply(NatSimAction::InboundStopFromThirdPeer { relay: 1 });
        net.apply(NatSimAction::Quiesce);
        assert_eq!(net.swarms[SIDE_B].circuit_slots.len(), MAX_CIRCUITS);
        assert!(net.stop_refusals_at_cap >= 1);

        for proto in 0u8..4 {
            net.apply(NatSimAction::InjectUntrustedControl {
                side: SIDE_A as u8,
                proto,
            });
        }
        net.apply(NatSimAction::Tick {
            delta_ms: AUTONAT_VOTE_TTL_MS + 1_000,
        });
        assert_eq!(
            net.agents[SIDE_B].reachability(),
            ReachabilityState::Unknown
        );
        net.check_invariants()
            .expect("invariants hold after saturation, untrusted control, and TTL lapse");
    }
}
