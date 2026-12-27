//! Identity, protocols, connections and streams: keys and operations
//! `0x01xx`, event kinds 16 to 31.

use std::num::NonZeroUsize;
use std::time::Duration;

use minip2p::{
    Bytes, CloseOutcome, CloseReport, ConnectFailure, ConnectId, ConnectOutcome,
    ConnectionCloseReason, ConnectionId, Ed25519Keypair, EndpointBuilder, EndpointEvent,
    HybridKeypair, IdentifyFailure, IdentifyMessage, Keypair, Multiaddr, Path, PeerAddr, PeerId,
    PingFailure, PqAuthPolicy, PqKexPolicy, SendError, StreamId, StreamKey, SwarmErrorKind,
    SwarmTimeouts,
};

use crate::batch::{Kind, NO_STREAM, Queue, Record};
use crate::driver_error::DriverCode;
use crate::host::{Host, HostPlatform, check_protocol};
use crate::lane::{Failure, Lane, Out};
use crate::wire::{Encoder, Reader};

/// A 32-byte Ed25519 secret key. Without any key the endpoint gets a fresh
/// one. Only one of [`SEED`], [`HYBRID_SEED`] and [`KEYPAIR`] can be given.
pub(crate) const SEED: u16 = 0x0101;
/// An application protocol, as raw UTF-8; repeat the key for more. The first
/// is the one `mp_open_stream` opens.
pub(crate) const PROTOCOL: u16 = 0x0102;
/// A 64-byte post-quantum key seed: ML-DSA-65's half, then Ed25519's.
pub(crate) const HYBRID_SEED: u16 = 0x0103;
/// A key of either type as a libp2p `PrivateKey` protobuf.
pub(crate) const KEYPAIR: u16 = 0x0104;
/// `u8`: 0 prefers a post-quantum key exchange, 1 requires one, 2 uses none.
pub(crate) const PQ_KEX: u16 = 0x0105;
/// `u8`: 0 prefers a post-quantum peer identity, 1 requires one.
pub(crate) const PQ_AUTH: u16 = 0x0106;
/// Identify's agent version, as raw UTF-8.
pub(crate) const AGENT_VERSION: u16 = 0x0107;
/// `negotiation_ms: u64, identify_ms: u64, ping_ms: u64`.
pub(crate) const TIMEOUTS: u16 = 0x0108;
/// `ms: u64`: how long one dial may take.
pub(crate) const CONNECT_DEADLINE: u16 = 0x0109;
/// `ms: u64`: how long two connections to one peer count as simultaneous.
pub(crate) const DIAL_WINDOW: u16 = 0x010a;
/// `u64`: how many bytes [`SEND_QUEUED`] may hold.
pub(crate) const WRITE_BUDGET: u16 = 0x010b;
/// `protocol: str, auto_ack: bool, inbound_limit: option<u32>`: a
/// [`PROTOCOL`] with settings of its own.
pub(crate) const PROTOCOL_WITH: u16 = 0x010c;

/// Returns the text of the last failed call on the handle, unframed.
pub(crate) const LAST_ERROR: u32 = 0x0101;
/// Returns the size of the next queued record as a `u64`, 0 without one.
pub(crate) const NEXT_RECORD: u32 = 0x0102;
/// `conn: u64, protocol: str`: opens a stream and returns its id as a `u64`.
pub(crate) const OPEN_STREAM: u32 = 0x0103;
/// `addresses: [str]`: dials all addresses of one peer at once and returns
/// the `u64` dial id.
pub(crate) const CONNECT_ANY: u32 = 0x0105;
/// `dial: u64`: gives up a dial that has not settled.
pub(crate) const CANCEL_CONNECT: u32 = 0x0106;
/// `peer: str`: measures a round trip, answered by [`PONG`] or
/// [`PING_FAILED`].
pub(crate) const PING: u32 = 0x0107;
/// `conn: u64`: returns `peer: str, address: str, path, protocols:
/// option<[str]>`.
pub(crate) const CONNECTION: u32 = 0x0109;
/// `peer: str`: returns its current connection as an `option<u64>`.
pub(crate) const CONNECTION_OF: u32 = 0x010a;
/// Returns every connected peer as a `[str]`.
pub(crate) const PEERS: u32 = 0x010b;
/// `peer: str`: returns `ready: option<u64>`, the connection it identified
/// itself on if that is the current one, and its latest `option<identity>`.
pub(crate) const PEER: u32 = 0x010c;
/// Returns `connected: u64, ready: u64, bound: [str]`.
pub(crate) const STATS: u32 = 0x010d;
/// `addresses: [str]`: replaces what Identify advertises besides the
/// endpoint's own addresses.
pub(crate) const SET_EXTERNAL_ADDRS: u32 = 0x010e;
/// `protocol: str, auto_ack: bool`: adds an application protocol.
pub(crate) const ADD_PROTOCOL: u32 = 0x010f;
/// `conn: u64, stream: u64`, then the raw bytes: sends or queues all of them,
/// or none. Returns `outcome: u8, limit: u64`; see [`send_queued`].
pub(crate) const SEND_QUEUED: u32 = 0x0110;
/// `conn: u64, stream: u64`: returns `pending: bool, closing: bool`.
pub(crate) const WRITE_STATE: u32 = 0x0111;
/// Returns the bytes [`SEND_QUEUED`] holds on every stream as a `u64`.
pub(crate) const QUEUED_BYTES: u32 = 0x0112;
/// `ms: u64`: closes the endpoint, waiting at most that long. The handle then
/// only has its last events, ending with [`ENDPOINT_CLOSED`].
pub(crate) const CLOSE_WITHIN: u32 = 0x0113;
/// Returns the [`DriverCode`](crate::driver_error::DriverCode) of the last
/// failed call on the handle.
pub(crate) const LAST_DRIVER_ERROR: u32 = 0x0114;

/// `peer: str, protocols: [str]`, on its connection: Identify is done.
pub(crate) const PEER_READY: Kind = Kind(16);
/// `reason: u8` and its detail, right before the connection's end.
pub(crate) const CLOSE_REASON: Kind = Kind(17);
/// `dial: u64, peer: str, outcome: u8` and its detail, right before the
/// dial's `CONNECT_SETTLED`.
pub(crate) const DIAL_OUTCOME: Kind = Kind(18);
/// `old: u64, old_path, new_path`, on the new connection: right before the
/// old one's end and the new one's start.
pub(crate) const REPLACED: Kind = Kind(19);
/// `peer: str, identity`, on its connection.
pub(crate) const IDENTIFIED: Kind = Kind(20);
/// `peer: str, cause: u8`, on its connection.
pub(crate) const IDENTIFY_FAILED: Kind = Kind(21);
/// `peer: str, rtt_ms: u64`, on its connection.
pub(crate) const PONG: Kind = Kind(22);
/// `peer: str, cause: u8`, on its connection.
pub(crate) const PING_FAILED: Kind = Kind(23);
/// On a stream: it took everything [`SEND_QUEUED`] held for it.
pub(crate) const WRITE_ACCEPTED: Kind = Kind(24);
/// `unsent: u64`, on a stream: it ended with these bytes still held.
pub(crate) const WRITE_ABORTED: Kind = Kind(25);
/// `code: u64`, on a stream: right before the error about the same.
pub(crate) const WRITE_STOPPED: Kind = Kind(26);
/// `conn: u64, address: str, reason: str`: a dial of the endpoint's own.
pub(crate) const DIAL_FAILED: Kind = Kind(27);
/// `cause: u8, peer: option<str>`, on what the error right after it is on.
pub(crate) const ERROR_CAUSE: Kind = Kind(28);
/// `outcome: u8, unfinished: [(conn: u64, peer: option<str>)], errors:
/// [(DriverCode, str)]`: the last record of a handle after [`CLOSE_WITHIN`].
pub(crate) const ENDPOINT_CLOSED: Kind = Kind(29);

/// The outcome of a dial that `mp_disconnect` failed after it had settled.
const OUTCOME_DISCONNECTED: u8 = 5;

/// The endpoint's key, of either type.
pub(crate) struct Identity(Keypair);

impl From<Identity> for Keypair {
    fn from(identity: Identity) -> Self {
        identity.0
    }
}

/// One application protocol of a configuration.
pub(crate) struct Protocol {
    pub(crate) name: String,
    /// Whether polling its data also acknowledges it.
    pub(crate) auto_ack: bool,
    inbound_limit: Option<NonZeroUsize>,
}

#[derive(Default)]
pub(crate) struct Control {
    pub(crate) identity: Option<Identity>,
    pub(crate) protocols: Vec<Protocol>,
    pq_kex: Option<PqKexPolicy>,
    pq_auth: Option<PqAuthPolicy>,
    agent_version: Option<String>,
    timeouts: Option<SwarmTimeouts>,
    connect_deadline: Option<Duration>,
    dial_window: Option<Duration>,
    write_budget: Option<usize>,
}

/// Fills in a setting that can be given only once.
fn once<T>(slot: &mut Option<T>, value: T) -> Result<(), Failure> {
    if slot.replace(value).is_some() {
        return Err(Failure::invalid("given twice"));
    }
    Ok(())
}

fn text<'a>(value: &mut Reader<'a>) -> Result<&'a str, Failure> {
    core::str::from_utf8(value.rest()).map_err(Failure::invalid)
}

fn millis(value: &mut Reader<'_>) -> Result<Duration, Failure> {
    Ok(Duration::from_millis(value.u64()?))
}

impl Control {
    fn add_protocol(
        &mut self,
        name: &str,
        auto_ack: bool,
        inbound_limit: Option<NonZeroUsize>,
    ) -> Result<(), Failure> {
        check_protocol(name)?;
        if self.protocols.iter().any(|known| known.name == name) {
            return Err(Failure::invalid(format!("{name} is given twice")));
        }
        self.protocols.push(Protocol {
            name: name.to_owned(),
            auto_ack,
            inbound_limit,
        });
        Ok(())
    }
}

impl Lane for Control {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        match key {
            SEED => {
                let seed = value.rest().try_into().map_err(Failure::invalid)?;
                let key = Ed25519Keypair::from_secret_key_bytes(seed);
                once(&mut self.identity, Identity(key.into()))
            }
            HYBRID_SEED => {
                let seed = value.rest().try_into().map_err(Failure::invalid)?;
                let key = HybridKeypair::from_seed_bytes(seed);
                once(&mut self.identity, Identity(key.into()))
            }
            KEYPAIR => {
                let key = Keypair::from_protobuf_bytes(value.rest()).map_err(Failure::invalid)?;
                once(&mut self.identity, Identity(key))
            }
            PROTOCOL => self.add_protocol(text(value)?, false, None),
            PROTOCOL_WITH => {
                let (name, auto_ack) = (value.str()?, value.bool()?);
                let limit = if value.bool()? {
                    let limit = usize::try_from(value.u32()?).map_err(Failure::invalid)?;
                    let limit = NonZeroUsize::new(limit)
                        .ok_or_else(|| Failure::invalid("inbound_limit must be at least 1"))?;
                    Some(limit)
                } else {
                    None
                };
                self.add_protocol(name, auto_ack, limit)
            }
            PQ_KEX => {
                let policy = match value.u8()? {
                    0 => PqKexPolicy::Prefer,
                    1 => PqKexPolicy::Require,
                    2 => PqKexPolicy::Classical,
                    _ => return Err(Failure::invalid("unknown policy")),
                };
                once(&mut self.pq_kex, policy)
            }
            PQ_AUTH => {
                let policy = match value.u8()? {
                    0 => PqAuthPolicy::Prefer,
                    1 => PqAuthPolicy::Require,
                    _ => return Err(Failure::invalid("unknown policy")),
                };
                once(&mut self.pq_auth, policy)
            }
            AGENT_VERSION => once(&mut self.agent_version, text(value)?.to_owned()),
            TIMEOUTS => {
                let timeouts = SwarmTimeouts {
                    negotiation_ms: value.u64()?,
                    identify_ms: value.u64()?,
                    ping_ms: value.u64()?,
                };
                once(&mut self.timeouts, timeouts)
            }
            CONNECT_DEADLINE => once(&mut self.connect_deadline, millis(value)?),
            DIAL_WINDOW => once(&mut self.dial_window, millis(value)?),
            WRITE_BUDGET => {
                let budget = usize::try_from(value.u64()?).map_err(Failure::invalid)?;
                once(&mut self.write_budget, budget)
            }
            _ => Err(Failure::invalid("unknown setting")),
        }
    }

    fn apply<K>(&mut self, mut builder: EndpointBuilder<K>) -> Result<EndpointBuilder<K>, Failure> {
        for protocol in &self.protocols {
            builder = if protocol.auto_ack {
                builder.protocol(&protocol.name)
            } else {
                builder.manual_ack_protocol(&protocol.name)
            };
            if let Some(limit) = protocol.inbound_limit {
                builder = builder.protocol_with_inbound_limit(&protocol.name, limit);
            }
        }
        if let Some(policy) = self.pq_kex {
            builder = builder.pq_kex_policy(policy);
        }
        if let Some(policy) = self.pq_auth {
            builder = builder.pq_auth_policy(policy);
        }
        if let Some(version) = self.agent_version.take() {
            builder = builder.agent_version(version);
        }
        if let Some(timeouts) = self.timeouts {
            builder = builder.timeouts(timeouts);
        }
        if let Some(deadline) = self.connect_deadline {
            builder = builder.connect_deadline(deadline);
        }
        if let Some(window) = self.dial_window {
            builder = builder.simultaneous_dial_window(window);
        }
        if let Some(budget) = self.write_budget {
            builder = builder.write_budget(budget);
        }
        Ok(builder)
    }

    fn apply_std(&mut self, builder: EndpointBuilder) -> Result<EndpointBuilder, Failure> {
        Ok(match self.identity.take() {
            Some(identity) => builder.identity(identity),
            None => builder,
        })
    }

    fn call<P: HostPlatform>(
        host: &mut Host<P>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure> {
        match op {
            LAST_ERROR => {
                input.end()?;
                out.fields.raw(host.last_error.as_bytes());
            }
            LAST_DRIVER_ERROR => {
                input.end()?;
                host.last_driver_error.put(&mut out.fields);
            }
            NEXT_RECORD => {
                input.end()?;
                let size = host.queue.front().map_or(0, Record::size);
                out.fields.u64(size as u64);
            }
            OPEN_STREAM => {
                let (conn, protocol) = (input.u64()?, input.str()?);
                input.end()?;
                out.reserve(size_of::<u64>())?;
                let stream = host.open_stream(conn, protocol)?;
                out.fields.u64(stream);
            }
            CONNECT_ANY => {
                let addresses: Vec<PeerAddr> = input.list(parsed)?;
                input.end()?;
                out.reserve(size_of::<u64>())?;
                let dial = host.endpoint.connect(addresses).map_err(Failure::invalid)?;
                out.fields.u64(dial.as_u64());
            }
            CANCEL_CONNECT => {
                let dial = input.u64()?;
                input.end()?;
                host.endpoint.cancel_connect(ConnectId::from_u64(dial));
            }
            PING => {
                let peer = peer(input)?;
                input.end()?;
                host.endpoint.ping(&peer)?;
            }
            SET_EXTERNAL_ADDRS => {
                let addresses: Vec<Multiaddr> = input.list(parsed)?;
                input.end()?;
                host.endpoint.set_external_addresses(addresses);
            }
            ADD_PROTOCOL => {
                let (protocol, auto_ack) = (input.str()?, input.bool()?);
                input.end()?;
                check_protocol(protocol)?;
                host.add_protocol(protocol, auto_ack)?;
            }
            SEND_QUEUED => {
                let stream = stream(input)?;
                let data = Bytes::copy_from_slice(input.rest());
                out.reserve(size_of::<u8>() + size_of::<u64>())?;
                let (outcome, limit) = send_queued(host, stream, data)?;
                out.fields.u8(outcome).u64(limit as u64);
            }
            CLOSE_WITHIN => {
                let limit = millis(input)?;
                input.end()?;
                host.close_within(limit);
            }
            _ => return query(host, op, input, &mut out.fields),
        }
        Ok(())
    }
}

/// Runs an operation that changes nothing.
fn query<P: HostPlatform>(
    host: &Host<P>,
    op: u32,
    input: &mut Reader<'_>,
    fields: &mut Encoder,
) -> Result<(), Failure> {
    let endpoint = &host.endpoint;
    match op {
        CONNECTION => {
            let conn = ConnectionId::new(input.u64()?);
            input.end()?;
            let info = endpoint
                .connection_info(conn)
                .ok_or_else(|| Failure::gone("no such connection"))?;
            fields
                .str(&info.peer_id.to_string())
                .str(&info.remote_addr.to_string());
            put_path(fields, &info.path);
            fields.option(info.ready_protocols, |out, protocols| {
                put_texts(out, protocols);
            });
        }
        CONNECTION_OF => {
            let peer = peer(input)?;
            input.end()?;
            fields.option(endpoint.connection_id(&peer), |out, conn| {
                out.u64(conn.as_u64());
            });
        }
        PEERS => {
            input.end()?;
            put_texts(fields, endpoint.connected_peers());
        }
        PEER => {
            let peer = peer(input)?;
            input.end()?;
            let ready = endpoint.peer_readiness(&peer);
            let info = ready.map(|(_, info)| info);
            fields
                .option(ready, |out, (conn, _)| {
                    out.u64(conn.as_u64());
                })
                .option(info.or_else(|| endpoint.peer_info(&peer)), put_identity);
        }
        STATS => {
            input.end()?;
            let stats = endpoint.stats();
            fields
                .u64(stats.connected_peers as u64)
                .u64(stats.ready_peers as u64);
            put_texts(fields, stats.bound_addresses);
        }
        WRITE_STATE => {
            let stream = stream(input)?;
            input.end()?;
            fields
                .bool(endpoint.is_write_pending(stream))
                .bool(endpoint.is_write_closing(stream));
        }
        QUEUED_BYTES => {
            input.end()?;
            fields.u64(endpoint.queued_write_bytes() as u64);
        }
        _ => return Err(Failure::invalid(format!("unknown operation {op:#06x}"))),
    }
    Ok(())
}

/// Sends or queues all of `data`: 0, or why nothing was sent. 1 is too little
/// room in the write budget right now, with what is left of it; 2 is more
/// than the whole budget, with its size; 3 is a write side that is closing.
fn send_queued<P: HostPlatform>(
    host: &mut Host<P>,
    stream: StreamKey,
    data: Bytes,
) -> Result<(u8, usize), Failure> {
    match host.endpoint.send_stream(stream, data) {
        Ok(()) => Ok((0, 0)),
        Err(SendError::OverBudget { available, .. }) => Ok((1, available)),
        Err(SendError::TooLarge { budget, .. }) => Ok((2, budget)),
        Err(SendError::Closing { .. }) => Ok((3, 0)),
        Err(SendError::Driver(error)) => Err(error.into()),
        Err(other) => Err(Failure::refused(other)),
    }
}

/// A text that has to parse, saying which one doesn't.
fn parsed<T: core::str::FromStr<Err: core::fmt::Display>>(
    input: &mut Reader<'_>,
) -> Result<T, Failure> {
    let text = input.str()?;
    text.parse()
        .map_err(|error| Failure::invalid(format!("{text:?}: {error}")))
}

fn peer(input: &mut Reader<'_>) -> Result<PeerId, Failure> {
    parsed(input)
}

fn stream(input: &mut Reader<'_>) -> Result<StreamKey, Failure> {
    let (conn, stream) = (input.u64()?, input.u64()?);
    Ok(StreamKey::new(
        ConnectionId::new(conn),
        StreamId::new(stream),
    ))
}

fn put_texts<T: ToString>(out: &mut Encoder, items: Vec<T>) {
    out.list(items, |out, item| {
        out.str(&item.to_string());
    });
}

/// `path: u8`: 0 is direct, 1 is a hole punch, 2 a relay, whose id follows as
/// a `str`, and 255 anything newer.
fn put_path(out: &mut Encoder, path: &Path) {
    match path {
        Path::Direct => out.u8(0),
        Path::Punched => out.u8(1),
        Path::Relayed { relay } => out.u8(2).str(&relay.to_string()),
        _ => out.u8(255),
    };
}

/// `protocol_version: option<str>, agent_version: option<str>, public_key:
/// option<bytes>, observed: option<str>, listen: [str], protocols: [str]`.
/// Addresses that don't parse are left out.
fn put_identity(out: &mut Encoder, info: &IdentifyMessage) {
    let address = |bytes: &Vec<u8>| Multiaddr::from_bytes(bytes).ok();
    let text = |out: &mut Encoder, text: &str| {
        out.str(text);
    };
    out.option(info.protocol_version.as_deref(), text)
        .option(info.agent_version.as_deref(), text)
        .option(info.public_key.as_deref(), |out, key| {
            out.bytes(key);
        })
        .option(
            info.observed_addr.as_ref().and_then(address),
            |out, address| {
                out.str(&address.to_string());
            },
        );
    put_texts(out, info.listen_addrs.iter().filter_map(address).collect());
    out.list(&info.protocols, |out, name| {
        out.str(name);
    });
}

fn put_close_reason(out: &mut Encoder, reason: &ConnectionCloseReason) {
    match reason {
        ConnectionCloseReason::Local => out.u8(0),
        ConnectionCloseReason::Remote { code } => out.u8(1).u64(*code),
        ConnectionCloseReason::TimedOut => out.u8(2),
        ConnectionCloseReason::Stalled => out.u8(3),
        other => out.u8(4).str(&other.to_string()),
    };
}

fn put_outcome(out: &mut Encoder, outcome: &ConnectOutcome) {
    let (candidates, relays) = match outcome {
        ConnectOutcome::Connected { conn_id, path } => {
            return put_path(out.u8(0).u64(conn_id.as_u64()), path);
        }
        ConnectOutcome::Failed(ConnectFailure::NoUsableRoute { candidates, relays }) => {
            out.u8(1);
            (candidates, relays)
        }
        ConnectOutcome::Failed(ConnectFailure::AllRoutesFailed { candidates, relays }) => {
            out.u8(2);
            (candidates, relays)
        }
        ConnectOutcome::Failed(ConnectFailure::Timeout {
            elapsed_ms,
            candidates,
            relays,
        }) => {
            out.u8(3).u64(*elapsed_ms);
            (candidates, relays)
        }
        ConnectOutcome::Cancelled => {
            out.u8(4);
            return;
        }
        _ => {
            out.u8(6);
            return;
        }
    };
    let address = |out: &mut Encoder, address: &PeerAddr| {
        out.str(&address.to_string());
    };
    out.list(candidates, |out, failure| {
        out.option(Some(&failure.addr), address)
            .str(&failure.reason);
    })
    .list(relays, |out, failure| {
        out.option(failure.relay.as_ref(), address)
            .str(&failure.reason);
    });
}

/// The payload of a [`DIAL_OUTCOME`] whose connection was then disconnected.
pub(crate) fn disconnected_outcome(payload: &[u8]) -> Bytes {
    let mut fields = Reader::new(payload);
    let mut out = Encoder::default();
    if let (Ok(dial), Ok(peer)) = (fields.u64(), fields.str()) {
        out.u64(dial).str(peer).u8(OUTCOME_DISCONNECTED);
    }
    out.into_vec().into()
}

fn identify_cause(cause: IdentifyFailure) -> u8 {
    match cause {
        IdentifyFailure::TimedOut => 0,
        IdentifyFailure::OpenFailed => 1,
        IdentifyFailure::Rejected => 2,
        IdentifyFailure::ClosedEarly => 3,
        IdentifyFailure::Malformed => 4,
    }
}

fn ping_cause(cause: PingFailure) -> u8 {
    match cause {
        PingFailure::TimedOut => 0,
        PingFailure::OpenFailed => 1,
        PingFailure::Rejected => 2,
        PingFailure::StreamClosed => 3,
    }
}

fn error_cause(kind: &SwarmErrorKind) -> u8 {
    match kind {
        SwarmErrorKind::Transport => 0,
        SwarmErrorKind::Multistream => 1,
        SwarmErrorKind::Identify => 2,
        SwarmErrorKind::Ping => 3,
        SwarmErrorKind::IdentifyStreamRejected => 4,
        SwarmErrorKind::OpenStreamFailed => 5,
        SwarmErrorKind::UnsupportedProtocol => 6,
        _ => 7,
    }
}

/// Queues what this module reports for `event`, ahead of any record that
/// every endpoint gets for it.
pub(crate) fn push_event(event: &EndpointEvent, queue: &mut Queue) {
    let mut fields = Encoder::default();
    let record = match event {
        EndpointEvent::PeerReady {
            peer_id,
            conn_id,
            protocols,
        } => {
            fields
                .str(&peer_id.to_string())
                .list(protocols, |out, name| {
                    out.str(name);
                });
            Record::of_event(PEER_READY, Some(*conn_id), fields)
        }
        EndpointEvent::ConnectionClosed {
            conn_id, reason, ..
        } => {
            put_close_reason(&mut fields, reason);
            Record::of_event(CLOSE_REASON, Some(*conn_id), fields)
        }
        EndpointEvent::ConnectSettled {
            connect_id,
            peer_id,
            outcome,
        } => {
            fields.u64(connect_id.as_u64()).str(&peer_id.to_string());
            put_outcome(&mut fields, outcome);
            let conn = match outcome {
                ConnectOutcome::Connected { conn_id, .. } => Some(*conn_id),
                _ => None,
            };
            Record::of_event(DIAL_OUTCOME, conn, fields)
        }
        EndpointEvent::ConnectionReplaced {
            old,
            new,
            old_path,
            new_path,
            ..
        } => {
            fields.u64(old.as_u64());
            put_path(&mut fields, old_path);
            put_path(&mut fields, new_path);
            Record::of_event(REPLACED, Some(*new), fields)
        }
        EndpointEvent::IdentifyReceived {
            peer_id,
            conn_id,
            info,
        } => {
            fields.str(&peer_id.to_string());
            put_identity(&mut fields, info);
            Record::of_event(IDENTIFIED, Some(*conn_id), fields)
        }
        EndpointEvent::IdentifyFailed {
            peer_id,
            conn_id,
            cause,
        } => {
            fields.str(&peer_id.to_string()).u8(identify_cause(*cause));
            Record::of_event(IDENTIFY_FAILED, Some(*conn_id), fields)
        }
        EndpointEvent::PingRttMeasured {
            peer_id,
            conn_id,
            rtt_ms,
        } => {
            fields.str(&peer_id.to_string()).u64(*rtt_ms);
            Record::of_event(PONG, Some(*conn_id), fields)
        }
        EndpointEvent::PingFailed {
            peer_id,
            conn_id,
            cause,
        } => {
            fields.str(&peer_id.to_string()).u8(ping_cause(*cause));
            Record::of_event(PING_FAILED, Some(*conn_id), fields)
        }
        EndpointEvent::StreamWriteAccepted { stream, .. } => {
            Record::of_stream_event(WRITE_ACCEPTED, *stream, fields)
        }
        EndpointEvent::StreamWriteAborted { stream, unsent, .. } => {
            fields.u64(*unsent as u64);
            Record::of_stream_event(WRITE_ABORTED, *stream, fields)
        }
        EndpointEvent::StreamWriteStopped {
            stream, error_code, ..
        } => {
            fields.u64(*error_code);
            Record::of_stream_event(WRITE_STOPPED, *stream, fields)
        }
        EndpointEvent::DialFailed {
            conn_id,
            addr,
            reason,
        } => {
            fields
                .u64(conn_id.as_u64())
                .str(&addr.to_string())
                .str(reason);
            Record::of_event(DIAL_FAILED, None, fields)
        }
        EndpointEvent::Error(error) => {
            fields
                .u8(error_cause(&error.kind))
                .option(error.peer_id, |out, peer| {
                    out.str(&peer.to_string());
                });
            let conn = error.conn_id.unwrap_or(ConnectionId::new(0));
            let stream = error.stream_id.unwrap_or(StreamId::new(NO_STREAM));
            Record::of_stream_event(ERROR_CAUSE, StreamKey::new(conn, stream), fields)
        }
        _ => return,
    };
    queue.push_back(record);
}

/// The last record of an endpoint that [`CLOSE_WITHIN`] closed.
pub(crate) fn endpoint_closed(report: &CloseReport) -> Record {
    let mut fields = Encoder::default();
    fields
        .u8(match report.outcome {
            CloseOutcome::Drained => 0,
            CloseOutcome::DeadlineExpired => 1,
            CloseOutcome::Failed => 2,
        })
        .list(&report.unfinished, |out, (conn, peer)| {
            out.u64(conn.as_u64())
                .option(peer.as_ref(), |out, peer: &PeerId| {
                    out.str(&peer.to_string());
                });
        })
        .list(&report.errors, |out, error| {
            DriverCode::from(error).put(out);
            out.str(&error.to_string());
        });
    Record::of_event(ENDPOINT_CLOSED, None, fields)
}

#[cfg(test)]
mod tests {
    use minip2p::SwarmRuntimeError;

    use super::*;

    const PEER_TEXT: &str = "12D3KooWDpJ7As7BWAwRMfu1VU2WCqNjvq387JEYKDBj4kx6nXTN";

    /// Every record queued for `event`, as a batch holds it.
    fn records(event: EndpointEvent, configured: bool) -> Vec<(u32, u64, u64, Vec<u8>)> {
        let mut queue = Queue::new();
        Record::push_event(event, configured, &mut queue);
        let record = |mut record: Record| {
            let mut out = vec![0; record.size()];
            assert!(crate::batch::Writer::new(&mut out[..]).record(&mut record));
            let mut fields = Reader::new(&out);
            let kind = fields.u32().expect("kind");
            fields.u32().expect("length");
            let ids = (fields.u64().expect("conn"), fields.u64().expect("stream"));
            (kind, ids.0, ids.1, fields.rest().to_vec())
        };
        queue.into_iter().map(record).collect()
    }

    fn peer() -> PeerId {
        PEER_TEXT.parse().expect("a peer id")
    }

    fn text(text: &str) -> Vec<u8> {
        let mut out = Encoder::default();
        out.str(text);
        out.into_vec()
    }

    #[test]
    fn a_replaced_connection_has_its_paths_before_its_end_and_start() {
        let event = EndpointEvent::ConnectionReplaced {
            peer_id: peer(),
            old: ConnectionId::new(3),
            new: ConnectionId::new(4),
            old_path: Path::Relayed { relay: peer() },
            new_path: Path::Punched,
        };
        let core = [(4, 3, NO_STREAM, vec![]), (1, 4, 0, vec![])];
        assert_eq!(records(event.clone(), false), core);
        let fields = [&3u64.to_le_bytes()[..], &[2], &text(PEER_TEXT), &[1]].concat();
        let [end, start] = core;
        let all = [(19, 4, NO_STREAM, fields), end, start];
        assert_eq!(records(event, true), all);
    }

    #[test]
    fn failures_name_their_cause_and_peer() {
        let error = SwarmRuntimeError {
            kind: SwarmErrorKind::UnsupportedProtocol,
            peer_id: Some(peer()),
            conn_id: Some(ConnectionId::new(3)),
            stream_id: None,
            detail: "no".to_owned(),
        };
        let fields = [&[6, 1][..], &text(PEER_TEXT)].concat();
        let expected = [
            (28, 3, NO_STREAM, fields),
            (5, 3, NO_STREAM, b"no".to_vec()),
        ];
        assert_eq!(records(EndpointEvent::Error(error), true), expected);

        let caused = |code: u8| [&text(PEER_TEXT)[..], &[code]].concat();
        let (peer_id, conn_id) = (peer(), ConnectionId::new(3));
        let identify = EndpointEvent::IdentifyFailed {
            peer_id,
            conn_id,
            cause: IdentifyFailure::Malformed,
        };
        assert_eq!(
            records(identify.clone(), true),
            [(21, 3, NO_STREAM, caused(4))]
        );
        assert_eq!(records(identify, false), []);
        let ping = EndpointEvent::PingFailed {
            peer_id,
            conn_id,
            cause: PingFailure::StreamClosed,
        };
        assert_eq!(records(ping, true), [(23, 3, NO_STREAM, caused(3))]);

        let address = format!("/ip4/127.0.0.1/tcp/1/p2p/{PEER_TEXT}");
        let dial = EndpointEvent::DialFailed {
            conn_id,
            addr: address.parse().expect("an address"),
            reason: "refused".to_owned(),
        };
        let fields = [&3u64.to_le_bytes()[..], &text(&address), &text("refused")].concat();
        assert_eq!(records(dial, true), [(27, 0, NO_STREAM, fields)]);
    }

    #[test]
    fn every_close_reason_has_its_own_code() {
        let fields = |reason| {
            let mut out = Encoder::default();
            put_close_reason(&mut out, &reason);
            out.into_vec()
        };
        assert_eq!(fields(ConnectionCloseReason::TimedOut), [2]);
        assert_eq!(fields(ConnectionCloseReason::Stalled), [3]);
        let failed = ConnectionCloseReason::Error("broken".to_owned());
        assert_eq!(fields(failed), [&[4][..], &text("broken")].concat());
    }
}
