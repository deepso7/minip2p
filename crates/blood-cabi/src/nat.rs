//! AutoNAT, relayed connections and hole punching: keys and operations
//! `0x03xx`, event kinds 48 to 63.
//!
//! A `path` field is a `u8`: 0 direct, 1 punched, 2 relayed and then the
//! relay's peer id as a string, 255 one that this version can't name.

use std::collections::BTreeSet;

use minip2p::{
    CircuitLimits, ConnectionId, EndpointBuilder, Multiaddr, NatConfig, NatError, NatEvent, Path,
    PeerAddr, PeerId, PqAuthPolicy, PqKexPolicy, ReachabilityState, RelayStage, ReservationPolicy,
    UpgradeStop,
};

use crate::batch::{Kind, Queue, Record};
use crate::host::{Host, HostPlatform, Status};
use crate::lane::{Failure, Lane, Out};
use crate::wire::{Encoder, Reader};

/// A relay's address with its peer id, as raw UTF-8; repeat the key for more,
/// in order of preference.
pub(crate) const RELAY: u16 = 0x0301;
/// An AutoNAT server's address with its peer id, as raw UTF-8; repeatable.
pub(crate) const AUTONAT_SERVER: u16 = 0x0302;

/// `bool`. From here to [`MAX_CIRCUITS`], each key is the field of
/// [`NatConfig`] with its name and unit. As in Rust, giving any of them
/// replaces the policy that relays or AutoNAT servers alone would get with
/// [`NatConfig::default`].
pub(crate) const FORCE_RELAY: u16 = 0x0303;
/// `bool`.
pub(crate) const DCUTR: u16 = 0x0304;
/// `u8`: 0 never, 1 when private, 2 always.
pub(crate) const RESERVATION_POLICY: u16 = 0x0305;
/// `bool`.
pub(crate) const ALLOW_PRIVATE_PUNCH_TARGETS: u16 = 0x0306;
/// `u8`.
pub(crate) const CONFIDENCE_THRESHOLD: u16 = 0x0307;
/// `u8`.
pub(crate) const CONFIDENCE_WINDOW: u16 = 0x0308;
/// `u64`, as are all up to [`MAX_CIRCUITS`].
pub(crate) const RELAY_STAGGER_MS: u16 = 0x0310;
pub(crate) const CIRCUIT_HANDSHAKE_TIMEOUT_MS: u16 = 0x0311;
pub(crate) const RELAY_TIMEOUT_MS: u16 = 0x0312;
pub(crate) const PUNCH_DEADLINE_MS: u16 = 0x0313;
pub(crate) const DCUTR_START_TIMEOUT_MS: u16 = 0x0314;
pub(crate) const DCUTR_EXCHANGE_TIMEOUT_MS: u16 = 0x0315;
pub(crate) const UPGRADE_TIMEOUT_MS: u16 = 0x0316;
pub(crate) const BLAST_INTERVAL_MS: u16 = 0x0317;
pub(crate) const BLAST_PAYLOAD_LEN: u16 = 0x0318;
pub(crate) const PROBE_INTERVAL_SETTLED_MS: u16 = 0x0319;
pub(crate) const PROBE_INTERVAL_UNSETTLED_MS: u16 = 0x031a;
pub(crate) const PROBE_DEADLINE_MS: u16 = 0x031b;
pub(crate) const RESERVATION_DEFAULT_TTL_SECS: u16 = 0x031c;
pub(crate) const RESERVATION_RETRY_BACKOFF_MS: u16 = 0x031d;
pub(crate) const RESERVATION_KEEP_ALIVE_INTERVAL_MS: u16 = 0x031e;
pub(crate) const MAX_CIRCUITS: u16 = 0x031f;

/// `u32`. From here to [`CIRCUIT_MAX_PENDING_CONTROL`], each key is a field of
/// the Yamux limits in [`CircuitLimits`].
pub(crate) const CIRCUIT_RECEIVE_WINDOW: u16 = 0x0320;
/// `u32`.
pub(crate) const CIRCUIT_MAX_FRAME_LEN: u16 = 0x0321;
/// `u64`, as are all up to [`CIRCUIT_MAX_PENDING_CONTROL`].
pub(crate) const CIRCUIT_MAX_STREAMS: u16 = 0x0322;
pub(crate) const CIRCUIT_MAX_BUFFERED_SEND: u16 = 0x0323;
pub(crate) const CIRCUIT_MAX_TOTAL_BUFFERED_SEND: u16 = 0x0324;
pub(crate) const CIRCUIT_CONTROL_STREAM_RESERVE: u16 = 0x0325;
pub(crate) const CIRCUIT_MAX_PENDING_CONTROL: u16 = 0x0326;
/// `u8`: 0 prefer, 1 require, 2 classical.
pub(crate) const CIRCUIT_PQ_KEX: u16 = 0x0327;
/// `u8`: 0 prefer, 1 require.
pub(crate) const CIRCUIT_PQ_AUTH: u16 = 0x0328;

/// Returns the verdict on this endpoint's reachability as a `u8`: 0 unknown,
/// 1 public, 2 private.
pub(crate) const REACHABILITY: u32 = 0x0301;
/// Returns the relay reservation held, if any, as an optional
/// `relay: str, expires_unix_secs: optional u64, renew_at_ms: u64`.
pub(crate) const ACTIVE_RESERVATION: u32 = 0x0302;
/// `conn: u64`: returns the connection's path.
pub(crate) const CONNECTION_PATH: u32 = 0x0303;
/// `peer: str`: returns the path of the peer's connection, if it has one.
pub(crate) const PEER_PATH: u32 = 0x0304;
/// The program is back from a pause: renews the relay reservation now.
pub(crate) const RESUME: u32 = 0x0305;
/// `peer: str`: dials a peer by its id alone, as `mp_connect` does by address.
pub(crate) const CONNECT_PEER: u32 = 0x0306;

/// `old: u8, new: u8, confirmed: [str]`.
pub(crate) const REACHABILITY_CHANGED: Kind = Kind(48);
/// `addresses: [str]`.
pub(crate) const PUBLIC_ADDRESSES_CHANGED: Kind = Kind(49);
/// `relay: str, expires_unix_secs: optional u64, renew_at_ms: u64`.
pub(crate) const RELAY_RESERVED: Kind = Kind(50);
/// `relay: str`.
pub(crate) const RELAY_RESERVATION_LOST: Kind = Kind(51);
/// `connect_id: u64, relay address: str`.
pub(crate) const RELAY_STARTED: Kind = Kind(52);
/// `connect_id: u64, relay address: str, error`.
pub(crate) const RELAY_FAILED: Kind = Kind(53);
/// `connect_id: u64, peer: str, path`.
pub(crate) const PATH_ESTABLISHED: Kind = Kind(54);
/// `peer: str, path`, on its connection.
pub(crate) const INBOUND_PATH_ESTABLISHED: Kind = Kind(55);
/// `connect_id: u64, peer: str, from: path, to: path, old: u64, new: u64`.
pub(crate) const PATH_UPGRADED: Kind = Kind(56);
/// `connect_id: u64, round: u32, reason: str`.
pub(crate) const HOLE_PUNCH_FAILED: Kind = Kind(57);
/// `connect_id: u64, peer: str, stop`.
pub(crate) const FELL_BACK_TO_RELAY: Kind = Kind(58);
/// `connect_id: u64, peer: str, error`.
pub(crate) const CONNECT_FAILED: Kind = Kind(59);
/// `peer: str, old: u64, new: u64`.
pub(crate) const INBOUND_DIRECT_UPGRADE: Kind = Kind(60);
/// `peer: str, round: u32, target: str, reason: str`.
pub(crate) const INBOUND_HOLE_PUNCH_SEND_FAILED: Kind = Kind(61);

/// An enum value from a later version of the library.
const UNNAMED: u8 = 255;
/// Longest time a setting takes: the agent adds some of them to its clock.
const MAX_TIME: u64 = i64::MAX as u64;
/// Most bytes one UDP datagram carries.
const MAX_DATAGRAM: usize = 65_507;

#[derive(Default)]
pub(crate) struct Nat {
    relays: Vec<PeerAddr>,
    autonat_servers: Vec<PeerAddr>,
    config: Option<NatConfig>,
    /// For the platform's own builder: the shared one has no such setting.
    pub(crate) circuit_limits: Option<CircuitLimits>,
    /// The settings that can't repeat and were given.
    given: BTreeSet<u16>,
}

fn address(value: &mut Reader<'_>) -> Result<PeerAddr, Failure> {
    let text = core::str::from_utf8(value.rest()).map_err(Failure::invalid)?;
    text.parse().map_err(Failure::invalid)
}

fn time(value: &mut Reader<'_>) -> Result<u64, Failure> {
    Some(value.u64()?)
        .filter(|time| *time <= MAX_TIME)
        .ok_or_else(|| Failure::invalid("too long"))
}

fn size(value: &mut Reader<'_>) -> Result<usize, Failure> {
    usize::try_from(value.u64()?).map_err(Failure::invalid)
}

fn unknown_choice() -> Failure {
    Failure::invalid("not one of the choices")
}

fn set_nat(config: &mut NatConfig, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
    match key {
        FORCE_RELAY => config.force_relay = value.bool()?,
        DCUTR => config.dcutr = value.bool()?,
        RESERVATION_POLICY => {
            config.reservation_policy = match value.u8()? {
                0 => ReservationPolicy::Never,
                1 => ReservationPolicy::WhenPrivate,
                2 => ReservationPolicy::Always,
                _ => return Err(unknown_choice()),
            }
        }
        ALLOW_PRIVATE_PUNCH_TARGETS => config.allow_private_punch_targets = value.bool()?,
        CONFIDENCE_THRESHOLD => config.confidence_threshold = value.u8()?,
        CONFIDENCE_WINDOW => config.confidence_window = value.u8()?,
        RELAY_STAGGER_MS => config.relay_stagger_ms = time(value)?,
        CIRCUIT_HANDSHAKE_TIMEOUT_MS => config.circuit_handshake_timeout_ms = time(value)?,
        RELAY_TIMEOUT_MS => config.relay_timeout_ms = time(value)?,
        PUNCH_DEADLINE_MS => config.punch_deadline_ms = time(value)?,
        DCUTR_START_TIMEOUT_MS => config.dcutr_start_timeout_ms = time(value)?,
        DCUTR_EXCHANGE_TIMEOUT_MS => config.dcutr_exchange_timeout_ms = time(value)?,
        UPGRADE_TIMEOUT_MS => config.upgrade_timeout_ms = time(value)?,
        BLAST_INTERVAL_MS => config.blast_interval_ms = time(value)?,
        BLAST_PAYLOAD_LEN => {
            config.blast_payload_len = Some(size(value)?)
                .filter(|len| *len <= MAX_DATAGRAM)
                .ok_or_else(|| Failure::invalid("longer than a UDP datagram"))?;
        }
        PROBE_INTERVAL_SETTLED_MS => config.probe_interval_settled_ms = time(value)?,
        PROBE_INTERVAL_UNSETTLED_MS => config.probe_interval_unsettled_ms = time(value)?,
        PROBE_DEADLINE_MS => config.probe_deadline_ms = time(value)?,
        RESERVATION_DEFAULT_TTL_SECS => config.reservation_default_ttl_secs = time(value)?,
        RESERVATION_RETRY_BACKOFF_MS => config.reservation_retry_backoff_ms = time(value)?,
        RESERVATION_KEEP_ALIVE_INTERVAL_MS => {
            config.reservation_keep_alive_interval_ms = time(value)?;
        }
        MAX_CIRCUITS => config.max_circuits = size(value)?,
        _ => return Err(Failure::invalid("unknown setting")),
    }
    Ok(())
}

fn set_circuit(
    limits: &mut CircuitLimits,
    key: u16,
    value: &mut Reader<'_>,
) -> Result<(), Failure> {
    let yamux = &mut limits.yamux;
    match key {
        CIRCUIT_RECEIVE_WINDOW => yamux.receive_window = value.u32()?,
        CIRCUIT_MAX_FRAME_LEN => yamux.max_frame_len = value.u32()?,
        CIRCUIT_MAX_STREAMS => yamux.max_streams = size(value)?,
        CIRCUIT_MAX_BUFFERED_SEND => yamux.max_buffered_send = size(value)?,
        CIRCUIT_MAX_TOTAL_BUFFERED_SEND => yamux.max_total_buffered_send = size(value)?,
        CIRCUIT_CONTROL_STREAM_RESERVE => yamux.control_stream_reserve = size(value)?,
        CIRCUIT_MAX_PENDING_CONTROL => yamux.max_pending_control = size(value)?,
        CIRCUIT_PQ_KEX => {
            limits.pq_kex = match value.u8()? {
                0 => PqKexPolicy::Prefer,
                1 => PqKexPolicy::Require,
                2 => PqKexPolicy::Classical,
                _ => return Err(unknown_choice()),
            }
        }
        CIRCUIT_PQ_AUTH => {
            limits.pq_auth = match value.u8()? {
                0 => PqAuthPolicy::Prefer,
                1 => PqAuthPolicy::Require,
                _ => return Err(unknown_choice()),
            }
        }
        _ => return Err(Failure::invalid("unknown setting")),
    }
    Ok(())
}

impl Lane for Nat {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        match key {
            RELAY => self.relays.push(address(value)?),
            AUTONAT_SERVER => self.autonat_servers.push(address(value)?),
            _ if !self.given.insert(key) => return Err(Failure::invalid("given twice")),
            ..CIRCUIT_RECEIVE_WINDOW => {
                set_nat(self.config.get_or_insert_default(), key, value)?;
            }
            _ => set_circuit(self.circuit_limits.get_or_insert_default(), key, value)?,
        }
        Ok(())
    }

    fn apply<K>(&mut self, mut builder: EndpointBuilder<K>) -> Result<EndpointBuilder<K>, Failure> {
        if let Some(config) = self.config.take() {
            builder = builder.nat_config(config);
        }
        for relay in self.relays.drain(..) {
            builder = builder.relay(relay);
        }
        for server in self.autonat_servers.drain(..) {
            builder = builder.autonat_server(server);
        }
        Ok(builder)
    }

    fn apply_std(&mut self, builder: EndpointBuilder) -> Result<EndpointBuilder, Failure> {
        Ok(match self.circuit_limits.take() {
            Some(limits) => builder.circuit_limits(limits),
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
            REACHABILITY => {
                input.end()?;
                out.fields.u8(reachability(host.endpoint.reachability()));
            }
            ACTIVE_RESERVATION => {
                input.end()?;
                let held = host.endpoint.active_reservation();
                out.fields.option(held, |out, held| {
                    reservation(
                        out,
                        &held.relay,
                        held.expires_unix_secs,
                        held.renew_at_mono_ms,
                    );
                });
            }
            CONNECTION_PATH => {
                let conn = ConnectionId::new(input.u64()?);
                input.end()?;
                let info = host.endpoint.connection_info(conn).ok_or(Status::Gone)?;
                path(&mut out.fields, &info.path);
            }
            PEER_PATH => {
                let peer: PeerId = input.str()?.parse().map_err(Failure::invalid)?;
                input.end()?;
                out.fields.option(host.endpoint.path(&peer), |out, found| {
                    path(out, &found);
                });
            }
            RESUME => {
                input.end()?;
                host.endpoint.resume();
            }
            CONNECT_PEER => {
                let peer: PeerId = input.str()?.parse().map_err(Failure::invalid)?;
                input.end()?;
                out.reserve(size_of::<u64>())?;
                let id = host.endpoint.connect(peer).map_err(Failure::invalid)?;
                out.fields.u64(id.as_u64());
            }
            _ => return Err(Failure::invalid(format!("unknown operation {op:#06x}"))),
        }
        Ok(())
    }
}

fn reachability(state: ReachabilityState) -> u8 {
    match state {
        ReachabilityState::Unknown => 0,
        ReachabilityState::Public => 1,
        ReachabilityState::Private => 2,
    }
}

fn reservation(out: &mut Encoder, relay: &PeerId, expires: Option<u64>, renew_at: u64) {
    out.str(&relay.to_string())
        .option(expires, |out, expires| {
            out.u64(expires);
        })
        .u64(renew_at);
}

fn path(out: &mut Encoder, path: &Path) {
    match path {
        Path::Direct => out.u8(0),
        Path::Punched => out.u8(1),
        Path::Relayed { relay } => out.u8(2).str(&relay.to_string()),
        _ => out.u8(UNNAMED),
    };
}

fn addresses(out: &mut Encoder, addresses: &[Multiaddr]) {
    out.list(addresses, |out, address| {
        out.str(&address.to_string());
    });
}

/// A `u8`, and what that kind of error has:
///
/// - 0 no path available
/// - 1 a timeout: `stage: u8` (0 dialing the relay, 1 negotiating HOP,
///   2 HOP's answer, 3 the circuit's handshake), `relay: optional str,
///   elapsed_ms: u64, budget_ms: u64`
/// - 2 a failed dial, 3 a protocol error, 4 a refusal by the relay, 5 a full
///   local limit: `str`
fn error(out: &mut Encoder, error: &NatError) {
    match error {
        NatError::NoPathAvailable => out.u8(0),
        NatError::Timeout {
            stage,
            relay,
            elapsed_ms,
            budget_ms,
        } => out
            .u8(1)
            .u8(match stage {
                RelayStage::RelayDial => 0,
                RelayStage::HopNegotiation => 1,
                RelayStage::HopStatus => 2,
                RelayStage::CircuitHandshake => 3,
                _ => UNNAMED,
            })
            .option(relay.as_ref(), |out, relay| {
                out.str(&relay.to_string());
            })
            .u64(*elapsed_ms)
            .u64(*budget_ms),
        NatError::DialFailed(reason) => out.u8(2).str(reason),
        NatError::Protocol(reason) => out.u8(3).str(reason),
        NatError::RelayRefused(reason) => out.u8(4).str(reason),
        NatError::ResourceExhausted { resource } => out.u8(5).str(resource),
    };
}

/// Why there was no direct upgrade, as a `u8` and what that reason has:
///
/// - 0 the peer never started: `budget_ms: u64`
/// - 1 the peer can't
/// - 2 an exchange took too long: `round: u32, budget_ms: u64`
/// - 3 the whole upgrade did: `budget_ms: u64`
/// - 4 every round failed: `rounds: u32`
/// - 5 it could not go on, 255 anything else: `str`
fn stop(out: &mut Encoder, stop: &UpgradeStop) {
    match stop {
        UpgradeStop::StartTimeout { budget_ms } => out.u8(0).u64(*budget_ms),
        UpgradeStop::Unsupported => out.u8(1),
        UpgradeStop::ExchangeTimeout { round, budget_ms } => out.u8(2).u32(*round).u64(*budget_ms),
        UpgradeStop::UpgradeTimeout { budget_ms } => out.u8(3).u64(*budget_ms),
        UpgradeStop::PunchFailed { rounds } => out.u8(4).u32(*rounds),
        UpgradeStop::Aborted { reason } => out.u8(5).str(reason),
        other => out.u8(UNNAMED).str(&other.to_string()),
    };
}

/// Queues what the ABI reports for `event`.
///
/// An upgrade names its connections in its fields: it is also about the dial
/// or the peer, and stays true after either connection has ended.
pub(crate) fn push_event(event: NatEvent, queue: &mut Queue) {
    let mut out = Encoder::default();
    let mut conn = None;
    if let Some(id) = event.connect_id() {
        out.u64(id.as_u64());
    }
    let kind = match event {
        NatEvent::ReachabilityChanged {
            old,
            new,
            confirmed_addrs,
        } => {
            out.u8(reachability(old)).u8(reachability(new));
            addresses(&mut out, &confirmed_addrs);
            REACHABILITY_CHANGED
        }
        NatEvent::PublicAddressesChanged { addrs } => {
            addresses(&mut out, &addrs);
            PUBLIC_ADDRESSES_CHANGED
        }
        NatEvent::RelayReserved {
            relay,
            expires_unix_secs,
            renew_at_mono_ms,
        } => {
            reservation(&mut out, &relay, expires_unix_secs, renew_at_mono_ms);
            RELAY_RESERVED
        }
        NatEvent::RelayReservationLost { relay } => {
            out.str(&relay.to_string());
            RELAY_RESERVATION_LOST
        }
        NatEvent::RelayStarted { relay, .. } => {
            out.str(&relay.to_string());
            RELAY_STARTED
        }
        NatEvent::RelayFailed {
            relay,
            error: failure,
            ..
        } => {
            out.str(&relay.to_string());
            error(&mut out, &failure);
            RELAY_FAILED
        }
        NatEvent::PathEstablished {
            peer, path: found, ..
        } => {
            out.str(&peer.to_string());
            path(&mut out, &found);
            PATH_ESTABLISHED
        }
        NatEvent::InboundPathEstablished {
            peer,
            path: found,
            conn_id,
        } => {
            conn = Some(conn_id);
            out.str(&peer.to_string());
            path(&mut out, &found);
            INBOUND_PATH_ESTABLISHED
        }
        NatEvent::PathUpgraded {
            peer,
            from,
            to,
            old_conn_id,
            new_conn_id,
            ..
        } => {
            out.str(&peer.to_string());
            path(&mut out, &from);
            path(&mut out, &to);
            out.u64(old_conn_id.as_u64()).u64(new_conn_id.as_u64());
            PATH_UPGRADED
        }
        NatEvent::HolePunchFailed {
            attempt, reason, ..
        } => {
            out.u32(attempt).str(&reason);
            HOLE_PUNCH_FAILED
        }
        NatEvent::FellBackToRelay { peer, reason, .. } => {
            out.str(&peer.to_string());
            stop(&mut out, &reason);
            FELL_BACK_TO_RELAY
        }
        NatEvent::ConnectFailed {
            peer,
            error: failure,
            ..
        } => {
            out.str(&peer.to_string());
            error(&mut out, &failure);
            CONNECT_FAILED
        }
        NatEvent::InboundDirectUpgrade {
            peer,
            old_conn_id,
            new_conn_id,
        } => {
            out.str(&peer.to_string())
                .u64(old_conn_id.as_u64())
                .u64(new_conn_id.as_u64());
            INBOUND_DIRECT_UPGRADE
        }
        NatEvent::InboundHolePunchSendFailed {
            peer,
            attempt,
            target,
            reason,
        } => {
            out.str(&peer.to_string())
                .u32(attempt)
                .str(&target.to_string())
                .str(&reason);
            INBOUND_HOLE_PUNCH_SEND_FAILED
        }
        _ => return,
    };
    queue.push_back(Record::of_event(kind, conn, out));
}
