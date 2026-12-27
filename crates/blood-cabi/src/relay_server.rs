//! The relay server and its mesh: keys and operations `0x04xx`, event kinds 64 to 79.

use std::collections::BTreeSet;

use minip2p::{
    CircuitCloseReason, CircuitDirection, CircuitLeg, Ed25519Keypair, EndpointBuilder,
    HybridKeypair, Keypair, MeshConfig, MeshRejectionReason, Multiaddr, PeerAddr, PeerId,
    RateLimit, RelayMeshConfig, RelayServerAddrSource, RelayServerAddressErrorKind,
    RelayServerConfig, RelayServerControlError, RelayServerEvent, RelayServerRuntimeErrorKind,
    ReservationCloseReason, ReservationDenialReason, StdPlatform,
};

use crate::batch::{Kind, Queue, Record};
use crate::host::{Host, HostPlatform};
use crate::lane::{Failure, Lane, Out};
use crate::wire::{Encoder, Malformed, Reader};

/// Empty: relays for others with the default limits. Each limit below turns
/// the service on too.
pub(crate) const ENABLE: u16 = 0x0401;
/// The limits of [`RelayServerConfig`], in its order. Each is a `u64`, but a
/// rate limit is an optional `capacity: u32, refill_interval_ms: u64`.
pub(crate) const MAX_RESERVATIONS: u16 = 0x0402;
pub(crate) const MAX_RESERVATIONS_PER_IP: u16 = 0x0403;
pub(crate) const RESERVATION_DURATION_SECS: u16 = 0x0404;
pub(crate) const MAX_CIRCUITS: u16 = 0x0405;
pub(crate) const MAX_CIRCUITS_PER_PEER: u16 = 0x0406;
pub(crate) const MAX_CIRCUITS_PER_IP: u16 = 0x0407;
pub(crate) const MAX_CIRCUIT_DURATION_SECS: u16 = 0x0408;
pub(crate) const MAX_CIRCUIT_BYTES: u16 = 0x0409;
pub(crate) const MAX_PENDING_HOP_REQUESTS_PER_CONNECTION: u16 = 0x040a;
pub(crate) const MAX_PENDING_STOP_REQUESTS_PER_CONNECTION: u16 = 0x040b;
pub(crate) const CONTROL_STREAM_TIMEOUT_MS: u16 = 0x040c;
pub(crate) const RESERVATION_RATE_LIMIT_PER_PEER: u16 = 0x040d;
pub(crate) const RESERVATION_RATE_LIMIT_PER_IP: u16 = 0x040e;
pub(crate) const CIRCUIT_RATE_LIMIT_PER_PEER: u16 = 0x040f;
pub(crate) const CIRCUIT_RATE_LIMIT_PER_IP: u16 = 0x0410;
pub(crate) const MAX_RATE_LIMIT_ENTRIES: u16 = 0x0411;
/// An address to announce, as raw UTF-8; repeat the key for more. Needs OS
/// sockets, and does not turn the service on.
pub(crate) const ANNOUNCE: u16 = 0x0412;
/// Makes the relay one node of a mesh: `seed: bytes, listen: option<[str]>,
/// members: [str]`. `seed` is this node's backbone secret key: 32 bytes for
/// Ed25519, or 64 for a post-quantum hybrid identity. Without
/// `listen` the backbone is on its default port on every interface. Needs OS
/// sockets, and does not turn the service on.
pub(crate) const MESH: u16 = 0x0413;
/// `u64`: most peers this node remembers for one other member of its mesh.
/// Only together with [`MESH`].
pub(crate) const MAX_DIRECTORY_ENTRIES_PER_MEMBER: u16 = 0x0414;

/// `accepting: bool`: pauses or resumes new reservations and circuits.
pub(crate) const SET_ACCEPTING: u32 = 0x0401;
/// `addresses: [str]`: replaces what is announced; an empty list goes back to
/// the endpoint's own addresses. Needs OS sockets.
pub(crate) const SET_ANNOUNCE: u32 = 0x0402;
/// Returns the backbone's addresses, as a list of strings, for other nodes to
/// list as members. Needs OS sockets.
pub(crate) const MESH_ADDRESSES: u32 = 0x0403;

/// `peer: str, renewed: bool, expires_unix_secs: option<u64>`.
pub(crate) const RESERVATION_ACCEPTED: Kind = Kind(64);
/// `peer: str, status: u64, reason: u8`.
pub(crate) const RESERVATION_DENIED: Kind = Kind(65);
/// `peer: str, reason: u8`.
pub(crate) const RESERVATION_CLOSED: Kind = Kind(66);
/// `source: str, destination: str, status: u64`.
pub(crate) const CIRCUIT_DENIED: Kind = Kind(67);
/// `source: str, destination: str, via: option<str>`.
pub(crate) const CIRCUIT_OPENED: Kind = Kind(68);
/// `source: str, destination: str, via: option<str>,
/// source_to_destination: u64, destination_to_source: u64, reason: u8,
/// detail: u8`, where `detail` is the reason's direction or leg, 0 without.
pub(crate) const CIRCUIT_CLOSED: Kind = Kind(69);
/// `source: u8, index: u64, address: str, reason: u8`, and after reason 2
/// `expected: str, found: str`.
pub(crate) const ADDRS_REJECTED: Kind = Kind(70);
/// `source: u8`.
pub(crate) const ADDRS_RESTORED: Kind = Kind(71);
/// `member: str, entries: u64`.
pub(crate) const MESH_MEMBER_SYNCED: Kind = Kind(72);
/// `member: str`.
pub(crate) const MESH_MEMBER_UP: Kind = Kind(73);
/// `member: str`.
pub(crate) const MESH_MEMBER_DOWN: Kind = Kind(74);
/// `peer: str, reason: u8`.
pub(crate) const MESH_PEER_REJECTED: Kind = Kind(75);
/// `kind: u8, peer: option<str>, detail: str`.
pub(crate) const RUNTIME_ERROR: Kind = Kind(76);

#[derive(Default)]
pub(crate) struct RelayServer {
    pub(crate) config: Option<RelayServerConfig>,
    /// The limits given so far, to refuse a second value.
    given: BTreeSet<u16>,
    announce: Vec<Multiaddr>,
    mesh: Option<RelayMeshConfig>,
    max_directory_entries: Option<usize>,
}

impl Lane for RelayServer {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        match key {
            ENABLE => {
                self.config.get_or_insert_default();
            }
            ANNOUNCE => {
                let text = core::str::from_utf8(value.rest()).map_err(Failure::invalid)?;
                self.announce.push(text.parse().map_err(Failure::invalid)?);
            }
            MESH if self.mesh.is_some() => return Err(Failure::invalid("given twice")),
            MESH => self.mesh = Some(read_mesh(value)?),
            MAX_DIRECTORY_ENTRIES_PER_MEMBER if self.max_directory_entries.is_some() => {
                return Err(Failure::invalid("given twice"));
            }
            MAX_DIRECTORY_ENTRIES_PER_MEMBER => {
                self.max_directory_entries = Some(size(value)?);
            }
            _ => {
                set_limit(self.config.get_or_insert_default(), key, value)?;
                if !self.given.insert(key) {
                    return Err(Failure::invalid("given twice"));
                }
            }
        }
        Ok(())
    }

    fn apply<K>(&mut self, builder: EndpointBuilder<K>) -> Result<EndpointBuilder<K>, Failure> {
        if let Some(limit) = self.max_directory_entries {
            let mesh = self.mesh.as_ref().ok_or_else(|| {
                Failure::invalid("a limit on mesh directories needs the mesh setting too")
            })?;
            if let Some(config) = &mut self.config {
                config.mesh = Some(directory_limit(mesh, limit)?);
            }
        }
        Ok(match self.config.take() {
            Some(config) => builder.relay_server_config(config),
            None => builder,
        })
    }

    fn apply_std(&mut self, mut builder: EndpointBuilder) -> Result<EndpointBuilder, Failure> {
        if !self.announce.is_empty() {
            builder = builder
                .relay_server_announce_addrs(std::mem::take(&mut self.announce))
                .map_err(Failure::invalid)?;
        }
        if let Some(mesh) = self.mesh.take() {
            builder = builder.relay_mesh(mesh);
        }
        Ok(builder)
    }

    fn check_portable(&self) -> Result<(), Failure> {
        if self.announce.is_empty() && self.mesh.is_none() {
            return Ok(());
        }
        Err(Failure::invalid(
            "a portable relay can't announce addresses or join a mesh",
        ))
    }

    fn call<P: HostPlatform>(
        host: &mut Host<P>,
        op: u32,
        input: &mut Reader<'_>,
        _out: &mut Out,
    ) -> Result<(), Failure> {
        match op {
            SET_ACCEPTING => {
                let accepting = input.bool()?;
                input.end()?;
                host.endpoint
                    .set_relay_server_accepting(accepting)
                    .map_err(control_failure)
            }
            SET_ANNOUNCE | MESH_ADDRESSES => Err(Failure::invalid(
                "only an endpoint with sockets has this operation",
            )),
            _ => Err(Failure::invalid(format!("unknown operation {op:#06x}"))),
        }
    }

    fn call_std(
        host: &mut Host<StdPlatform>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure> {
        match op {
            SET_ANNOUNCE => {
                let addresses = input.list(|item| {
                    let text = item.str()?;
                    text.parse::<Multiaddr>().map_err(Failure::invalid)
                })?;
                input.end()?;
                host.endpoint
                    .set_relay_server_announce_addrs(addresses)
                    .map_err(control_failure)
            }
            MESH_ADDRESSES => {
                input.end()?;
                let addresses = host.endpoint.relay_mesh_addresses();
                out.fields.list(addresses, |out, address| {
                    out.str(&address.to_string());
                });
                Ok(())
            }
            _ => Self::call(host, op, input, out),
        }
    }
}

fn control_failure(error: RelayServerControlError) -> Failure {
    match error {
        RelayServerControlError::NotConfigured => Failure::refused(error),
        RelayServerControlError::InvalidAddress(_) => Failure::invalid(error),
    }
}

fn set_limit(
    config: &mut RelayServerConfig,
    key: u16,
    value: &mut Reader<'_>,
) -> Result<(), Failure> {
    match key {
        MAX_RESERVATIONS => config.max_reservations = size(value)?,
        MAX_RESERVATIONS_PER_IP => config.max_reservations_per_ip = size(value)?,
        RESERVATION_DURATION_SECS => config.reservation_duration_secs = value.u64()?,
        MAX_CIRCUITS => config.max_circuits = size(value)?,
        MAX_CIRCUITS_PER_PEER => config.max_circuits_per_peer = size(value)?,
        MAX_CIRCUITS_PER_IP => config.max_circuits_per_ip = size(value)?,
        MAX_CIRCUIT_DURATION_SECS => config.max_circuit_duration_secs = value.u64()?,
        MAX_CIRCUIT_BYTES => config.max_circuit_bytes = value.u64()?,
        MAX_PENDING_HOP_REQUESTS_PER_CONNECTION => {
            config.max_pending_hop_requests_per_connection = size(value)?;
        }
        MAX_PENDING_STOP_REQUESTS_PER_CONNECTION => {
            config.max_pending_stop_requests_per_connection = size(value)?;
        }
        CONTROL_STREAM_TIMEOUT_MS => config.control_stream_timeout_ms = value.u64()?,
        RESERVATION_RATE_LIMIT_PER_PEER => {
            config.reservation_rate_limit_per_peer = rate_limit(value)?;
        }
        RESERVATION_RATE_LIMIT_PER_IP => {
            config.reservation_rate_limit_per_ip = rate_limit(value)?;
        }
        CIRCUIT_RATE_LIMIT_PER_PEER => config.circuit_rate_limit_per_peer = rate_limit(value)?,
        CIRCUIT_RATE_LIMIT_PER_IP => config.circuit_rate_limit_per_ip = rate_limit(value)?,
        MAX_RATE_LIMIT_ENTRIES => config.max_rate_limit_entries = size(value)?,
        _ => return Err(Failure::invalid("unknown setting")),
    }
    Ok(())
}

fn size(value: &mut Reader<'_>) -> Result<usize, Failure> {
    usize::try_from(value.u64()?).map_err(Failure::invalid)
}

fn rate_limit(value: &mut Reader<'_>) -> Result<Option<RateLimit>, Malformed> {
    Ok(if value.bool()? {
        Some(RateLimit {
            capacity: value.u32()?,
            refill_interval_ms: value.u64()?,
        })
    } else {
        None
    })
}

/// A mesh configuration that only carries `limit`:
/// [`EndpointBuilder::relay_mesh`] replaces the rest of it.
fn directory_limit(mesh: &RelayMeshConfig, limit: usize) -> Result<MeshConfig, Failure> {
    let mut config =
        MeshConfig::new(&mesh.identity, &mesh.identity.peer_id()).map_err(Failure::refused)?;
    config.max_directory_entries_per_member = limit;
    Ok(config)
}

fn read_mesh(value: &mut Reader<'_>) -> Result<RelayMeshConfig, Failure> {
    let seed = value.bytes()?;
    let identity: Keypair = if let Ok(seed) = <[u8; 32]>::try_from(seed) {
        Ed25519Keypair::from_secret_key_bytes(seed).into()
    } else if let Ok(seed) = <[u8; 64]>::try_from(seed) {
        HybridKeypair::from_seed_bytes(seed).into()
    } else {
        return Err(Failure::invalid("a mesh seed has 32 or 64 bytes"));
    };
    let listen = if value.bool()? {
        Some(value.list(|item| {
            let text = item.str()?;
            text.parse::<Multiaddr>().map_err(Failure::invalid)
        })?)
    } else {
        None
    };
    let members = value.list(|item| {
        let text = item.str()?;
        text.parse::<PeerAddr>().map_err(Failure::invalid)
    })?;
    let mut mesh = RelayMeshConfig::new(identity, members);
    if let Some(listen) = listen {
        mesh.listen = listen;
    }
    Ok(mesh)
}

/// Queues what the ABI reports for `event`.
///
/// None names its connection in the record: they are about the relay service,
/// and stay true after a disconnect.
pub(crate) fn push_event(event: RelayServerEvent, queue: &mut Queue) {
    let mut out = Encoder::default();
    let kind = match event {
        RelayServerEvent::ReservationAccepted {
            peer_id,
            renewed,
            expires_unix_secs,
        } => {
            peer(&mut out, &peer_id)
                .bool(renewed)
                .option(expires_unix_secs, |out, secs| {
                    out.u64(secs);
                });
            RESERVATION_ACCEPTED
        }
        RelayServerEvent::ReservationDenied {
            peer_id,
            status,
            reason,
        } => {
            peer(&mut out, &peer_id)
                .u64(status.to_u64())
                .u8(denial(reason));
            RESERVATION_DENIED
        }
        RelayServerEvent::ReservationClosed { peer_id, reason } => {
            peer(&mut out, &peer_id).u8(match reason {
                ReservationCloseReason::Expired => 0,
                ReservationCloseReason::ConnectionClosed => 1,
                ReservationCloseReason::InternalFailure => 2,
            });
            RESERVATION_CLOSED
        }
        RelayServerEvent::CircuitDenied {
            source_peer_id,
            destination_peer_id,
            status,
        } => {
            peer(&mut out, &source_peer_id);
            peer(&mut out, &destination_peer_id).u64(status.to_u64());
            CIRCUIT_DENIED
        }
        RelayServerEvent::CircuitOpened {
            source_peer_id,
            destination_peer_id,
            via,
        } => {
            circuit(&mut out, &source_peer_id, &destination_peer_id, via);
            CIRCUIT_OPENED
        }
        RelayServerEvent::CircuitClosed {
            source_peer_id,
            destination_peer_id,
            bytes,
            reason,
            via,
        } => {
            let (reason, detail) = circuit_close(reason);
            circuit(&mut out, &source_peer_id, &destination_peer_id, via)
                .u64(bytes.source_to_destination)
                .u64(bytes.destination_to_source)
                .u8(reason)
                .u8(detail);
            CIRCUIT_CLOSED
        }
        RelayServerEvent::AddrsRejected { source, error } => {
            out.u8(addr_source(source))
                .u64(error.index as u64)
                .str(&error.address.to_string());
            match error.reason {
                RelayServerAddressErrorKind::Wildcard => out.u8(0),
                RelayServerAddressErrorKind::Circuit => out.u8(1),
                RelayServerAddressErrorKind::ConflictingPeerId { expected, found } => {
                    peer(out.u8(2), &expected);
                    peer(&mut out, &found)
                }
                RelayServerAddressErrorKind::UnsupportedShape => out.u8(3),
                RelayServerAddressErrorKind::MissingCerthash => out.u8(4),
                RelayServerAddressErrorKind::UnexpectedCerthash => out.u8(5),
            };
            ADDRS_REJECTED
        }
        RelayServerEvent::AddrsRestored { source } => {
            out.u8(addr_source(source));
            ADDRS_RESTORED
        }
        RelayServerEvent::MeshMemberSynced { member, entries } => {
            peer(&mut out, &member).u64(entries as u64);
            MESH_MEMBER_SYNCED
        }
        RelayServerEvent::MeshMemberUp { member } => {
            peer(&mut out, &member);
            MESH_MEMBER_UP
        }
        RelayServerEvent::MeshMemberDown { member } => {
            peer(&mut out, &member);
            MESH_MEMBER_DOWN
        }
        RelayServerEvent::MeshPeerRejected { peer_id, reason } => {
            peer(&mut out, &peer_id).u8(match reason {
                MeshRejectionReason::InvalidProof => 0,
                MeshRejectionReason::MalformedProof => 1,
                MeshRejectionReason::MalformedAccept => 2,
                MeshRejectionReason::DuplicateProof => 3,
                MeshRejectionReason::TimedOut => 4,
            });
            MESH_PEER_REJECTED
        }
        RelayServerEvent::Error(error) => {
            out.u8(match error.kind {
                RelayServerRuntimeErrorKind::OpenStream => 0,
                RelayServerRuntimeErrorKind::SendStream => 1,
                RelayServerRuntimeErrorKind::CloseStream => 2,
                RelayServerRuntimeErrorKind::ResetStream => 3,
                RelayServerRuntimeErrorKind::InternalInvariant => 4,
                RelayServerRuntimeErrorKind::Mesh => 5,
            })
            .option(error.peer_id, |out, id| {
                peer(out, &id);
            })
            .str(&error.detail);
            RUNTIME_ERROR
        }
    };
    queue.push_back(Record::of_event(kind, None, out));
}

fn peer<'a>(out: &'a mut Encoder, id: &PeerId) -> &'a mut Encoder {
    out.str(&id.to_string())
}

fn circuit<'a>(
    out: &'a mut Encoder,
    source: &PeerId,
    destination: &PeerId,
    via: Option<Box<PeerId>>,
) -> &'a mut Encoder {
    peer(out, source);
    peer(out, destination).option(via, |out, via| {
        peer(out, &via);
    })
}

fn denial(reason: ReservationDenialReason) -> u8 {
    match reason {
        ReservationDenialReason::Paused => 0,
        ReservationDenialReason::OverCircuit => 1,
        ReservationDenialReason::RateLimited => 2,
        ReservationDenialReason::ReservationLimit => 3,
        ReservationDenialReason::ResponseNotEncodable => 4,
    }
}

fn addr_source(source: RelayServerAddrSource) -> u8 {
    match source {
        RelayServerAddrSource::Listener => 0,
        RelayServerAddrSource::Confirmed => 1,
    }
}

/// A reason and the direction or leg it is about, 0 without one.
fn circuit_close(reason: CircuitCloseReason) -> (u8, u8) {
    let side = |direction| match direction {
        CircuitDirection::SourceToDestination => 0,
        CircuitDirection::DestinationToSource => 1,
    };
    let end = |leg| match leg {
        CircuitLeg::Source => 0,
        CircuitLeg::Destination => 1,
    };
    match reason {
        CircuitCloseReason::Eof => (0, 0),
        CircuitCloseReason::ByteLimit { direction } => (1, side(direction)),
        CircuitCloseReason::DurationLimit => (2, 0),
        CircuitCloseReason::StreamReset { leg } => (3, end(leg)),
        CircuitCloseReason::ForwardFailed { direction } => (4, side(direction)),
        CircuitCloseReason::ConnectionClosed { leg } => (5, end(leg)),
        CircuitCloseReason::InternalFailure => (6, 0),
    }
}
