//! Signed beacons, the peer book and mDNS: keys and operations `0x06xx`, event kinds 96 to 111.
//!
//! Every field of a setting is optional, so that the defaults are only in Rust.

use minip2p::{
    BeaconConfig, DiscoveryEvent, DiscoverySource, EndpointBuilder, MdnsConfig, MdnsError,
    MdnsIoOperation, Multiaddr, PeerDiscoveryConfig, PeerId,
};

use crate::batch::{Kind, Queue, Record};
use crate::host::{Host, HostPlatform};
use crate::lane::{Failure, Lane, Out};
use crate::wire::{Encoder, Reader};

/// Turns signed beacons on: optional `topic: str`, `beacon_interval_ms: u64`
/// and `max_announced_addrs: u64`.
pub(crate) const BEACON: u16 = 0x0601;
/// The peer book's policy, for beacons and mDNS alike: the fields of
/// [`PeerDiscoveryConfig`] in order, each an optional `u64` or `bool`.
pub(crate) const PEERS: u16 = 0x0602;
/// Turns mDNS on: the fields of [`MdnsConfig`] in order, each an optional
/// `bool` or `u64`, and the last an optional `[str]`.
pub(crate) const MDNS: u16 = 0x0603;

/// Returns the peer book, as a list of [`put_known_peer`] entries.
pub(crate) const KNOWN_PEERS: u32 = 0x0601;
/// Returns the clock of the peer book's times as an optional `u64`: nothing
/// while neither beacons nor mDNS are on.
pub(crate) const NOW: u32 = 0x0602;
/// Sends mDNS goodbyes and ends mDNS for good, also when it fails.
pub(crate) const SHUTDOWN_MDNS: u32 = 0x0603;

/// `source: u8, peer: str, addrs: [str]`, the source 0 for a signed beacon
/// and 1 for mDNS.
pub(crate) const PEER_DISCOVERED: Kind = Kind(96);
/// As [`PEER_DISCOVERED`].
pub(crate) const PEER_UPDATED: Kind = Kind(97);
/// `peer: str`.
pub(crate) const PEER_EXPIRED: Kind = Kind(98);
/// `peer: str, reason: str`.
pub(crate) const DIAL_FAILED: Kind = Kind(99);
/// `source: u8, peer: optional str, reason: str, suppressed: u32`.
pub(crate) const PROTOCOL_VIOLATION: Kind = Kind(100);
/// `message: str, error: u32`, then the error's fields: `interface: u32` if it
/// always has one, and after it `len: u64, capacity: u64` for
/// [`MdnsError::Oversized`]. For [`MdnsError::SelectedAddressUnavailable`],
/// `address: str`. For [`MdnsError::Io`], `operation: u32, kind: str,
/// interface: optional u32, detail: str`.
pub(crate) const MDNS_FAILED: Kind = Kind(101);
/// No payload.
pub(crate) const MDNS_RECOVERED: Kind = Kind(102);

#[derive(Default)]
pub(crate) struct Discovery {
    beacon: Option<BeaconConfig>,
    peers: Option<PeerDiscoveryConfig>,
    /// Not in [`Lane::apply`]: each platform's builder has its own setter.
    pub(crate) mdns: Option<MdnsConfig>,
}

/// Keeps `into` as it is when the field is absent.
fn number<T: TryFrom<u64>>(value: &mut Reader<'_>, into: &mut T) -> Result<(), Failure> {
    if value.bool()? {
        *into = T::try_from(value.u64()?)
            .map_err(|_error| Failure::invalid("a number is too large"))?;
    }
    Ok(())
}

/// As [`number`].
fn flag(value: &mut Reader<'_>, into: &mut bool) -> Result<(), Failure> {
    if value.bool()? {
        *into = value.bool()?;
    }
    Ok(())
}

fn once<T>(setting: &mut Option<T>, config: T) -> Result<(), Failure> {
    if setting.replace(config).is_some() {
        return Err(Failure::invalid("given twice"));
    }
    Ok(())
}

impl Lane for Discovery {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        match key {
            BEACON => {
                let mut config = BeaconConfig::default();
                if value.bool()? {
                    config.topic = value.str()?.to_owned();
                }
                number(value, &mut config.beacon_interval_ms)?;
                number(value, &mut config.max_announced_addrs)?;
                once(&mut self.beacon, config)
            }
            PEERS => {
                let mut config = PeerDiscoveryConfig::default();
                number(value, &mut config.max_known_peers)?;
                number(value, &mut config.max_addrs_per_peer)?;
                flag(value, &mut config.auto_dial)?;
                flag(value, &mut config.dial_tie_break)?;
                number(value, &mut config.redial_backoff_ms)?;
                number(value, &mut config.beacon_peer_ttl_ms)?;
                number(value, &mut config.max_observed_ttl_ms)?;
                number(value, &mut config.mdns_dial_window_ms)?;
                number(value, &mut config.max_mdns_dials_per_window)?;
                number(value, &mut config.max_mdns_dials_per_window_global)?;
                number(value, &mut config.max_pending_violations)?;
                once(&mut self.peers, config)
            }
            MDNS => {
                let mut config = MdnsConfig::default();
                flag(value, &mut config.enable_ipv6)?;
                number(value, &mut config.ttl_ms)?;
                number(value, &mut config.query_interval_ms)?;
                number(value, &mut config.max_packet_bytes)?;
                number(value, &mut config.max_announced_addrs)?;
                number(value, &mut config.interface_refresh_ms)?;
                if value.bool()? {
                    config.interfaces = Some(value.list(|address| {
                        let text = address.str()?;
                        text.parse().map_err(|_error| {
                            Failure::invalid(format!("not an IP address: {text}"))
                        })
                    })?);
                }
                once(&mut self.mdns, config)
            }
            _ => Err(Failure::invalid("unknown setting")),
        }
    }

    fn apply<K>(&mut self, mut builder: EndpointBuilder<K>) -> Result<EndpointBuilder<K>, Failure> {
        if let Some(config) = self.beacon.take() {
            builder = builder.discovery_config(config);
        }
        if let Some(config) = self.peers.take() {
            builder = builder.peer_discovery_config(config);
        }
        Ok(builder)
    }

    fn apply_std(&mut self, builder: EndpointBuilder) -> Result<EndpointBuilder, Failure> {
        Ok(match self.mdns.take() {
            Some(config) => builder.mdns_config(config),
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
            KNOWN_PEERS => {
                input.end()?;
                out.fields.list(host.endpoint.known_peers(), |out, known| {
                    put_known_peer(out, &known);
                });
            }
            NOW => {
                input.end()?;
                out.fields
                    .option(host.endpoint.discovery_now_ms(), |out, now| {
                        out.u64(now);
                    });
            }
            SHUTDOWN_MDNS => {
                input.end()?;
                host.endpoint.shutdown_mdns().map_err(Failure::refused)?;
            }
            _ => return Err(Failure::invalid(format!("unknown operation {op:#06x}"))),
        }
        Ok(())
    }
}

/// `peer: str, addrs: [str], beacon_addrs: [str], mdns_addrs: [str],
/// beacon_last_seen_ms: optional u64, mdns_last_seen_ms: optional u64,
/// connected: bool`.
fn put_known_peer(out: &mut Encoder, known: &minip2p::KnownPeer) {
    put_peer(out, &known.peer);
    for addrs in [&known.addrs, &known.beacon_addrs, &known.mdns_addrs] {
        put_addrs(out, addrs);
    }
    for seen in [known.beacon_last_seen_ms, known.mdns_last_seen_ms] {
        out.option(seen, |out, at| {
            out.u64(at);
        });
    }
    out.bool(known.connected);
}

fn put_peer(out: &mut Encoder, peer: &PeerId) {
    out.str(&peer.to_string());
}

fn put_addrs(out: &mut Encoder, addrs: &[Multiaddr]) {
    out.list(addrs, |out, address| {
        out.str(&address.to_string());
    });
}

fn put_source(out: &mut Encoder, source: DiscoverySource) {
    out.u8(match source {
        DiscoverySource::SignedBeacon => 0,
        DiscoverySource::Mdns => 1,
    });
}

/// Queues what the ABI reports for `event`.
pub(crate) fn push_event(event: DiscoveryEvent, queue: &mut Queue) {
    let mut fields = Encoder::default();
    let observed = |out: &mut Encoder, source, peer: &PeerId, addrs: &[Multiaddr]| {
        put_source(out, source);
        put_peer(out, peer);
        put_addrs(out, addrs);
    };
    let kind = match event {
        DiscoveryEvent::PeerDiscovered {
            peer,
            addrs,
            source,
        } => {
            observed(&mut fields, source, &peer, &addrs);
            PEER_DISCOVERED
        }
        DiscoveryEvent::PeerUpdated {
            peer,
            addrs,
            source,
        } => {
            observed(&mut fields, source, &peer, &addrs);
            PEER_UPDATED
        }
        DiscoveryEvent::PeerExpired { peer } => {
            put_peer(&mut fields, &peer);
            PEER_EXPIRED
        }
        DiscoveryEvent::DialFailed { peer, reason } => {
            put_peer(&mut fields, &peer);
            fields.str(&reason);
            DIAL_FAILED
        }
        DiscoveryEvent::ProtocolViolation {
            peer,
            source,
            reason,
            suppressed,
        } => {
            put_source(&mut fields, source);
            fields
                .option(peer, |out, peer| put_peer(out, &peer))
                .str(&reason)
                .u32(suppressed);
            PROTOCOL_VIOLATION
        }
    };
    queue.push_back(Record::of_event(kind, None, fields));
}

/// Queues what the ABI reports for `EndpointEvent::MdnsFailed`.
pub(crate) fn push_mdns_failed(error: &MdnsError, queue: &mut Queue) {
    let mut fields = Encoder::default();
    fields.str(&error.to_string());
    match error {
        MdnsError::Unsupported => fields.u32(1),
        MdnsError::NoInterfaceAddress { interface } => fields.u32(2).u32(interface.get()),
        MdnsError::UnknownInterface { interface } => fields.u32(3).u32(interface.get()),
        MdnsError::Congested { interface } => fields.u32(4).u32(interface.get()),
        MdnsError::Oversized {
            interface,
            len,
            capacity,
        } => fields
            .u32(5)
            .u32(interface.get())
            .u64(*len as u64)
            .u64(*capacity as u64),
        MdnsError::InterfaceIdsExhausted => fields.u32(6),
        MdnsError::Io {
            operation,
            kind,
            interface,
            detail,
        } => fields
            .u32(7)
            .u32(operation_code(*operation))
            .str(&kind.to_string())
            .option(*interface, |out, interface| {
                out.u32(interface.get());
            })
            .str(detail),
        MdnsError::SelectedAddressUnavailable { address } => {
            fields.u32(8).str(&address.to_string())
        }
    };
    queue.push_back(Record::of_event(MDNS_FAILED, None, fields));
}

/// Queues what the ABI reports for `EndpointEvent::MdnsRecovered`.
pub(crate) fn push_mdns_recovered(queue: &mut Queue) {
    queue.push_back(Record::of_event(MDNS_RECOVERED, None, Encoder::default()));
}

/// 0 is an operation this version doesn't know.
fn operation_code(operation: MdnsIoOperation) -> u32 {
    match operation {
        MdnsIoOperation::EnumerateInterfaces => 1,
        MdnsIoOperation::OpenSocket => 2,
        MdnsIoOperation::ConfigureSocket => 3,
        MdnsIoOperation::Bind => 4,
        MdnsIoOperation::JoinGroup => 5,
        MdnsIoOperation::Register => 6,
        MdnsIoOperation::Send => 7,
        MdnsIoOperation::Receive => 8,
        MdnsIoOperation::Poll => 9,
        _ => 0,
    }
}
