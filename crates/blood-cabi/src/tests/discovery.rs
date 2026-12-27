//! Beacon, peer-book and mDNS settings, operations and events. The live
//! tests carry the packets and set the clock themselves: nothing sleeps.

use minip2p::{
    DiscoveryEvent, DiscoverySource, Ed25519Keypair, EndpointEvent, IoErrorKind, MdnsError,
    MdnsIoOperation, PeerId,
};

use super::configured::Config;
use super::*;
use crate::batch::{Kind, Queue, Record, Writer};
use crate::discovery::{
    BEACON, DIAL_FAILED, KNOWN_PEERS, MDNS, MDNS_FAILED, MDNS_RECOVERED, NOW, PEER_DISCOVERED,
    PEER_EXPIRED, PEER_UPDATED, PEERS, PROTOCOL_VIOLATION, SHUTDOWN_MDNS,
};
use crate::portable::{ADDRESS, LINK, MDNS_BUFFERS, MTU, PUT_PACKET, SET_CLOCK, TAKE_PACKET};
use crate::transport::LISTEN;
use crate::wire::{Encoder, Malformed, Reader};

const SIGNED_BEACON: u8 = 0;
const FROM_MDNS: u8 = 1;

/// A setting's fields: `None` keeps the default.
#[derive(Default)]
struct Fields(Encoder);

impl Fields {
    fn number(mut self, value: impl Into<Option<u64>>) -> Self {
        self.0.option(value.into(), |out, value| {
            out.u64(value);
        });
        self
    }

    fn flag(mut self, value: impl Into<Option<bool>>) -> Self {
        self.0.option(value.into(), |out, value| {
            out.bool(value);
        });
        self
    }

    fn defaults(mut self, count: usize) -> Self {
        self.0.raw(&vec![0; count]);
        self
    }

    fn text(mut self, value: &str) -> Self {
        self.0.option(Some(value), |out, value| {
            out.str(value);
        });
        self
    }

    fn texts(mut self, values: &[&str]) -> Self {
        self.0.option(Some(values), |out, values| {
            out.list(values, |out, value| {
                out.str(value);
            });
        });
        self
    }

    fn bytes(self) -> Vec<u8> {
        self.0.into_vec()
    }
}

fn beacon(interval_ms: u64) -> Vec<u8> {
    Fields::default()
        .defaults(1)
        .number(interval_ms)
        .defaults(1)
        .bytes()
}

/// A book that dials whomever it finds, whichever id is lower.
fn eager_book(beacon_ttl_ms: u64) -> Vec<u8> {
    Fields::default()
        .defaults(2)
        .flag(true)
        .flag(false)
        .number(None)
        .number(beacon_ttl_ms)
        .defaults(5)
        .bytes()
}

#[derive(Debug, Eq, PartialEq)]
struct Known {
    peer: String,
    addrs: Vec<String>,
    beacon_addrs: Vec<String>,
    mdns_addrs: Vec<String>,
    beacon_last_seen_ms: Option<u64>,
    mdns_last_seen_ms: Option<u64>,
    connected: bool,
}

fn texts(fields: &mut Reader<'_>) -> Result<Vec<String>, Malformed> {
    fields.list(|item| item.str().map(str::to_owned))
}

fn optional(fields: &mut Reader<'_>) -> Result<Option<u64>, Malformed> {
    fields.bool()?.then(|| fields.u64()).transpose()
}

impl Node {
    fn known_peers(&self) -> Vec<Known> {
        let list = self.call(KNOWN_PEERS, &[], 8192).expect("the peer book");
        let mut list = Reader::new(&list);
        let known = list.list(|known| {
            Ok::<_, Malformed>(Known {
                peer: known.str()?.to_owned(),
                addrs: texts(known)?,
                beacon_addrs: texts(known)?,
                mdns_addrs: texts(known)?,
                beacon_last_seen_ms: optional(known)?,
                mdns_last_seen_ms: optional(known)?,
                connected: known.bool()?,
            })
        });
        list.end().expect("nothing more");
        known.expect("a list of peers")
    }

    fn discovery_now(&self) -> Option<u64> {
        let now = self.call(NOW, &[], 9).expect("the clock");
        optional(&mut Reader::new(&now)).expect("an optional time")
    }

    /// Ends mDNS, which has reported no failure yet. A goodbye that can't be
    /// sent has to refuse the call and be the one failure reported, whose
    /// fields after the message this returns.
    fn end_mdns(&self) -> Option<Vec<u8>> {
        let ended = self.call(SHUTDOWN_MDNS, &[], 0);
        let refusal = ended.err().map(|status| {
            assert_eq!(status, i64::from(Status::Refused.code()));
            self.last_error()
        });
        self.call(SHUTDOWN_MDNS, &[], 0).expect("twice is fine");
        let batch = read_out(4096, |out| host::poll_batch(self.handle, out));
        let mut failures = decode(&batch.expect("the endpoint still works"));
        failures.retain(|event| event.kind == MDNS_FAILED.0);
        assert_eq!(failures.len(), usize::from(refusal.is_some()));
        let failure = failures.pop()?;
        let mut fields = Reader::new(&failure.payload);
        assert_eq!(fields.str().ok(), refusal.as_deref());
        Some(fields.rest().to_vec())
    }
}

impl Event {
    /// The source, peer and addresses of a discovered or updated peer.
    fn observed(&self) -> (u8, String, Vec<String>) {
        let mut fields = Reader::new(&self.payload);
        let observed = (
            fields.u8().expect("source"),
            fields.str().expect("peer").to_owned(),
            texts(&mut fields).expect("addresses"),
        );
        fields.end().expect("nothing more");
        observed
    }

    fn peer(&self) -> String {
        let peer = Reader::new(&self.payload).str().expect("peer").to_owned();
        assert_eq!((self.conn, self.stream), (0, NO_STREAM));
        peer
    }
}

/// Portable endpoints 10.0.0.1, 10.0.0.2 and so on, on one link.
struct Lan {
    nodes: Vec<Node>,
    seen: Vec<Vec<Event>>,
    now_ms: u64,
    /// No packet passes between these two.
    cut: Option<(usize, usize)>,
}

impl Lan {
    fn of(count: usize, settings: impl Fn(Config) -> Config) -> Self {
        let node = |index| {
            let config = Config::default()
                .with(ADDRESS, format!("10.0.0.{}/24", index + 1))
                .with(LISTEN, listen(index));
            settings(config).open().expect("open")
        };
        Self {
            nodes: (0..count).map(node).collect(),
            seen: (0..count).map(|_| Vec::new()).collect(),
            now_ms: 0,
            cut: None,
        }
    }

    /// Runs until `done`, moving the clock to the next deadline whenever no
    /// packet is on its way.
    fn run(&mut self, what: &str, done: impl Fn(&Self) -> bool) {
        for _ in 0..20_000 {
            for (node, seen) in self.nodes.iter().zip(&mut self.seen) {
                let now = self.now_ms.to_le_bytes();
                node.call(SET_CLOCK, &now, 0).expect("clock");
                seen.extend(node.drain(4096));
            }
            if done(self) {
                return;
            }
            if !self.deliver() {
                let due = self.nodes.iter().map(|node| host::deadline_ms(node.handle));
                let due = due.filter_map(|due| u64::try_from(due).ok()).min();
                self.now_ms += due.expect("something is due").max(1);
            }
        }
        panic!("{what}, after {} ms: {:?}", self.now_ms, self.seen);
    }

    /// Carries every packet sent so far; returns whether there was any.
    fn deliver(&self) -> bool {
        let mut any = false;
        for (from, node) in self.nodes.iter().enumerate() {
            loop {
                let packet = node.call(TAKE_PACKET, &[], MTU).expect("take");
                let Some(target) = packet.get(16..20) else {
                    break;
                };
                any = true;
                for (to, other) in self.nodes.iter().enumerate() {
                    let addressed = target[0] >= 224 || usize::from(target[3]) == to + 1;
                    let cut = self.cut == Some((from.min(to), from.max(to)));
                    if to != from && addressed && !cut {
                        other.call(PUT_PACKET, &packet, 0).expect("put");
                    }
                }
            }
        }
        any
    }

    fn has(&self, node: usize, kind: Kind, peer: usize) -> bool {
        let peer = self.nodes[peer].own_id();
        self.seen[node].iter().any(|event| {
            event.kind == kind.0
                && match kind {
                    PEER_DISCOVERED | PEER_UPDATED => event.observed().1 == peer,
                    _ => event.peer() == peer,
                }
        })
    }

    fn known(&self, node: usize, peer: usize) -> Option<Known> {
        let peer = self.nodes[peer].own_id();
        let known = self.nodes[node].known_peers();
        known.into_iter().find(|known| known.peer == peer)
    }

    fn connected(&self, node: usize, peer: usize) -> bool {
        self.known(node, peer).is_some_and(|known| known.connected)
    }
}

fn listen(index: usize) -> String {
    format!("/ip4/10.0.0.{}/tcp/4001", index + 1)
}

#[test]
fn signed_beacons_introduce_two_peers_of_a_third_and_they_connect() {
    let mut lan = Lan::of(3, |config| {
        config
            .with(BEACON, beacon(1000))
            .with(PEERS, eager_book(5000))
    });
    let hub = lan.nodes[1].address();
    lan.nodes[0].dial(&hub);
    lan.nodes[2].dial(&hub);
    lan.run("the outer peers never met", |lan| {
        lan.connected(0, 2) && lan.connected(2, 0)
    });
    assert!(lan.has(0, PEER_DISCOVERED, 2));
    for event in lan.seen.iter().flatten() {
        if event.kind == PEER_DISCOVERED.0 {
            assert_eq!(event.observed().0, SIGNED_BEACON);
        }
    }
    let known = lan.known(0, 2).expect("known");
    assert_eq!(known.addrs, [listen(2)]);
    assert_eq!(known.beacon_addrs, known.addrs);
    assert!(known.mdns_addrs.is_empty() && known.mdns_last_seen_ms.is_none());
    let seen_at = known.beacon_last_seen_ms.expect("a beacon");
    assert_eq!(lan.nodes[0].discovery_now(), Some(lan.now_ms));
    assert!(seen_at <= lan.now_ms);

    let small = lan.nodes[0].call(KNOWN_PEERS, &[], 8);
    assert_eq!(small, Err(Status::BufferTooSmall.code().into()));
}

#[test]
fn a_dial_that_fails_and_a_peer_that_falls_silent_are_reported() {
    let mut lan = Lan::of(3, |config| {
        config
            .with(BEACON, beacon(1000))
            .with(PEERS, eager_book(5000))
    });
    lan.cut = Some((0, 2));
    let hub = lan.nodes[1].address();
    lan.nodes[0].dial(&hub);
    lan.nodes[2].dial(&hub);
    lan.run("the dial never failed", |lan| lan.has(0, DIAL_FAILED, 2));
    let failed = lan.seen[0].iter().find(|event| event.kind == DIAL_FAILED.0);
    let mut fields = Reader::new(&failed.expect("just seen").payload);
    fields.str().expect("peer");
    assert!(!fields.str().expect("reason").is_empty());
    fields.end().expect("nothing more");
    assert!(!lan.connected(0, 2));

    lan.seen[0].clear();
    lan.cut = Some((1, 2));
    lan.run("the peer never expired", |lan| lan.has(0, PEER_EXPIRED, 2));
}

#[test]
fn mdns_finds_a_peer_without_an_address_and_its_shutdown_says_goodbye() {
    let mut lan = Lan::of(2, |config| {
        config.with(MDNS, [0; 7]).with(PEERS, eager_book(5000))
    });
    lan.run("mDNS found nobody", |lan| {
        lan.connected(0, 1) && lan.connected(1, 0)
    });
    let discovered = lan.seen[0]
        .iter()
        .find(|event| event.kind == PEER_DISCOVERED.0)
        .expect("discovered");
    let expected = (FROM_MDNS, lan.nodes[1].own_id(), vec![listen(1)]);
    assert_eq!(discovered.observed(), expected);
    let known = lan.known(0, 1).expect("known");
    assert_eq!(known.mdns_addrs, [listen(1)]);
    assert!(known.beacon_addrs.is_empty() && known.beacon_last_seen_ms.is_none());
    assert!(known.mdns_last_seen_ms.is_some_and(|at| at <= lan.now_ms));

    lan.deliver();
    let leaving = &lan.nodes[1];
    let trailing = leaving.call(SHUTDOWN_MDNS, &[0], 0);
    assert_eq!(trailing, Err(Status::InvalidArgument.code().into()));
    assert!(!lan.deliver(), "a refused shutdown said something");
    leaving.call(SHUTDOWN_MDNS, &[], 0).expect("shut down");
    lan.run("no goodbye", |lan| lan.has(0, PEER_EXPIRED, 1));
    let left = &lan.nodes[1];
    left.call(SHUTDOWN_MDNS, &[], 0).expect("twice is fine");
    assert_eq!(left.discovery_now(), Some(lan.now_ms), "the book stays");
}

/// The payload of the one record `event` makes on a configured endpoint.
fn payload_of(event: EndpointEvent, kind: Kind) -> Vec<u8> {
    let mut queue = Queue::new();
    Record::push_event(event, true, &mut queue);
    let mut record = queue.pop_front().expect("a record");
    assert!(queue.is_empty());
    let mut out = vec![0u8; record.size()];
    assert!(Writer::new(&mut out).record(&mut record));
    let event = decode(&out).pop().expect("an event");
    assert_eq!((event.kind, event.conn), (kind.0, 0));
    assert_eq!(event.stream, NO_STREAM);
    event.payload
}

#[test]
fn a_protocol_violation_names_its_source_and_claimed_peer() {
    let peer: PeerId = Ed25519Keypair::from_secret_key_bytes([1; 32]).peer_id();
    for (claimed, source, code) in [
        (Some(peer), DiscoverySource::Mdns, FROM_MDNS),
        (None, DiscoverySource::SignedBeacon, SIGNED_BEACON),
    ] {
        let event = EndpointEvent::Discovery(DiscoveryEvent::ProtocolViolation {
            peer: claimed,
            source,
            reason: "why".to_owned(),
            suppressed: 7,
        });
        let mut expected = Encoder::default();
        expected
            .u8(code)
            .option(claimed, |out, peer| {
                out.str(&peer.to_string());
            })
            .str("why")
            .u32(7);
        assert_eq!(payload_of(event, PROTOCOL_VIOLATION), expected.as_slice());
    }
}

#[test]
fn an_mdns_failure_says_what_failed_and_its_end_is_reported() {
    let failed = |error: MdnsError| {
        let message = error.to_string();
        let payload = payload_of(EndpointEvent::MdnsFailed { error }, MDNS_FAILED);
        let mut fields = Reader::new(&payload);
        assert_eq!(fields.str(), Ok(message.as_str()));
        fields.rest().to_vec()
    };
    assert_eq!(failed(MdnsError::Unsupported), 1u32.to_le_bytes());
    assert_eq!(failed(MdnsError::InterfaceIdsExhausted), 6u32.to_le_bytes());
    let address = "10.0.0.9".parse().expect("an address");
    let mut expected = Encoder::default();
    expected.u32(8).str("10.0.0.9");
    assert_eq!(
        failed(MdnsError::SelectedAddressUnavailable { address }),
        expected.as_slice()
    );
    let error = MdnsError::io(
        MdnsIoOperation::Send,
        IoErrorKind::NetworkUnreachable,
        None,
        "no route",
    );
    let mut expected = Encoder::default();
    expected
        .u32(7)
        .u32(7)
        .str("network unreachable")
        .bool(false)
        .str("no route");
    assert_eq!(failed(error), expected.as_slice());
    assert!(payload_of(EndpointEvent::MdnsRecovered, MDNS_RECOVERED).is_empty());
}

/// mDNS on the interfaces with these addresses.
fn selecting(addresses: &[&str]) -> Vec<u8> {
    Fields::default().defaults(6).texts(addresses).bytes()
}

#[test]
fn mdns_says_nothing_while_the_selected_address_is_missing() {
    let open = |selected| {
        Config::default()
            .with(ADDRESS, "10.0.0.1/24")
            .with(LISTEN, listen(0))
            .with(MDNS, selecting(&[selected]))
            .open()
            .expect("open")
    };
    let spoken = |node: &Node| {
        let events = node.drain(4096);
        let failures = events
            .into_iter()
            .filter(|event| event.kind == MDNS_FAILED.0);
        let failures: Vec<_> = failures.map(|event| event.payload).collect();
        node.call(SHUTDOWN_MDNS, &[], 0).expect("shut down");
        let mdns_packets = core::iter::from_fn(|| {
            let packet = node.call(TAKE_PACKET, &[], MTU).expect("take");
            (!packet.is_empty()).then_some(packet)
        })
        .filter(|packet| packet[9] == 17)
        .count();
        (failures, mdns_packets)
    };
    let (failures, packets) = spoken(&open("10.0.0.1"));
    assert!(failures.is_empty() && packets == 2, "a query and a goodbye");

    let (failures, packets) = spoken(&open("10.0.0.2"));
    assert_eq!(packets, 0);
    let [failure] = &failures[..] else {
        panic!("{failures:?}");
    };
    let mut fields = Reader::new(failure);
    assert!(fields.str().expect("message").contains("10.0.0.2"));
    assert_eq!((fields.u32(), fields.str()), (Ok(8), Ok("10.0.0.2")));
}

/// Whether a goodbye can leave is up to this machine's network.
#[test]
fn an_endpoint_with_sockets_takes_mdns_and_outlives_its_shutdown() {
    let quiet = Fields::default().defaults(2).flag(false).defaults(8);
    let node = Config::default()
        .with(LISTEN, LOOPBACK)
        .with(MDNS, [0; 7])
        .with(PEERS, quiet.bytes())
        .open()
        .expect("open");
    assert!(node.discovery_now().is_some());
    if let Some(error) = node.end_mdns() {
        let mut fields = Reader::new(&error);
        assert_eq!(fields.u32(), Ok(7), "an I/O error: {error:?}");
        assert_eq!(fields.u32(), Ok(7), "from sending: {error:?}");
    }
    assert!(node.discovery_now().is_some(), "the book stays");

    let plain = Config::default().with(LISTEN, LOOPBACK).open();
    let plain = plain.expect("open");
    assert_eq!(plain.discovery_now(), None);
    assert!(plain.known_peers().is_empty());
    plain.call(SHUTDOWN_MDNS, &[], 0).expect("nothing to do");
}

/// The first poll fills the link's only packet and mDNS's only datagram.
#[test]
fn a_goodbye_that_cannot_be_sent_is_refused_and_reported_but_ends_mdns() {
    let words = |values: [u32; 2]| values.map(u32::to_le_bytes).concat();
    let one_datagram = [words([1500, 1500]), 1u32.to_le_bytes().to_vec()].concat();
    let node = Config::default()
        .with(ADDRESS, "10.0.0.1/24")
        .with(LINK, words([1500, 1]))
        .with(MDNS_BUFFERS, one_datagram)
        .with(LISTEN, listen(0))
        .with(MDNS, [0; 7])
        .open()
        .expect("open");
    let batch = read_out(4096, |out| host::poll_batch(node.handle, out)).expect("poll");
    let failed = |event: &Event| event.kind == MDNS_FAILED.0;
    assert!(!decode(&batch).iter().any(failed), "only backpressure");

    let error = node.end_mdns().expect("no room for the goodbye");
    assert_eq!(error, words([4, 1]), "congested, on interface 1");
    assert!(node.discovery_now().is_some(), "the book stays");
}

#[test]
fn discovery_settings_that_cannot_work_say_why() {
    let refused = |settings: &[(u16, Vec<u8>)], text: &str| {
        let mut config = Config::default().with(LISTEN, LOOPBACK);
        for (key, value) in settings {
            config = config.with(*key, value);
        }
        let (status, message) = config.open().map(|_node| ()).expect_err("refused");
        assert_eq!(status, i64::from(Status::InvalidArgument.code()));
        assert!(message.contains(text), "{message:?} has no {text:?}");
    };
    refused(&[(BEACON, beacon(0))], "beacon interval");
    let topic = Fields::default().text("").defaults(2).bytes();
    refused(&[(BEACON, topic)], "topic must be non-empty");
    refused(&[(BEACON, vec![0; 3]), (PEERS, eager_book(0))], "TTL");
    let packet = Fields::default().defaults(3).number(511).defaults(3);
    refused(&[(MDNS, packet.bytes())], "packet size");
    refused(&[(MDNS, selecting(&[]))], "at least one address");
    refused(&[(MDNS, selecting(&["eth0"]))], "not an IP address: eth0");
    refused(&[(MDNS, selecting(&["0.0.0.0"]))], "0.0.0.0");
    refused(&[(MDNS, selecting(&["fd00::1"]))], "enable_ipv6");
    let dials = Fields::default().defaults(8).number(1 << 32).defaults(2);
    refused(&[(PEERS, dials.bytes())], "0x0602: a number is too large");
    for (key, fields) in [(BEACON, 3), (PEERS, 11), (MDNS, 7)] {
        let whole = vec![0; fields];
        refused(&[(key, whole.clone()), (key, whole.clone())], "given twice");
        refused(&[(key, whole[1..].to_vec())], "malformed");
        refused(&[(key, [&whole[..], &[0]].concat())], "malformed");
    }
}

#[test]
fn an_mdns_failure_names_its_interface() {
    use minip2p::smoltcp::iface::{Config as InterfaceConfig, Interface};
    use minip2p::smoltcp::{time, wire};
    use minip2p::{MdnsIo, SmoltcpMdnsConfig, SmoltcpMdnsIo, SmoltcpStack};

    let mut link = crate::portable::Link::default();
    let config = InterfaceConfig::new(wire::HardwareAddress::Ip);
    let mut both = Interface::new(config, &mut link, time::Instant::ZERO);
    both.update_ip_addrs(|room| {
        for address in ["10.0.0.1/24", "fd00::1/64"] {
            room.push(address.parse().expect("an address"))
                .expect("room");
        }
    });
    let stack = SmoltcpStack::new(link, both);
    let io = SmoltcpMdnsIo::on_stack(stack, SmoltcpMdnsConfig::default()).expect("mDNS");
    let ids: Vec<_> = io.interfaces().iter().map(|found| found.id).collect();
    assert_eq!(ids.len(), 2, "one for each address family");

    for (interface, id) in ids.into_iter().zip([1u32, 2]) {
        let failures = [
            (MdnsError::NoInterfaceAddress { interface }, 2u32),
            (MdnsError::UnknownInterface { interface }, 3),
            (MdnsError::Congested { interface }, 4),
            (
                MdnsError::Oversized {
                    interface,
                    len: 9000,
                    capacity: 4096,
                },
                5,
            ),
            (
                MdnsError::io(
                    MdnsIoOperation::Bind,
                    IoErrorKind::AddrInUse,
                    Some(interface),
                    "port 5353",
                ),
                7,
            ),
        ];
        for (error, code) in failures {
            let mut expected = Encoder::default();
            expected.str(&error.to_string()).u32(code);
            match code {
                5 => expected.u32(id).u64(9000).u64(4096),
                7 => expected
                    .u32(4)
                    .str("address in use")
                    .bool(true)
                    .u32(id)
                    .str("port 5353"),
                _ => expected.u32(id),
            };
            let payload = payload_of(EndpointEvent::MdnsFailed { error }, MDNS_FAILED);
            assert_eq!(payload, expected.as_slice());
        }
    }
}
