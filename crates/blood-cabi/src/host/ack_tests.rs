//! Which side acknowledges a stream whose protocol turns manual while the
//! endpoint still holds its `StreamReady` back, after a drive that failed.

use std::cell::Cell;
use std::rc::Rc;

use minip2p::smoltcp::iface::{Config, Interface};
use minip2p::smoltcp::time::Instant;
use minip2p::smoltcp::wire::HardwareAddress;
use minip2p::{
    Bytes, Keypair, ManualClock, MdnsConfig, Portable, PortableEndpointBuilder, SmoltcpMdnsConfig,
    SmoltcpMdnsIo, SmoltcpStack, Transport,
};
use minip2p_core::platform::{Now, StdEntropy};
use minip2p_test_support::InMemoryTransport;
use minip2p_transport::TransportEvent;

use super::*;
use crate::portable::Link;

const AUTO: &str = "/auto/1";

/// A link whose polls fail once `polls_left` runs out.
struct Failing {
    link: InMemoryTransport,
    polls_left: Rc<Cell<Option<u32>>>,
}

impl Transport for Failing {
    fn dial(&mut self, address: &PeerAddr) -> Result<ConnectionId, TransportError> {
        self.link.dial(address)
    }

    fn listen(&mut self, address: &Multiaddr) -> Result<Multiaddr, TransportError> {
        self.link.listen(address)
    }

    fn open_stream(&mut self, conn: ConnectionId) -> Result<StreamId, TransportError> {
        self.link.open_stream(conn)
    }

    fn send_stream(
        &mut self,
        conn: ConnectionId,
        stream: StreamId,
        data: Bytes,
    ) -> Result<(), TransportError> {
        self.link.send_stream(conn, stream, data)
    }

    fn close_stream_write(
        &mut self,
        conn: ConnectionId,
        stream: StreamId,
    ) -> Result<(), TransportError> {
        self.link.close_stream_write(conn, stream)
    }

    fn reset_stream(&mut self, conn: ConnectionId, stream: StreamId) -> Result<(), TransportError> {
        self.link.reset_stream(conn, stream)
    }

    fn ack_stream(
        &mut self,
        conn: ConnectionId,
        stream: StreamId,
        bytes: usize,
    ) -> Result<(), TransportError> {
        self.link.ack_stream(conn, stream, bytes)
    }

    fn close(&mut self, conn: ConnectionId) -> Result<(), TransportError> {
        self.link.close(conn)
    }

    fn poll(&mut self, now: Now) -> Result<Vec<TransportEvent>, TransportError> {
        if let Some(left) = self.polls_left.get() {
            let left = left
                .checked_sub(1)
                .ok_or_else(|| TransportError::PollError {
                    reason: "staged".to_owned(),
                })?;
            self.polls_left.set(Some(left));
        }
        self.link.poll(now)
    }
}

type Platform = Portable<Failing, StdEntropy, ManualClock>;

impl HostPlatform for Platform {
    type Extra = ();

    fn descriptor(_endpoint: &Endpoint<Self>) -> Result<i32, Status> {
        Err(Status::Refused)
    }

    fn timeout(_host: &mut Host<Self>) -> Option<Duration> {
        None
    }

    fn call(
        _host: &mut Host<Self>,
        _op: u32,
        _input: &mut Reader<'_>,
        _out: &mut Out,
    ) -> Result<(), Failure> {
        Err(Status::Refused.into())
    }
}

/// An mDNS carrier with nobody on its link. With one, every drive polls the
/// transport a second time.
fn carrier() -> SmoltcpMdnsIo<Link> {
    let mut link = Link::default();
    let interface = Interface::new(Config::new(HardwareAddress::Ip), &mut link, Instant::ZERO);
    let stack = SmoltcpStack::new(link, interface);
    SmoltcpMdnsIo::on_stack(stack, SmoltcpMdnsConfig::default()).expect("carrier")
}

struct Pair {
    client: Endpoint<Platform>,
    host: Host<Platform>,
    polls_left: Rc<Cell<Option<u32>>>,
}

impl Pair {
    fn connect() -> Self {
        let [ours, theirs] =
            [1, 2].map(|seed| Keypair::from(Ed25519Keypair::from_secret_key_bytes([seed; 32])));
        let (near, far) = InMemoryTransport::pair(ours.peer_id(), theirs.peer_id());
        let polls_left = Rc::default();
        let near = Failing {
            link: near,
            polls_left: Rc::default(),
        };
        let far = Failing {
            link: far,
            polls_left: Rc::clone(&polls_left),
        };
        let builder = |key| PortableEndpointBuilder::new(key, StdEntropy, ManualClock::default());
        let client = builder(&ours).protocol(AUTO).build(near).expect("client");
        let server = builder(&theirs)
            .protocol(AUTO)
            .mdns(carrier(), MdnsConfig::default())
            .build(far)
            .expect("server");
        let mut host = Host::new(server, (), String::new(), AUTO.to_owned());
        host.auto_ack.insert(AUTO.to_owned());
        let mut pair = Self {
            client,
            host,
            polls_left,
        };
        pair.settle();
        pair
    }

    /// Drives both sides until nothing moves, the host without a failure.
    fn settle(&mut self) {
        self.polls_left.set(None);
        for _ in 0..10 {
            self.client.poll().expect("client poll");
            self.host.pull().expect("host poll");
        }
    }

    /// Likewise, but each drive of the host fails halfway, at its second
    /// transport poll, and keeps what the first one brought.
    fn settle_failing(&mut self) {
        for _ in 0..10 {
            self.client.poll().expect("client poll");
            self.polls_left.set(Some(1));
            assert_eq!(self.host.pull(), Err(Status::DriveFailed));
        }
    }

    fn open_stream(&mut self) -> StreamKey {
        let peer = *self.host.endpoint.peer_id();
        self.client.open_stream(&peer, AUTO).expect("open")
    }

    fn send(&mut self, stream: StreamKey) {
        let sent = self.client.try_send_slice(stream, b"hello");
        assert_eq!(sent.expect("send"), 5);
    }

    /// What the records queued since the last call leave the caller to
    /// acknowledge.
    fn debts(&mut self) -> Vec<(StreamKey, usize)> {
        let records = core::mem::take(&mut self.host.queue);
        records.iter().filter_map(Record::unwritten_data).collect()
    }
}

#[test]
fn a_stream_held_back_by_a_failed_drive_stays_automatic() {
    let mut pair = Pair::connect();
    let held = pair.open_stream();
    pair.settle_failing();
    pair.send(held);
    pair.settle_failing();
    let reported = |pair: &Pair| {
        let mut records = pair.host.queue.iter();
        records.any(|record| record.is_of_stream(held))
    };
    assert!(!reported(&pair), "held back");

    pair.host.add_protocol(AUTO, false).expect("turn manual");
    pair.settle();
    assert!(reported(&pair));
    assert_eq!(pair.debts(), [], "the endpoint acknowledged it");

    let later = pair.open_stream();
    pair.settle();
    pair.send(held);
    pair.send(later);
    pair.settle();
    assert_eq!(pair.debts(), [(later, 5)], "only new streams are manual");

    pair.client.abandon_stream(held).expect("abandon");
    pair.settle();
    assert_eq!(pair.host.auto_ack_streams, BTreeSet::new());
}

#[test]
fn a_connection_that_ends_takes_its_held_back_streams_with_it() {
    let mut pair = Pair::connect();
    let held = pair.open_stream();
    pair.settle_failing();
    pair.host.add_protocol(AUTO, false).expect("turn manual");
    assert_eq!(pair.host.auto_ack_streams, BTreeSet::from([held]));

    let peer = *pair.host.endpoint.peer_id();
    pair.client.disconnect(&peer).expect("disconnect");
    pair.settle();
    let mut records = pair.host.queue.iter();
    assert!(records.any(|record| record.closed_connection().is_some()));
    assert_eq!(pair.host.auto_ack_streams, BTreeSet::new());
}
