//! Endpoints without sockets: TCP over a smoltcp stack whose IP packets and
//! clock the caller moves. Keys and operations `0x07xx`.
//!
//! Such an endpoint shares single-threaded state with its stack, so it can't
//! go into the handle table's locks. It lives in its thread's own table, and
//! a call from any other thread is [`Status::WrongThread`].

use std::cell::RefCell;
use std::collections::{BTreeMap, VecDeque};
use std::time::Duration;

use minip2p::smoltcp::iface::{Config, Interface};
use minip2p::smoltcp::phy::{Device, DeviceCapabilities, Medium, RxToken, TxToken};
use minip2p::smoltcp::time::Instant;
use minip2p::smoltcp::wire::{HardwareAddress, IpAddress, IpCidr};
use minip2p::{
    Clock, Ed25519Keypair, Endpoint, EntropySource, Keypair, ManualClock, Multiaddr, Now, PeerAddr,
    PortableBuildError, PortableEndpointBuilder, SharedEntropy, SmoltcpConfig, SmoltcpMdnsConfig,
    SmoltcpStack, SmoltcpTransport, TcpConfig,
};
use minip2p_core::platform::StdEntropy;

use crate::host::{self, Host, HostPlatform, Status};
use crate::lane::{self, Failure, Lane, Out, Settings};
use crate::wire::Reader;

/// This endpoint's address and prefix, such as `10.0.0.1/24`, as raw UTF-8;
/// repeat the key for a second. smoltcp panics on one that isn't unicast, so
/// that is refused. Its presence makes the endpoint
/// portable, so it comes before the other keys here.
pub(crate) const ADDRESS: u16 = 0x0701;
/// `mtu: u32, packets: u32`: the longest IP packet, and how many may wait in
/// each direction.
pub(crate) const LINK: u16 = 0x0702;
/// `rx_buffer: u32, tx_buffer: u32, backlog: u32, max_sockets: u32,
/// connect_timeout_ms: optional u64, first_port: u16, last_port: u16`: a
/// [`SmoltcpConfig`].
pub(crate) const SOCKETS: u16 = 0x0703;
/// `rx_payload_bytes: u32, tx_payload_bytes: u32, packet_slots: u32`: the
/// buffers of a [`SmoltcpMdnsConfig`], for [`crate::discovery::MDNS`].
pub(crate) const MDNS_BUFFERS: u16 = 0x0704;

/// `monotonic_ms: u64`, then the `unix_seconds: u64` if they are known: sets
/// the clock, which never runs by itself.
pub(crate) const SET_CLOCK: u32 = 0x0701;
/// Hands over one received IP packet, the whole input. [`Status::Refused`]
/// means that the queue is full: poll first.
pub(crate) const PUT_PACKET: u32 = 0x0702;
/// Returns the next IP packet to deliver, or nothing. Room for the MTU is
/// always enough.
pub(crate) const TAKE_PACKET: u32 = 0x0703;
/// A `/tcp` listen address, as raw UTF-8: listens on it too, and returns it
/// as [`LISTEN_ADDRS`](crate::transport::LISTEN_ADDRS) does, unframed.
/// Needs room for [`MAX_ADDRESS`] bytes.
pub(crate) const LISTEN_ON: u32 = 0x0704;

/// The MTU unless [`LINK`] says otherwise.
pub(crate) const MTU: usize = 1500;
/// Most packets waiting in one direction, likewise.
const PACKETS: usize = 256;
/// The shortest MTU each IP version allows, and the longest packet of both.
const MIN_MTU_V4: usize = 576;
const MIN_MTU_V6: usize = 1280;
const MAX_MTU: usize = 65_535;
/// Largest socket buffer smoltcp takes; it panics above.
const MAX_SOCKET_BUFFER: usize = 1 << 30;
pub(crate) const MAX_ADDRESS: usize = 512;

pub(crate) type PortablePlatform =
    minip2p::Portable<SmoltcpTransport<Link, StdEntropy>, SharedEntropy<StdEntropy>, ManualClock>;

/// The packets on their way in and out of the stack. None is dropped for want
/// of room: a full queue holds up whoever fills it.
#[derive(Debug)]
pub(crate) struct Link {
    mtu: usize,
    limit: usize,
    received: VecDeque<Vec<u8>>,
    sent: VecDeque<Vec<u8>>,
    /// The stack wanted to send since the last poll and had no room, which
    /// none of its own deadlines tells.
    starved: bool,
}

impl Default for Link {
    fn default() -> Self {
        Self {
            mtu: MTU,
            limit: PACKETS,
            received: VecDeque::new(),
            sent: VecDeque::new(),
            starved: false,
        }
    }
}

impl Link {
    fn has_room(&self) -> bool {
        self.sent.len() < self.limit
    }

    fn sender(&mut self) -> Sender<'_> {
        Sender {
            queue: &mut self.sent,
            mtu: self.mtu,
        }
    }

    /// Whether a poll would get further now.
    fn is_runnable(&self) -> bool {
        self.has_room() && (self.starved || !self.received.is_empty())
    }
}

pub(crate) struct Received(Vec<u8>);

impl RxToken for Received {
    fn consume<R, F: FnOnce(&[u8]) -> R>(self, read: F) -> R {
        read(&self.0)
    }
}

/// Queues one packet. TCP keeps to the MTU; a longer datagram is lost, as on
/// a real link, since the stack has no way to be told.
pub(crate) struct Sender<'a> {
    queue: &'a mut VecDeque<Vec<u8>>,
    mtu: usize,
}

impl TxToken for Sender<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut packet = vec![0; len];
        let result = write(&mut packet);
        if len <= self.mtu {
            self.queue.push_back(packet);
        }
        result
    }
}

impl Device for Link {
    type RxToken<'a> = Received;
    type TxToken<'a> = Sender<'a>;

    /// A received packet may need an answer, so it waits for room to send.
    fn receive(&mut self, now: Instant) -> Option<(Received, Sender<'_>)> {
        if self.received.is_empty() {
            return None;
        }
        self.transmit(now)?;
        let packet = self.received.pop_front()?;
        Some((Received(packet), self.sender()))
    }

    fn transmit(&mut self, _now: Instant) -> Option<Sender<'_>> {
        if !self.has_room() {
            self.starved = true;
            return None;
        }
        Some(self.sender())
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = self.mtu;
        capabilities
    }
}

#[derive(Default)]
pub(crate) struct Portable {
    pub(crate) addresses: Vec<IpCidr>,
    link: Link,
    sockets: SmoltcpConfig,
    mdns_buffers: Option<SmoltcpMdnsConfig>,
}

/// A `u32` that sizes something, which 0 can't.
fn size(value: &mut Reader<'_>) -> Result<usize, Failure> {
    match usize::try_from(value.u32()?) {
        Ok(0) | Err(_) => Err(Failure::invalid("a size or count must be at least 1")),
        Ok(size) => Ok(size),
    }
}

fn read_sockets(value: &mut Reader<'_>) -> Result<SmoltcpConfig, Failure> {
    let config = SmoltcpConfig {
        rx_buffer: size(value)?,
        tx_buffer: size(value)?,
        backlog: size(value)?,
        max_sockets: size(value)?,
        connect_timeout_ms: value.bool()?.then(|| value.u64()).transpose()?,
        ephemeral_ports: value.u16()?..=value.u16()?,
    };
    if config.rx_buffer.max(config.tx_buffer) > MAX_SOCKET_BUFFER {
        return Err(Failure::invalid("a socket buffer is over 1 GiB"));
    }
    if config.ephemeral_ports.is_empty() || config.ephemeral_ports.contains(&0) {
        return Err(Failure::invalid("the ports to dial from are not a range"));
    }
    Ok(config)
}

impl Lane for Portable {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        if key != ADDRESS && self.addresses.is_empty() {
            return Err(Failure::invalid(
                "only for a portable endpoint: its address comes first",
            ));
        }
        match key {
            ADDRESS => {
                let text = core::str::from_utf8(value.rest()).map_err(Failure::invalid)?;
                let address: IpCidr = text
                    .parse()
                    .map_err(|()| Failure::invalid("not an IP address with a prefix length"))?;
                if !address.address().is_unicast() {
                    return Err(Failure::invalid("not a unicast address"));
                }
                self.addresses.push(address);
            }
            LINK => {
                self.link.mtu = size(value)?;
                self.link.limit = size(value)?;
            }
            SOCKETS => self.sockets = read_sockets(value)?,
            MDNS_BUFFERS => {
                self.mdns_buffers = Some(SmoltcpMdnsConfig {
                    rx_payload_bytes: size(value)?,
                    tx_payload_bytes: size(value)?,
                    packet_slots: size(value)?,
                    ..SmoltcpMdnsConfig::default()
                });
            }
            _ => return Err(Failure::invalid("unknown setting")),
        }
        Ok(())
    }
}

impl Portable {
    pub(crate) fn call_portable(
        host: &mut Host<PortablePlatform>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure> {
        match op {
            SET_CLOCK => {
                let mut now = Now::from_millis(input.u64()?);
                if !input.is_empty() {
                    now = now.with_unix_seconds(input.u64()?);
                }
                input.end()?;
                if now.monotonic_ms > Now::MAX_MONOTONIC_MS {
                    return Err(Failure::invalid("the clock ends before that"));
                }
                let clock = host.endpoint.clock_mut();
                if now.monotonic_ms < clock.now().monotonic_ms {
                    return Err(Failure::invalid("the clock can't go back"));
                }
                clock.set(now);
            }
            PUT_PACKET => {
                let packet = input.rest();
                let link = &mut host.extra.borrow_mut().device;
                if packet.is_empty() || packet.len() > link.mtu {
                    return Err(Failure::invalid("not between 1 byte and the MTU"));
                }
                if link.received.len() >= link.limit {
                    return Err(Failure::refused("the packet queue is full"));
                }
                link.received.push_back(packet.to_vec());
            }
            TAKE_PACKET => {
                input.end()?;
                let sent = &mut host.extra.borrow_mut().device.sent;
                out.reserve(sent.front().map_or(0, Vec::len))?;
                if let Some(packet) = sent.pop_front() {
                    out.fields.raw(&packet);
                }
            }
            LISTEN_ON => {
                let text = core::str::from_utf8(input.rest()).map_err(Failure::invalid)?;
                let address: Multiaddr = text.parse().map_err(Failure::invalid)?;
                out.reserve(MAX_ADDRESS)?;
                let own = *host.endpoint.peer_id();
                let bound = host.endpoint.listen_on(&address)?;
                let bound = PeerAddr::new(bound, own).map_err(Failure::refused)?;
                let bound = bound.to_string();
                out.fields.raw(bound.as_bytes());
                if host.address.is_empty() {
                    host.address = bound;
                }
            }
            _ => return Err(Failure::invalid(format!("unknown operation {op:#06x}"))),
        }
        Ok(())
    }
}

impl HostPlatform for PortablePlatform {
    type Extra = SmoltcpStack<Link>;

    /// There is no descriptor: only the caller brings input.
    fn descriptor(_endpoint: &Endpoint<Self>) -> Result<i32, Status> {
        Err(Status::Refused)
    }

    fn before_poll(host: &mut Host<Self>) {
        host.extra.borrow_mut().device.starved = false;
    }

    fn timeout(host: &mut Host<Self>) -> Option<Duration> {
        if host.extra.borrow().device.is_runnable() {
            return Some(Duration::ZERO);
        }
        let due = host
            .endpoint
            .next_deadline()
            .filter(|due| !due.is_never())?;
        let now = host.endpoint.clock_mut().now();
        Some(Duration::from_millis(due.millis_until(now)))
    }

    fn call(
        host: &mut Host<Self>,
        op: u32,
        input: &mut Reader<'_>,
        out: &mut Out,
    ) -> Result<(), Failure> {
        lane::call_portable(host, op, input, out)
    }
}

/// Builds a portable endpoint from its settings.
pub(crate) fn bind(mut settings: Settings) -> Result<Host<PortablePlatform>, Failure> {
    settings.check_portable()?;
    let identity = match settings.control.identity.take() {
        Some(identity) => Keypair::from(identity),
        None => Ed25519Keypair::generate().into(),
    };
    let portable = core::mem::take(&mut settings.portable);
    let mut link = portable.link;
    let has_v6 = |address: &IpCidr| matches!(address.address(), IpAddress::Ipv6(_));
    let min_mtu = if portable.addresses.iter().any(has_v6) {
        MIN_MTU_V6
    } else {
        MIN_MTU_V4
    };
    if !(min_mtu..=MAX_MTU).contains(&link.mtu) {
        return Err(Failure::invalid(format!(
            "the MTU must be between {min_mtu} and {MAX_MTU}"
        )));
    }
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = StdEntropy.next_u64().map_err(Failure::refused)?;
    let mut interface = Interface::new(config, &mut link, Instant::ZERO);
    let mut fits = true;
    interface.update_ip_addrs(|room| {
        for address in &portable.addresses {
            fits &= room.push(*address).is_ok();
        }
    });
    if !fits {
        return Err(Failure::invalid("too many addresses"));
    }
    let stack = SmoltcpStack::new(link, interface);
    let mut builder = settings
        .apply(PortableEndpointBuilder::new(
            &identity,
            StdEntropy,
            ManualClock::default(),
        ))?
        .smoltcp(stack.clone())
        .smoltcp_config(portable.sockets);
    match (settings.discovery.mdns.take(), portable.mdns_buffers) {
        (Some(config), buffers) => {
            let carrier = SmoltcpMdnsConfig {
                enable_ipv6: config.enable_ipv6,
                ..buffers.unwrap_or_default()
            };
            builder = builder.mdns_config(config).mdns_carrier_config(carrier);
        }
        (None, Some(_)) => return Err(Failure::invalid("mDNS has buffers but isn't on")),
        (None, None) => {}
    }
    if let Some(config) = settings.transport.tcp_config(TcpConfig::default())? {
        builder = builder.tcp_config(config);
    }
    if let Some(limits) = settings.nat.circuit_limits.take() {
        builder = builder.circuit_limits(limits);
    }
    for address in &settings.transport.listen {
        builder = builder.listen(address.to_string());
    }
    let endpoint = builder.build().map_err(|error| match error {
        PortableBuildError::Entropy(_) | PortableBuildError::Mdns(_) => Failure::refused(error),
        _ => Failure::invalid(error),
    })?;
    Host::configured(endpoint, stack, settings.control.protocols)
}

struct Local {
    /// Set while a call runs, and left set by one that panics.
    busy: bool,
    host: Host<PortablePlatform>,
}

/// This thread's portable endpoints. Their handles end with the thread.
#[derive(Default)]
struct Locals(BTreeMap<u64, Local>);

impl Drop for Locals {
    fn drop(&mut self) {
        for handle in self.0.keys() {
            host::forget(*handle);
        }
    }
}

thread_local! {
    static LOCALS: RefCell<Locals> = RefCell::default();
}

pub(crate) fn insert(handle: u64, host: Host<PortablePlatform>) {
    LOCALS.with_borrow_mut(|locals| locals.0.insert(handle, Local { busy: false, host }));
}

/// Runs `body` on a portable endpoint of this thread.
pub(crate) fn with_local<R>(
    handle: u64,
    body: impl FnOnce(&mut Host<PortablePlatform>) -> Result<R, Status>,
) -> Result<R, Status> {
    LOCALS.with_borrow_mut(|locals| {
        let local = locals.0.get_mut(&handle).ok_or(Status::WrongThread)?;
        if local.busy {
            return Err(Status::Panicked);
        }
        local.busy = true;
        let result = body(&mut local.host);
        local.busy = false;
        result
    })
}

/// Drops a portable endpoint of this thread.
pub(crate) fn remove(handle: u64) -> Result<(), Status> {
    let local = LOCALS.with_borrow_mut(|locals| locals.0.remove(&handle));
    local.map(drop).ok_or(Status::WrongThread)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_full_link_holds_packets_back_until_one_is_taken() {
        let mut link = Link::default();
        for _ in 0..PACKETS {
            let sender = link.transmit(Instant::ZERO).expect("room");
            sender.consume(1, |packet| packet.fill(1));
        }
        link.received.push_back(vec![2]);
        assert!(!link.is_runnable());
        assert!(link.receive(Instant::ZERO).is_none());
        assert_eq!(link.received.len(), 1, "kept for later");
        link.received.clear();
        link.sent.pop_front();
        assert!(link.is_runnable(), "it was refused room before");
    }

    #[test]
    fn a_packet_over_the_mtu_is_lost_on_the_way_out() {
        let mut link = Link::default();
        for (len, kept) in [(MTU + 1, 0), (MTU, 1)] {
            let sender = link.transmit(Instant::ZERO).expect("room");
            sender.consume(len, |packet| packet.fill(1));
            assert_eq!(link.sent.len(), kept);
        }
    }
}
