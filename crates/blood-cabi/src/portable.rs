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
use minip2p::smoltcp::wire::{HardwareAddress, IpCidr};
use minip2p::{
    Clock, Ed25519Keypair, Endpoint, EntropySource, Keypair, ManualClock, Now, PortableBuildError,
    PortableEndpointBuilder, SharedEntropy, SmoltcpStack, SmoltcpTransport,
};
use minip2p_core::platform::StdEntropy;

use crate::host::{self, Host, HostPlatform, Status};
use crate::lane::{self, Failure, Lane, Out, Settings};
use crate::wire::{Malformed, Reader};

/// This endpoint's address and prefix, such as `10.0.0.1/24`, as raw UTF-8;
/// repeat the key for more. Its presence makes the endpoint portable.
pub(crate) const ADDRESS: u16 = 0x0701;

/// `monotonic_ms: u64`: sets the clock, which never runs by itself.
pub(crate) const SET_CLOCK: u32 = 0x0701;
/// Hands over one received IP packet, the whole input. [`Status::Refused`]
/// means that the queue is full: poll first.
pub(crate) const PUT_PACKET: u32 = 0x0702;
/// Returns the next IP packet to deliver, or nothing. Needs room for
/// [`MTU`] bytes.
pub(crate) const TAKE_PACKET: u32 = 0x0703;

pub(crate) const MTU: usize = 1500;
/// Most packets waiting in one direction.
const MAX_PACKETS: usize = 256;

pub(crate) type PortablePlatform =
    minip2p::Portable<SmoltcpTransport<Link, StdEntropy>, SharedEntropy<StdEntropy>, ManualClock>;

/// The packets on their way in and out of the stack. None is dropped for want
/// of room: a full queue holds up whoever fills it.
#[derive(Debug, Default)]
pub(crate) struct Link {
    received: VecDeque<Vec<u8>>,
    sent: VecDeque<Vec<u8>>,
    /// The stack wanted to send since the last poll and had no room, which
    /// none of its own deadlines tells.
    starved: bool,
}

impl Link {
    fn has_room(&self) -> bool {
        self.sent.len() < MAX_PACKETS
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

pub(crate) struct Sender<'a>(&'a mut VecDeque<Vec<u8>>);

impl TxToken for Sender<'_> {
    fn consume<R, F: FnOnce(&mut [u8]) -> R>(self, len: usize, write: F) -> R {
        let mut packet = vec![0; len];
        let result = write(&mut packet);
        self.0.push_back(packet);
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
        Some((Received(packet), Sender(&mut self.sent)))
    }

    fn transmit(&mut self, _now: Instant) -> Option<Sender<'_>> {
        if !self.has_room() {
            self.starved = true;
            return None;
        }
        Some(Sender(&mut self.sent))
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut capabilities = DeviceCapabilities::default();
        capabilities.medium = Medium::Ip;
        capabilities.max_transmission_unit = MTU;
        capabilities
    }
}

#[derive(Default)]
pub(crate) struct Portable {
    pub(crate) addresses: Vec<IpCidr>,
}

impl Lane for Portable {
    fn set(&mut self, key: u16, value: &mut Reader<'_>) -> Result<(), Failure> {
        match key {
            ADDRESS => {
                let text = core::str::from_utf8(value.rest()).map_err(Failure::invalid)?;
                let address = text
                    .parse()
                    .map_err(|()| Failure::invalid("not an IP address with a prefix length"))?;
                self.addresses.push(address);
                Ok(())
            }
            _ => Err(Failure::invalid("unknown setting")),
        }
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
                let now = input.u64()?;
                input.end()?;
                let clock = host.endpoint.clock_mut();
                if now < clock.now().monotonic_ms {
                    return Err(Failure::invalid("the clock can't go back"));
                }
                clock.set(Now::from_millis(now));
            }
            PUT_PACKET => {
                let packet = input.rest();
                if packet.is_empty() || packet.len() > MTU {
                    return Err(Malformed.into());
                }
                let received = &mut host.extra.borrow_mut().device.received;
                if received.len() >= MAX_PACKETS {
                    return Err(Failure::refused("the packet queue is full"));
                }
                received.push_back(packet.to_vec());
            }
            TAKE_PACKET => {
                input.end()?;
                out.reserve(MTU)?;
                if let Some(packet) = host.extra.borrow_mut().device.sent.pop_front() {
                    out.fields.raw(&packet);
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
        let due = host.endpoint.next_deadline()?;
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
    let identity = match settings.control.identity.take() {
        Some(identity) => Keypair::from(identity),
        None => Ed25519Keypair::generate().into(),
    };
    let mut link = Link::default();
    let mut config = Config::new(HardwareAddress::Ip);
    config.random_seed = StdEntropy.next_u64().map_err(Failure::refused)?;
    let mut interface = Interface::new(config, &mut link, Instant::ZERO);
    let mut fits = true;
    interface.update_ip_addrs(|room| {
        for address in &settings.portable.addresses {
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
        .smoltcp(stack.clone());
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
        for _ in 0..MAX_PACKETS {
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
}
