//! The seam between mDNS and whatever carries its datagrams.

use alloc::string::String;
use core::net::{IpAddr, SocketAddr};

use minip2p_core::platform::{Deadline, IoErrorKind, Now};

use crate::{InterfaceId, InterfaceSnapshot, IpFamily, IpNet, MdnsAction};

/// The largest datagram mDNS will accept.
///
/// A claim bigger than this is not a claim this implementation will act on, so
/// reading further into it would be work done for nothing.
pub const MAX_DATAGRAM_BYTES: usize = 9_000;

/// What went wrong in an mDNS driver or its I/O.
#[derive(Clone, Debug, Eq, PartialEq, thiserror::Error)]
pub enum MdnsError {
    /// The current target cannot provide the required multicast socket options.
    #[error("mDNS sockets are unsupported on this target")]
    Unsupported,
    /// No usable address exists for an enumerated interface/family pair.
    #[error("mDNS interface {interface:?} has no usable address")]
    NoInterfaceAddress {
        /// Interface that could not be bound.
        interface: InterfaceId,
    },
    /// A send action referenced an interface that has disappeared.
    ///
    /// Not a fault: interfaces come and go, and a packet encoded for one that
    /// left is simply dropped.
    #[error("mDNS interface {interface:?} is no longer active")]
    UnknownInterface {
        /// Missing interface handle.
        interface: InterfaceId,
    },
    /// The carrier has no room for another datagram right now.
    ///
    /// Not a fault either: a stack that moves bytes only when it is driven
    /// fills up between polls, and what did not fit is still worth sending.
    /// The driver parks the action and comes back for it on its next turn
    /// rather than treating a full buffer as a failure.
    #[error("mDNS interface {interface:?} cannot take another datagram yet")]
    Congested {
        /// The interface whose buffer is full.
        interface: InterfaceId,
    },
    /// The carrier will never have room for a datagram this large.
    ///
    /// Not backpressure: a send buffer smaller than the datagram does not
    /// grow, so no amount of draining makes it fit. The driver drops the
    /// datagram rather than park it, and a host that sees this has sized its
    /// carrier below what its own claims need.
    #[error(
        "mDNS interface {interface:?} cannot carry {len} bytes; its send buffer holds {capacity}"
    )]
    Oversized {
        /// The interface whose send buffer is too small.
        interface: InterfaceId,
        /// How big the datagram was.
        len: usize,
        /// The largest datagram that buffer can ever hold.
        capacity: usize,
    },
    /// No interface in use holds an address that
    /// [`MdnsConfig::interfaces`](crate::MdnsConfig::interfaces) selects.
    ///
    /// Nothing is sent for it. The driver finds this out itself, on its first
    /// tick and on every interface refresh, and it ends when the address
    /// returns. If an interface has the address but could not be set up, that
    /// is reported too, as its own failure.
    #[error("no interface that mDNS can use has the selected address {address}")]
    SelectedAddressUnavailable {
        /// The address nothing holds.
        address: IpAddr,
    },
    /// The stable interface-id counter was exhausted.
    #[error("mDNS interface id space is exhausted")]
    InterfaceIdsExhausted,
    /// The underlying I/O failed.
    #[error("{operation} failed{}: {kind}: {detail}", OnInterface(*interface))]
    Io {
        /// Which operation failed.
        operation: MdnsIoOperation,
        /// What kind of failure the platform reported.
        kind: IoErrorKind,
        /// The interface the operation was for, or `None` for one that spans
        /// them all -- enumerating interfaces, driving the carrier.
        interface: Option<InterfaceId>,
        /// The platform's own description, for diagnostics.
        detail: String,
    },
}

impl MdnsError {
    /// Builds an [`MdnsError::Io`] from what the platform reported.
    pub fn io(
        operation: MdnsIoOperation,
        kind: IoErrorKind,
        interface: Option<InterfaceId>,
        detail: impl core::fmt::Display,
    ) -> Self {
        use alloc::string::ToString;

        Self::Io {
            operation,
            kind,
            interface,
            detail: detail.to_string(),
        }
    }

    /// The interface this is about, or `None` if it is about the carrier.
    pub(crate) fn interface(&self) -> Option<InterfaceId> {
        match self {
            Self::NoInterfaceAddress { interface }
            | Self::UnknownInterface { interface }
            | Self::Congested { interface }
            | Self::Oversized { interface, .. } => Some(*interface),
            Self::Io { interface, .. } => *interface,
            Self::Unsupported
            | Self::SelectedAddressUnavailable { .. }
            | Self::InterfaceIdsExhausted => None,
        }
    }

    /// Builds an [`MdnsError::Io`] from a `std::io::Error`, keeping its kind.
    #[cfg(feature = "std")]
    pub fn std_io(
        operation: MdnsIoOperation,
        interface: Option<InterfaceId>,
        error: &std::io::Error,
    ) -> Self {
        Self::io(operation, error.into(), interface, error)
    }
}

/// Which I/O operation an [`MdnsError::Io`] failed in.
///
/// Every operation the bundled carriers perform has one; a carrier of a
/// host's own picks the nearest.
#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
#[non_exhaustive]
pub enum MdnsIoOperation {
    /// Listing the host's network interfaces and their addresses.
    EnumerateInterfaces,
    /// Opening a socket.
    OpenSocket,
    /// Setting a socket option: address reuse, multicast interface, hop
    /// limit, non-blocking mode.
    ConfigureSocket,
    /// Binding a socket to the mDNS port.
    Bind,
    /// Joining the mDNS multicast group.
    JoinGroup,
    /// Registering a socket with the host's readiness poll.
    Register,
    /// Sending a datagram.
    Send,
    /// Receiving a datagram.
    Receive,
    /// Driving the carrier ([`MdnsIo::poll`]).
    Poll,
}

impl core::fmt::Display for MdnsIoOperation {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str(match self {
            Self::EnumerateInterfaces => "enumerating network interfaces",
            Self::OpenSocket => "opening an mDNS socket",
            Self::ConfigureSocket => "configuring an mDNS socket",
            Self::Bind => "binding the mDNS port",
            Self::JoinGroup => "joining the mDNS multicast group",
            Self::Register => "registering an mDNS socket for readiness",
            Self::Send => "sending an mDNS datagram",
            Self::Receive => "receiving an mDNS datagram",
            Self::Poll => "driving the mDNS carrier",
        })
    }
}

/// Names the interface in an [`MdnsError::Io`] message, when there is one.
struct OnInterface(Option<InterfaceId>);

impl core::fmt::Display for OnInterface {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        match self.0 {
            Some(interface) => write!(f, " on mDNS interface {interface:?}"),
            None => Ok(()),
        }
    }
}

/// One datagram a [`MdnsIo`] handed over, and where it came from.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct MdnsDatagram {
    /// The interface it arrived on.
    pub interface: InterfaceId,
    /// The sender, for unicast replies and for the on-link check.
    pub from: SocketAddr,
    /// How many leading bytes of the caller's buffer it filled.
    ///
    /// Never more: a stack that truncates on the way in reports what it wrote,
    /// which is all most of them can say. Truncation is still visible, because
    /// the buffer the driver passes is one byte longer than
    /// [`MAX_DATAGRAM_BYTES`] -- so a datagram that reaches the end of it was
    /// too big to act on either way.
    pub len: usize,
}

/// Multicast datagrams for [`MdnsDriver`](crate::MdnsDriver), from whatever
/// carries them.
///
/// mDNS needs three things a network stack has to answer for: which interfaces
/// exist and what addresses they hold, datagrams that arrived on the mDNS
/// group, and a way to send one back out of a chosen interface. Everything
/// else -- scheduling, validation, fairness, the on-link check -- is the
/// driver's, and is the same code on a hosted socket and an embedded stack.
///
/// # Interfaces
///
/// [`InterfaceId`] is this implementation's own handle, and the driver only
/// ever hands back one it was given. Ids must be stable while an interface
/// stays up and must never be reused for a different one: the agent tracks
/// per-interface state against them, and a reused id would attach one
/// interface's history to another.
///
/// The driver applies [`MdnsConfig::interfaces`](crate::MdnsConfig::interfaces)
/// itself: it never sends on an interface that isn't selected, and drops what
/// arrives there. An implementation can leave such interfaces out, as
/// `MdnsSockets` does to not even listen on them, but needn't.
///
/// # Receiving
///
/// [`receive`](Self::receive) never blocks. Returning `None` means nothing is
/// waiting right now, and the driver stops asking until its next tick, so an
/// implementation that has several sockets should rotate between them rather
/// than drain one first -- a busy interface would otherwise starve a quiet one
/// of a caller's budget.
///
/// Fill the buffer and report how much was written -- never more, whatever the
/// datagram's true size was. A datagram too big to fit is not an error and
/// needs no special report: the driver's buffer is one byte longer than
/// [`MAX_DATAGRAM_BYTES`], so filling it is itself the signal, and the driver
/// drops what it finds there. Do not silently cap a read at some smaller
/// length of your own, though -- that would hand over a truncated claim
/// wearing a plausible length.
///
/// # Sending
///
/// [`send`](Self::send) resolves an action's [`MdnsTarget`](crate::MdnsTarget)
/// to a destination, which is the one piece of addressing an implementation
/// owns: the mDNS group differs by family, and IPv6 needs the interface's
/// scope. An action naming an interface that has gone away is
/// [`MdnsError::UnknownInterface`], which the driver treats as a drop rather
/// than a failure. A send buffer with no room left for it is
/// [`MdnsError::Congested`], which the driver treats as "not yet": the action
/// is parked and retried on the next turn, once the carrier has had a chance
/// to drain. Report that rather than a general failure whenever the datagram
/// would fit at a calmer moment -- and [`MdnsError::Oversized`] when it never
/// would, because a send buffer smaller than the datagram does not grow, and
/// calling that congestion would park an impossible send and retry it forever.
/// The driver drops an oversized datagram rather than parks it, and mDNS
/// carries on without it.
///
/// # Failing
///
/// Any other error is a hard failure, which the driver reports as
/// [`MdnsEvent::Failed`](crate::MdnsEvent::Failed) and retries, first after
/// [`MDNS_FAILURE_RETRY`](crate::MDNS_FAILURE_RETRY) and then less and less
/// often. Name the interface in [`MdnsError::Io`] for anything done on one:
/// that keeps the failure to that interface, while a `send`, `receive` or
/// `poll` error that names none stops mDNS on all of them until the retry.
///
/// After a `receive` error the driver asks again, for the other interfaces'
/// datagrams, so move the rotation on before returning one. A `refresh` that
/// cannot set one interface up should carry on with the rest, leave that one
/// out of [`interfaces`](Self::interfaces), and list it in
/// [`setup_errors`](Self::setup_errors); its error is for when the interfaces
/// could not be read at all, and leaves the known ones running.
pub trait MdnsIo {
    /// The interfaces mDNS is currently running on.
    fn interfaces(&self) -> &[InterfaceSnapshot];

    /// Re-enumerates interfaces, returning whether anything changed.
    ///
    /// Ids and their sockets survive for interfaces that are still there with
    /// the same addresses; the driver re-arms the agent when this says the
    /// snapshot moved.
    fn refresh(&mut self) -> Result<bool, MdnsError>;

    /// Why each interface missing from [`interfaces`](Self::interfaces) could
    /// not be set up, as of the last [`refresh`](Self::refresh) or, before the
    /// first, of construction.
    ///
    /// The driver reports each as a failure, until a refresh no longer lists
    /// it. Retrying is the refresh's business. The default is none.
    fn setup_errors(&self) -> &[MdnsError] {
        &[]
    }

    /// Takes one waiting datagram into `buffer`, or `None` if none is waiting.
    fn receive(&mut self, buffer: &mut [u8]) -> Result<Option<MdnsDatagram>, MdnsError>;

    /// Sends one encoded datagram out of the interface the action names.
    fn send(&mut self, action: &MdnsAction) -> Result<(), MdnsError>;

    /// Moves whatever is waiting, in either direction.
    ///
    /// An operating system does this on its own, so the default does nothing.
    /// A stack running in this process does not: nothing arrives or leaves
    /// except when it is driven, and it needs to be told the time to do it.
    /// The driver calls this before reading and again after writing, so
    /// neither direction waits a whole tick.
    fn poll(&mut self, now_ms: u64) -> Result<(), MdnsError> {
        let _ = now_ms;
        Ok(())
    }

    /// When this next needs [`poll`](Self::poll), as an absolute deadline on
    /// the host's monotonic timeline -- the same one `now` and every `poll`
    /// reading come from.
    ///
    /// A stack of its own has timers -- retransmits, group memberships to
    /// renew -- that no amount of mDNS quiet makes unnecessary, and a
    /// datagram it already holds in a socket is owed a tick now (a deadline
    /// of `now`). A carrier whose timers count relative delays converts them
    /// itself, with [`Now::deadline_after`], which saturates. `None`, the
    /// default, means the carrier needs nothing on a timer, which is the
    /// truth for a socket the operating system services: its readiness is the
    /// host's poll's business.
    ///
    /// What no carrier deadline can cover is input still in a device the
    /// stack has not polled. A host driving an in-process stack wakes on
    /// device ingress as well as on these deadlines.
    fn next_deadline(&self, now: Now) -> Option<Deadline> {
        let _ = now;
        None
    }
}

/// A boxed carrier is a carrier, so a host can hold one behind
/// `Box<dyn MdnsIo>` without naming its type.
///
/// Every method forwards, those with defaults included: inheriting a
/// do-nothing `poll` or `next_deadline` would leave an embedded stack undriven
/// while it looked like any other carrier.
impl<I: MdnsIo + ?Sized> MdnsIo for alloc::boxed::Box<I> {
    fn interfaces(&self) -> &[InterfaceSnapshot] {
        (**self).interfaces()
    }

    fn refresh(&mut self) -> Result<bool, MdnsError> {
        (**self).refresh()
    }

    fn setup_errors(&self) -> &[MdnsError] {
        (**self).setup_errors()
    }

    fn receive(&mut self, buffer: &mut [u8]) -> Result<Option<MdnsDatagram>, MdnsError> {
        (**self).receive(buffer)
    }

    fn send(&mut self, action: &MdnsAction) -> Result<(), MdnsError> {
        (**self).send(action)
    }

    fn poll(&mut self, now_ms: u64) -> Result<(), MdnsError> {
        (**self).poll(now_ms)
    }

    fn next_deadline(&self, now: Now) -> Option<Deadline> {
        (**self).next_deadline(now)
    }
}

/// Whether `source` is on one of the networks this interface holds.
///
/// mDNS is a link-local protocol, so a datagram from off-link is not a peer on
/// this link -- it is something that reached the group from elsewhere, and
/// acting on it would let a remote host inject addresses into a local peer
/// book. Checked here rather than in an implementation, so every one of them
/// gets it.
///
/// An IPv6 link-local source is on some link by definition, whether or not the
/// snapshot lists the interface's own link-local address. Its scope says which
/// one, so it must name this interface; a stack without scopes leaves it zero.
pub(crate) fn source_is_on_link(snapshot: &InterfaceSnapshot, source: SocketAddr) -> bool {
    if let SocketAddr::V6(source) = source
        && source.ip().is_unicast_link_local()
    {
        return snapshot.family == IpFamily::V6 && [0, snapshot.index].contains(&source.scope_id());
    }
    snapshot
        .addrs
        .iter()
        .any(|network| same_subnet(*network, source.ip()))
}

fn same_subnet(network: IpNet, source: IpAddr) -> bool {
    let prefix_len = network.prefix_len();
    match (network.ip(), source) {
        (IpAddr::V4(network_ip), IpAddr::V4(source_ip)) => {
            let mask = prefix_mask_u32(prefix_len);
            u32::from(source_ip) & mask == u32::from(network_ip) & mask
        }
        (IpAddr::V6(network_ip), IpAddr::V6(source_ip)) => {
            let mask = prefix_mask_u128(prefix_len);
            u128::from(source_ip) & mask == u128::from(network_ip) & mask
        }
        _ => false,
    }
}

fn prefix_mask_u32(prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        u32::MAX << (32 - prefix)
    }
}

fn prefix_mask_u128(prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        u128::MAX << (128 - prefix)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::vec;
    use alloc::vec::Vec;
    use core::net::{Ipv4Addr, Ipv6Addr, SocketAddrV6};

    fn net(ip: IpAddr, prefix: u8) -> IpNet {
        IpNet::new(ip, prefix).expect("a valid prefix")
    }

    fn snapshot(family: IpFamily, addrs: Vec<IpNet>) -> InterfaceSnapshot {
        InterfaceSnapshot {
            id: InterfaceId::new(1),
            index: 1,
            family,
            addrs,
        }
    }

    /// A carrier that records its `poll` calls and reports a fixed timer,
    /// so a test can tell forwarding from the trait defaults.
    #[derive(Default)]
    struct TimedCarrier {
        polled_at: Vec<u64>,
    }

    impl MdnsIo for TimedCarrier {
        fn interfaces(&self) -> &[InterfaceSnapshot] {
            &[]
        }
        fn refresh(&mut self) -> Result<bool, MdnsError> {
            Ok(false)
        }
        fn setup_errors(&self) -> &[MdnsError] {
            &[MdnsError::InterfaceIdsExhausted]
        }
        fn receive(&mut self, _: &mut [u8]) -> Result<Option<MdnsDatagram>, MdnsError> {
            Ok(None)
        }
        fn send(&mut self, _: &MdnsAction) -> Result<(), MdnsError> {
            Ok(())
        }
        fn poll(&mut self, now_ms: u64) -> Result<(), MdnsError> {
            self.polled_at.push(now_ms);
            Ok(())
        }
        fn next_deadline(&self, now: Now) -> Option<Deadline> {
            Some(now.deadline_after(7))
        }
    }

    #[test]
    fn a_boxed_carrier_forwards_what_has_a_default() {
        let mut boxed: alloc::boxed::Box<dyn MdnsIo> =
            alloc::boxed::Box::new(TimedCarrier::default());
        boxed.poll(42).expect("poll");
        assert_eq!(
            boxed.next_deadline(Now::from_millis(10)),
            Some(Deadline::from_millis(17))
        );
        assert_eq!(boxed.setup_errors().len(), 1);

        let mut boxed = alloc::boxed::Box::new(TimedCarrier::default());
        MdnsIo::poll(&mut boxed, 5).expect("poll");
        assert_eq!(boxed.polled_at, vec![5]);
    }

    #[test]
    fn an_io_error_names_its_operation_and_interface() {
        use alloc::string::ToString;

        let error = MdnsError::io(
            MdnsIoOperation::Send,
            IoErrorKind::NetworkUnreachable,
            Some(InterfaceId::new(3)),
            "no route",
        );
        assert_eq!(
            error.to_string(),
            "sending an mDNS datagram failed on mDNS interface InterfaceId(3): \
             network unreachable: no route"
        );
        let error = MdnsError::io(
            MdnsIoOperation::EnumerateInterfaces,
            IoErrorKind::Other,
            None,
            "nope",
        );
        assert_eq!(
            error.to_string(),
            "enumerating network interfaces failed: other error: nope"
        );
    }

    #[test]
    fn on_link_check_uses_checked_prefix() {
        let snapshot = snapshot(
            IpFamily::V4,
            vec![net(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 24)],
        );
        assert!(source_is_on_link(
            &snapshot,
            (Ipv4Addr::new(192, 168, 1, 99), 5353).into()
        ));
        assert!(
            !source_is_on_link(&snapshot, (Ipv4Addr::new(192, 168, 2, 1), 5353).into()),
            "a host outside the prefix is not on this link"
        );
    }

    #[test]
    fn a_source_from_another_family_is_never_on_link() {
        let snapshot = snapshot(
            IpFamily::V4,
            vec![net(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 2)), 24)],
        );
        assert!(!source_is_on_link(
            &snapshot,
            (Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1), 5353).into()
        ));
    }

    #[test]
    fn a_zero_prefix_is_the_whole_family() {
        let snapshot = snapshot(IpFamily::V6, vec![net(IpAddr::V6(Ipv6Addr::LOCALHOST), 0)]);
        assert!(source_is_on_link(
            &snapshot,
            (Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 1), 5353).into()
        ));
    }

    #[test]
    fn a_link_local_source_is_on_link_unless_its_scope_names_another_interface() {
        let global = Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 2);
        let snapshot = snapshot(IpFamily::V6, vec![net(global.into(), 64)]);
        let link_local = Ipv6Addr::new(0xfe80, 0, 0, 0, 0, 0, 0, 1);
        let on_link = |scope_id| {
            let source = SocketAddrV6::new(link_local, 5353, 0, scope_id);
            source_is_on_link(&snapshot, source.into())
        };
        assert!(on_link(snapshot.index), "this interface's scope");
        assert!(!on_link(snapshot.index + 1), "another interface's scope");
        assert!(on_link(0), "a stack without scopes");
    }
}
