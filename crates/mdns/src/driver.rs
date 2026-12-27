//! Runs the mDNS agent against an [`MdnsIo`].

use alloc::collections::VecDeque;
use alloc::vec;
use alloc::vec::Vec;

use minip2p_core::Multiaddr;
use minip2p_core::platform::{Deadline, Now};

use crate::dns::encode_query;
use crate::io::{MAX_DATAGRAM_BYTES, MdnsError, MdnsIo, source_is_on_link};
use crate::{InterfaceId, MdnsAction, MdnsAgent, MdnsConfig, MdnsEvent, MdnsTarget};

/// Datagrams read in one [`tick`](MdnsDriver::tick).
///
/// A cap rather than "until empty": a link that keeps talking would otherwise
/// hold a caller inside one tick for as long as it kept talking, and the
/// driver has other things to do -- timers, sends, the swarm above it.
pub(crate) const MAX_DATAGRAMS_PER_TICK: usize = 128;

/// Datagrams sent in one [`tick`](MdnsDriver::tick), for the same reason.
pub(crate) const MAX_ACTIONS_PER_TICK: usize = 128;

/// How long, in milliseconds, [`MdnsDriver`] first waits after a hard failure
/// before retrying.
///
/// Short enough that a transient fault -- an interface flapping, a socket
/// briefly refused -- is over before peers notice. Each retry that fails
/// doubles the wait, up to [`MdnsConfig::interface_refresh_ms`], so an
/// interface that stays down costs a host no more wake-ups than the interface
/// refresh already does.
pub const MDNS_FAILURE_RETRY: u64 = 100;

/// How long after a recovery startup probing resumes.
///
/// A link that only just came up may lose the query that showed it works, so
/// the next one is spaced rather than sent on its heels. It also keeps an
/// interface that fails and recovers every turn from querying as often.
const RECOVERY_PROBE_GAP_MS: u64 = 1_000;

/// How many times a shutdown drains the carrier for a goodbye that did not
/// fit.
///
/// A tick would park it and try again next turn, but a shutdown has no next
/// turn -- so it drains here instead, and gives up rather than hold a host
/// that wants to exit against a carrier that will not take anything.
const SHUTDOWN_DRAIN_ATTEMPTS: usize = 4;

/// Drives [`MdnsAgent`] against an [`MdnsIo`].
///
/// The agent decides what to say and when; this decides how much of that to
/// do in one turn, keeps the agent's view of the interfaces current, drops
/// what did not come from this link, and backs off when the I/O fails. None
/// of that is platform work, which is why it lives here rather than in the
/// host: a hosted socket adapter and an embedded stack get the same behaviour
/// by supplying the same three operations.
///
/// # Time
///
/// Caller-driven, like everything else here: each call is given the host's
/// current [`Now`] and none is taken from a clock this owns, so every deadline
/// this reports is on the host's own timeline and folds directly with the
/// host's other deadlines. There is no epoch here either: the first interface
/// refresh is armed one interval after the first tick, whatever reading that
/// tick carries. The last reading given is retained, so a shutdown that
/// arrives without one -- a drop -- still has a timeline to date its goodbye
/// on.
///
/// # Failure
///
/// A hard I/O failure does not end mDNS, and a failure on one interface does
/// not stop the others. Each is retried after [`MDNS_FAILURE_RETRY`], then at
/// doubling intervals up to [`MdnsConfig::interface_refresh_ms`]:
///
/// - **Sending on an interface.** Everything for that interface is dropped
///   until a retry, which sends a fresh query there. Once one goes out,
///   startup probing restarts there, so discovery resumes without waiting out a
///   steady query interval.
/// - **Receiving on an interface.** The others are still read. Probing
///   restarts once it reads cleanly.
/// - **Setting an interface up** ([`MdnsIo::setup_errors`]). The carrier tries
///   again on each interface refresh.
/// - **Finding a selected address**
///   ([`MdnsError::SelectedAddressUnavailable`]). Every interface refresh
///   looks again.
/// - **Refreshing the interfaces.** The ones already known keep running.
/// - **The carrier itself**: [`MdnsIo::poll`], or a send or receive error that
///   names no interface. Nothing can run without it, so ticks before the retry
///   do nothing and [`next_deadline`](Self::next_deadline) reports exactly the
///   retry time, whatever else is overdue.
///
/// [`MdnsEvent::Failed`] is reported when one of these starts or changes. The
/// same failure again -- same variant, operation, and interface, whatever the
/// platform's kind or text -- is not reported twice. A failure also ends when
/// its interface goes away. [`MdnsEvent::Recovered`] is reported once no
/// failure is left. A goodbye that fails at [`shutdown`](Self::shutdown) is
/// reported as a final `Failed`, even if it repeats a failure already
/// reported, and nothing follows it.
///
/// Three things are not failures. A vanished interface takes its packet with
/// it, because there is nowhere left to send it. A datagram the carrier can
/// never hold ([`MdnsError::Oversized`]) goes the same way, because waiting
/// does not shrink it. A full send buffer ([`MdnsError::Congested`]) parks the
/// packet instead, because the carrier will have drained by a later turn -- a
/// device that spoke faster than its link could carry has a backlog, not a
/// fault. One packet is parked per interface; what follows it there is dropped
/// until it has gone, and no other interface waits for it.
pub struct MdnsDriver<I: MdnsIo> {
    agent: MdnsAgent,
    /// `None` once shut down.
    io: Option<I>,
    /// When the interfaces are next re-read. `None` until the first tick
    /// arms it: construction just read them, and has no reading to date that
    /// by.
    next_interface_refresh_ms: Option<u64>,
    interface_refresh_ms: u64,
    /// Whether the last turn's budget left work over.
    backlog: bool,
    /// Actions their interface had no room for, at most one per interface.
    parked: Vec<MdnsAction>,
    /// Every failure that has not ended.
    failures: Vec<Failure>,
    /// The last reading a caller gave, so a drop can date its goodbye.
    last_now: Now,
    /// Reused across ticks: one datagram's worth of buffer is too much to put
    /// on an embedded stack frame every time it is needed.
    buffer: Vec<u8>,
    events: VecDeque<MdnsEvent>,
}

/// What a failure is keeping from working.
///
/// Sending and receiving are apart so that an interface failing at both does
/// not look like one failure changing every turn.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum Scope {
    Carrier,
    Refresh,
    Setup,
    Send(InterfaceId),
    Receive(InterfaceId),
}

/// What failed last in a scope, and when to try again.
struct Failure {
    scope: Scope,
    error: MdnsError,
    /// [`Deadline::NEVER`] for a setup failure, which the refresh retries.
    retry_at: Deadline,
    delay_ms: u64,
}

impl<I: MdnsIo> MdnsDriver<I> {
    /// Starts a driver, arming the agent with the interfaces `io` reports.
    pub fn new(mut agent: MdnsAgent, io: I, config: &MdnsConfig) -> Self {
        agent.set_interfaces(io.interfaces(), 0);
        Self {
            agent,
            io: Some(io),
            next_interface_refresh_ms: None,
            interface_refresh_ms: config.interface_refresh_ms,
            backlog: false,
            parked: Vec::new(),
            failures: Vec::new(),
            last_now: Now::from_millis(0),
            buffer: vec![0; MAX_DATAGRAM_BYTES + 1],
            events: VecDeque::new(),
        }
    }

    /// The agent this driver runs.
    pub fn agent(&self) -> &MdnsAgent {
        &self.agent
    }

    /// The carrier this driver runs on, or `None` once shut down.
    pub fn io(&self) -> Option<&I> {
        self.io.as_ref()
    }

    /// The carrier this driver runs on, mutably.
    ///
    /// A host that has to reconfigure the thing underneath -- a smoltcp
    /// interface whose addresses arrive by DHCP, say -- reaches it here, since
    /// handing it over is what put it out of reach.
    pub fn io_mut(&mut self) -> Option<&mut I> {
        self.io.as_mut()
    }

    /// Takes the next observation, if any.
    pub fn poll_event(&mut self) -> Option<MdnsEvent> {
        self.events.pop_front()
    }

    /// Whether mDNS is still running.
    ///
    /// True while anything is failing; false once shut down, after
    /// which [`tick`](Self::tick) does nothing.
    pub fn is_active(&self) -> bool {
        self.io.is_some()
    }

    /// Does one turn: refresh, receive, tick the agent, send.
    ///
    /// `local_addrs` is what this host currently listens on, which is what
    /// mDNS advertises. A change to it invalidates anything already encoded.
    /// A hard I/O failure is reported as [`MdnsEvent::Failed`] rather than
    /// returned; see [Failure](Self#failure).
    pub fn tick(&mut self, now: Now, local_addrs: &[Multiaddr]) {
        self.last_now = now;
        let carrier_waits = self
            .failure(Scope::Carrier)
            .is_some_and(|failure| !failure.retry_at.is_expired_at(now));
        if carrier_waits {
            return;
        }
        let Some(mut io) = self.io.take() else {
            return;
        };
        let was_failing = !self.failures.is_empty();
        match self.turn(&mut io, now, local_addrs) {
            Ok(()) => {
                self.clear(Scope::Carrier);
            }
            Err(error) => {
                self.fail(Scope::Carrier, error, now);
            }
        }
        self.drain_events();
        if was_failing && self.failures.is_empty() {
            self.events.push_back(MdnsEvent::Recovered);
        }
        self.io = Some(io);
    }

    /// The body of a tick. An error is the carrier's own; what fails on one
    /// interface is recorded and the turn goes on.
    fn turn(&mut self, io: &mut I, now: Now, local_addrs: &[Multiaddr]) -> Result<(), MdnsError> {
        let now_ms = now.monotonic_ms;
        io.poll(now_ms)?;
        if self.failure(Scope::Carrier).is_some() {
            self.restart_probing(None, now);
        }
        self.refresh_if_due(io, now);
        if self.agent.set_local_addrs(local_addrs, now_ms) {
            self.parked.clear();
        }

        let receive_backlog = self.receive_batch(io, now)?;
        self.retry_sends(io, now)?;
        self.agent.handle_tick(now_ms);
        for _ in 0..MAX_ACTIONS_PER_TICK {
            let Some(action) = self.agent.poll_action() else {
                break;
            };
            self.send(io, action, now)?;
        }
        self.backlog = receive_backlog || self.agent.has_actions();
        io.poll(now_ms)
    }

    /// Re-reads the interfaces when that is due, and takes in which of them
    /// could not be set up and which selected addresses none of them holds.
    /// The first call only does the latter.
    fn refresh_if_due(&mut self, io: &mut I, now: Now) {
        let now_ms = now.monotonic_ms;
        let next_refresh = now_ms.saturating_add(self.interface_refresh_ms);
        if let Some(due) = self.next_interface_refresh_ms {
            if now_ms < due {
                return;
            }
            match io.refresh() {
                Ok(changed) => {
                    self.clear(Scope::Refresh);
                    if changed {
                        self.agent.set_interfaces(io.interfaces(), now_ms);
                        self.parked.clear();
                    }
                }
                Err(error) => {
                    let retry_at = self.fail(Scope::Refresh, error, now);
                    self.next_interface_refresh_ms = Some(retry_at.as_millis());
                    return;
                }
            }
        }
        self.next_interface_refresh_ms = Some(next_refresh);

        let unavailable = self.agent.unavailable_addresses();
        let errors: Vec<MdnsError> = unavailable
            .map(|address| MdnsError::SelectedAddressUnavailable { address })
            .chain(io.setup_errors().iter().cloned())
            .collect();
        self.failures.retain(|failure| match failure.scope {
            Scope::Send(id) | Scope::Receive(id) => self.agent.interface(id).is_some(),
            Scope::Setup => errors
                .iter()
                .any(|error| same_failure(error, &failure.error)),
            Scope::Carrier | Scope::Refresh => true,
        });
        for error in errors {
            let known = self.failures.iter().any(|failure| {
                failure.scope == Scope::Setup && same_failure(&error, &failure.error)
            });
            if !known {
                self.report(&error);
                self.failures.push(Failure {
                    scope: Scope::Setup,
                    error,
                    retry_at: Deadline::NEVER,
                    delay_ms: 0,
                });
            }
        }
    }

    /// When this next needs a tick, as an absolute deadline on the host's
    /// monotonic timeline.
    ///
    /// Covers timers only: the next interface refresh, the agent's next word,
    /// the carrier's own deadlines, and the retry of whatever is failing or
    /// parked. A datagram arriving is not a timer -- a hosted carrier's
    /// sockets wake the host through its readiness poll, and an in-process
    /// stack reports a datagram it holds as a carrier deadline of now -- so an
    /// idle mDNS host sleeps until something is due. Work the last tick's
    /// budget left over is due now. An overdue timer reports its past due
    /// time, and before the first tick this is due immediately.
    ///
    /// While the carrier itself is failing this is its retry time and nothing
    /// else, however overdue the rest is: those timers are what the retry
    /// serves, and honouring them early would only spin the host. `None` once
    /// shut down, so a host can drop it from its timeline rather than wake for
    /// something that will do nothing.
    pub fn next_deadline(&self, now: Now) -> Option<Deadline> {
        let io = self.io.as_ref()?;
        if let Some(failure) = self.failure(Scope::Carrier) {
            return Some(failure.retry_at);
        }
        if self.backlog {
            return Some(now.as_deadline());
        }
        let refresh = self
            .next_interface_refresh_ms
            .map_or(Deadline::IMMEDIATE, Deadline::from_millis);
        let parked =
            (!self.parked.is_empty()).then(|| self.last_now.deadline_after(MDNS_FAILURE_RETRY));
        let retry = self.failures.iter().map(|failure| failure.retry_at).min();
        [
            Some(refresh),
            parked,
            retry,
            self.agent.next_deadline(now),
            io.next_deadline(now),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Says goodbye and stops.
    ///
    /// Peers are told to drop this host's records now rather than wait out a
    /// TTL. Every interface's goodbye is attempted, whichever of them are
    /// failing. The first that could not be sent -- a hard I/O failure, or a
    /// carrier still full after a bounded drain ([`MdnsError::Congested`]) --
    /// is returned and also reported as a final [`MdnsEvent::Failed`].
    /// Idempotent: a second call returns `Ok` and reports nothing. The drop
    /// does the same thing for a host that does not get the chance to call
    /// it.
    pub fn shutdown(&mut self, now: Now) -> Result<(), MdnsError> {
        self.last_now = now;
        let now_ms = now.monotonic_ms;
        let Some(mut io) = self.io.take() else {
            return Ok(());
        };
        self.parked.clear();
        self.failures.clear();
        self.agent.shutdown(now_ms);

        let mut first_error = None;
        while let Some(action) = self.agent.poll_action() {
            let mut result = io.send(&action);
            for _ in 0..SHUTDOWN_DRAIN_ATTEMPTS {
                if !matches!(result, Err(MdnsError::Congested { .. })) {
                    break;
                }
                if let Err(error) = io.poll(now_ms) {
                    result = Err(error);
                    break;
                }
                result = io.send(&action);
            }
            if let Err(error) = result
                && !matches!(
                    error,
                    MdnsError::UnknownInterface { .. } | MdnsError::Oversized { .. }
                )
                && first_error.is_none()
            {
                first_error = Some(error);
            }
        }
        if let Err(error) = io.poll(now_ms)
            && first_error.is_none()
        {
            first_error = Some(error);
        }
        self.drain_events();
        match first_error {
            Some(error) => {
                self.events.push_back(MdnsEvent::Failed {
                    error: error.clone(),
                });
                Err(error)
            }
            None => Ok(()),
        }
    }

    /// Reads up to one tick's worth of datagrams, reporting whether the cap
    /// was reached.
    ///
    /// The carrier rotates between interfaces, so more errors in a row than
    /// there are interfaces means every one of them has been asked and only
    /// failing ones have anything to say.
    fn receive_batch(&mut self, io: &mut I, now: Now) -> Result<bool, MdnsError> {
        let now_ms = now.monotonic_ms;
        let mut failed = Vec::new();
        let mut errors_in_a_row = 0;
        let mut processed = 0usize;
        while processed < MAX_DATAGRAMS_PER_TICK {
            processed += 1;
            let datagram = match io.receive(&mut self.buffer) {
                Ok(Some(datagram)) => datagram,
                Ok(None) => {
                    self.end_receive_failures(&failed, now);
                    return Ok(false);
                }
                Err(error) => {
                    let Some(interface) = error.interface() else {
                        return Err(error);
                    };
                    if self.agent.interface(interface).is_some() {
                        self.fail(Scope::Receive(interface), error, now);
                        failed.push(interface);
                    }
                    errors_in_a_row += 1;
                    if errors_in_a_row > io.interfaces().len() {
                        self.end_receive_failures(&failed, now);
                        return Ok(false);
                    }
                    continue;
                }
            };
            errors_in_a_row = 0;
            if datagram.len > MAX_DATAGRAM_BYTES {
                continue;
            }
            let Some(snapshot) = self.agent.interface(datagram.interface) else {
                continue;
            };
            if !source_is_on_link(snapshot, datagram.from) {
                continue;
            }
            let Some(payload) = self.buffer.get(..datagram.len) else {
                continue;
            };
            self.agent
                .handle_packet(datagram.interface, datagram.from, payload, now_ms);
        }
        Ok(true)
    }

    /// Ends every receive failure but those of the interfaces in `failed`,
    /// once all of them have been asked.
    fn end_receive_failures(&mut self, failed: &[InterfaceId], now: Now) {
        let ended = |failure: &Failure| match failure.scope {
            Scope::Receive(interface) if !failed.contains(&interface) => Some(interface),
            _ => None,
        };
        let recovered: Vec<_> = self.failures.iter().filter_map(ended).collect();
        self.failures.retain(|failure| ended(failure).is_none());
        for interface in recovered {
            self.restart_probing(Some(interface), now);
        }
    }

    /// Sends what is parked, and a query on each interface whose send failure
    /// is due a retry.
    ///
    /// A query rather than what failed: that may be a reply its asker has
    /// given up on, or one that can never be sent.
    fn retry_sends(&mut self, io: &mut I, now: Now) -> Result<(), MdnsError> {
        for action in core::mem::take(&mut self.parked) {
            self.send(io, action, now)?;
        }
        let due: Vec<InterfaceId> = self
            .failures
            .iter()
            .filter(|failure| failure.retry_at.is_expired_at(now))
            .filter_map(|failure| match failure.scope {
                Scope::Send(interface) => Some(interface),
                _ => None,
            })
            .collect();
        for interface in due {
            let query = MdnsAction::Send {
                interface,
                target: MdnsTarget::Multicast,
                payload: encode_query(),
            };
            self.send(io, query, now)?;
        }
        Ok(())
    }

    /// Sends one action, or drops it if its interface is backing off or
    /// already has one parked. An error is the carrier's own.
    fn send(&mut self, io: &mut I, action: MdnsAction, now: Now) -> Result<(), MdnsError> {
        let MdnsAction::Send { interface, .. } = &action;
        let interface = *interface;
        let scope = Scope::Send(interface);
        let backing_off = self
            .failure(scope)
            .is_some_and(|failure| !failure.retry_at.is_expired_at(now));
        let congested = self.parked.iter().any(|parked| {
            let MdnsAction::Send { interface: id, .. } = parked;
            *id == interface
        });
        if backing_off || congested {
            return Ok(());
        }
        match io.send(&action) {
            Ok(()) | Err(MdnsError::UnknownInterface { .. } | MdnsError::Oversized { .. }) => {}
            Err(MdnsError::Congested { .. }) => {
                match self.failures.iter_mut().find(|known| known.scope == scope) {
                    Some(known) => known.retry_at = now.deadline_after(known.delay_ms),
                    None => self.parked.push(action),
                }
                return Ok(());
            }
            Err(error) if error.interface().is_none() => return Err(error),
            Err(error) => {
                self.fail(scope, error, now);
                return Ok(());
            }
        }
        if self.clear(scope) {
            self.restart_probing(Some(interface), now);
        }
        Ok(())
    }

    fn restart_probing(&mut self, interface: Option<InterfaceId>, now: Now) {
        let at_ms = now.monotonic_ms.saturating_add(RECOVERY_PROBE_GAP_MS);
        self.agent.restart_probing(interface, at_ms);
    }

    fn failure(&self, scope: Scope) -> Option<&Failure> {
        self.failures.iter().find(|failure| failure.scope == scope)
    }

    /// Records a failure, reporting it if it is new or has changed, and
    /// returns when to retry. The wait grows only once it has been served.
    fn fail(&mut self, scope: Scope, error: MdnsError, now: Now) -> Deadline {
        let cap = self.interface_refresh_ms;
        let known = self
            .failures
            .iter()
            .position(|failure| failure.scope == scope)
            .map(|index| self.failures.swap_remove(index));
        if !known
            .as_ref()
            .is_some_and(|known| same_failure(&known.error, &error))
        {
            self.report(&error);
        }
        let (retry_at, delay_ms) = match known {
            Some(known) if !known.retry_at.is_expired_at(now) => (known.retry_at, known.delay_ms),
            known => {
                let delay_ms = known
                    .map_or(MDNS_FAILURE_RETRY, |known| known.delay_ms.saturating_mul(2))
                    .min(cap);
                (now.deadline_after(delay_ms), delay_ms)
            }
        };
        self.failures.push(Failure {
            scope,
            error,
            retry_at,
            delay_ms,
        });
        retry_at
    }

    /// Ends the failure in `scope`, returning whether there was one.
    fn clear(&mut self, scope: Scope) -> bool {
        let failing = self.failures.len();
        self.failures.retain(|failure| failure.scope != scope);
        self.failures.len() < failing
    }

    /// Queues a failure behind whatever the agent observed before it.
    fn report(&mut self, error: &MdnsError) {
        self.drain_events();
        self.events.push_back(MdnsEvent::Failed {
            error: error.clone(),
        });
    }

    fn drain_events(&mut self) {
        while let Some(event) = self.agent.poll_event() {
            self.events.push_back(event);
        }
    }
}

/// Whether two hard failures are the same one, for reporting purposes.
///
/// I/O failures match on operation and interface: the platform's kind and
/// text can drift between attempts at the same broken thing, and reporting
/// each drift would be noise. Every other variant is its own variant and
/// interface already.
fn same_failure(a: &MdnsError, b: &MdnsError) -> bool {
    match (a, b) {
        (
            MdnsError::Io {
                operation: a_operation,
                interface: a_interface,
                ..
            },
            MdnsError::Io {
                operation: b_operation,
                interface: b_interface,
                ..
            },
        ) => a_operation == b_operation && a_interface == b_interface,
        _ => a == b,
    }
}

impl<I: MdnsIo> Drop for MdnsDriver<I> {
    fn drop(&mut self) {
        let now = self.last_now;
        if let Err(error) = self.shutdown(now) {
            drop(error);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::MdnsIoOperation;
    use crate::io::MdnsDatagram;
    use crate::{InterfaceId, InterfaceSnapshot, IpFamily, IpNet, MdnsTarget};
    use alloc::vec;
    use core::net::{IpAddr, Ipv4Addr, SocketAddr, SocketAddrV4};
    use minip2p_core::PeerId;
    use minip2p_core::platform::IoErrorKind;
    use minip2p_identity::{KeyType, PublicKey};

    /// An `MdnsIo` that carries nothing, scripted per test.
    #[derive(Default)]
    struct FakeIo {
        interfaces: Vec<InterfaceSnapshot>,
        /// Datagrams waiting to be received, oldest first.
        inbound: VecDeque<(InterfaceId, SocketAddr, Vec<u8>, usize)>,
        /// Every action handed to `send`, in order. Shared, so a test can
        /// still read it after the driver has released the io -- which is
        /// exactly when the goodbyes go out.
        sent: Sent,
        /// Interfaces whose sends report having gone away.
        vanished: Vec<InterfaceId>,
        /// Interfaces whose sends fail outright.
        send_fails: Vec<InterfaceId>,
        /// Interfaces with no room for a datagram.
        full: Vec<InterfaceId>,
        /// How many more datagrams the carrier has room for.
        room: Option<usize>,
        /// The largest datagram this carrier could ever hold, if it is smaller
        /// than what the agent encodes.
        max_payload: Option<usize>,
        /// How much room a `poll` frees up. Zero is a carrier that will not
        /// drain at all.
        room_per_poll: usize,
        /// Interfaces whose reads fail.
        receive_fails: Vec<InterfaceId>,
        /// The interface the next read starts at.
        next_receive: usize,
        refresh_fails: bool,
        poll_fails: bool,
        setup_errors: Vec<MdnsError>,
        /// How many times `refresh` was asked, and what it reports.
        refreshes: usize,
        refresh_changes: bool,
        /// What this was asked to do, in order. Shared for the same reason
        /// `sent` is: a shutdown drops the io before a test can read it.
        ops: Ops,
        /// What `next_deadline` reports.
        carrier_deadline: Option<Deadline>,
    }

    type Sent = alloc::rc::Rc<core::cell::RefCell<Vec<MdnsAction>>>;
    type Ops = alloc::rc::Rc<core::cell::RefCell<Vec<&'static str>>>;

    impl FakeIo {
        fn with_interfaces(count: u32) -> Self {
            Self {
                interfaces: (1..=count).map(snapshot).collect(),
                ..Self::default()
            }
        }

        /// A datagram from a host on the interface's own prefix.
        fn queue(&mut self, interface: u32, payload: &[u8]) {
            self.queue_from(
                interface,
                Ipv4Addr::new(192, 168, 1, 9),
                payload,
                payload.len(),
            );
        }

        fn queue_from(&mut self, interface: u32, source: Ipv4Addr, payload: &[u8], len: usize) {
            self.inbound.push_back((
                InterfaceId::new(interface),
                SocketAddr::V4(SocketAddrV4::new(source, 5353)),
                payload.to_vec(),
                len,
            ));
        }
    }

    impl MdnsIo for FakeIo {
        fn interfaces(&self) -> &[InterfaceSnapshot] {
            &self.interfaces
        }

        fn poll(&mut self, _now_ms: u64) -> Result<(), MdnsError> {
            self.ops.borrow_mut().push("poll");
            if let Some(room) = self.room.as_mut() {
                *room += self.room_per_poll;
            }
            if self.poll_fails {
                return Err(io_failure(MdnsIoOperation::Poll, None));
            }
            Ok(())
        }

        fn next_deadline(&self, _now: Now) -> Option<Deadline> {
            self.carrier_deadline
        }

        fn refresh(&mut self) -> Result<bool, MdnsError> {
            self.refreshes += 1;
            if self.refresh_fails {
                return Err(io_failure(MdnsIoOperation::EnumerateInterfaces, None));
            }
            Ok(self.refresh_changes)
        }

        fn setup_errors(&self) -> &[MdnsError] {
            &self.setup_errors
        }

        fn receive(&mut self, buffer: &mut [u8]) -> Result<Option<MdnsDatagram>, MdnsError> {
            self.ops.borrow_mut().push("receive");
            let count = self.interfaces.len();
            let mut taken = None;
            for index in (0..count).map(|step| (self.next_receive + step) % count) {
                let id = self.interfaces[index].id;
                if self.receive_fails.contains(&id) {
                    self.next_receive = index + 1;
                    return Err(io_failure(MdnsIoOperation::Receive, Some(id)));
                }
                taken = self.inbound.iter().position(|(on, ..)| *on == id);
                if taken.is_some() {
                    self.next_receive = index + 1;
                    break;
                }
            }
            let Some((interface, from, payload, len)) =
                taken.and_then(|index| self.inbound.remove(index))
            else {
                return Ok(None);
            };
            let copied = payload.len().min(buffer.len());
            buffer[..copied].copy_from_slice(&payload[..copied]);
            Ok(Some(MdnsDatagram {
                interface,
                from,
                len,
            }))
        }

        fn send(&mut self, action: &MdnsAction) -> Result<(), MdnsError> {
            self.ops.borrow_mut().push("send");
            let MdnsAction::Send {
                interface, payload, ..
            } = action;
            if self.vanished.contains(interface) {
                return Err(MdnsError::UnknownInterface {
                    interface: *interface,
                });
            }
            if let Some(capacity) = self.max_payload
                && payload.len() > capacity
            {
                return Err(MdnsError::Oversized {
                    interface: *interface,
                    len: payload.len(),
                    capacity,
                });
            }
            if self.full.contains(interface) {
                return Err(MdnsError::Congested {
                    interface: *interface,
                });
            }
            if self.send_fails.contains(interface) {
                return Err(io_failure(MdnsIoOperation::Send, Some(*interface)));
            }
            if let Some(room) = self.room.as_mut() {
                if *room == 0 {
                    return Err(MdnsError::Congested {
                        interface: *interface,
                    });
                }
                *room -= 1;
            }
            self.sent.borrow_mut().push(action.clone());
            Ok(())
        }
    }

    fn snapshot(index: u32) -> InterfaceSnapshot {
        InterfaceSnapshot {
            id: InterfaceId::new(index),
            index,
            family: IpFamily::V4,
            addrs: vec![IpNet::new(IpAddr::V4(Ipv4Addr::new(192, 168, 1, 1)), 24).expect("prefix")],
        }
    }

    fn agent() -> MdnsAgent {
        let peer = PeerId::from_public_key(&PublicKey::new(KeyType::Ed25519, vec![1; 32]));
        MdnsAgent::new(peer, MdnsConfig::default(), [7; 32]).expect("a valid config")
    }

    fn driver(io: FakeIo) -> MdnsDriver<FakeIo> {
        MdnsDriver::new(agent(), io, &MdnsConfig::default())
    }

    /// A recognisable libp2p mDNS name, malformed as a whole message.
    ///
    /// The agent reacts to it -- with a `ProtocolViolation` -- which makes it
    /// a way to ask "did this datagram reach the agent at all?".
    const CLAIM: &[u8] = b"\x04_p2p\x04_udp\x05local\x00";

    #[test]
    fn a_tick_sends_what_the_agent_asked_for() {
        let io = FakeIo::with_interfaces(2);
        let sent = io.sent.clone();
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        let sent = sent.borrow();
        assert_eq!(sent.len(), 2, "one announcement per interface: {sent:?}");
        assert!(
            sent.iter().all(|action| {
                let MdnsAction::Send { target, .. } = action;
                *target == MdnsTarget::Multicast
            }),
            "an announcement goes to the group: {sent:?}"
        );
    }

    #[test]
    fn a_datagram_from_off_link_is_not_a_peer_on_this_link() {
        let mut io = FakeIo::with_interfaces(1);
        io.queue_from(1, Ipv4Addr::new(203, 0, 113, 7), CLAIM, CLAIM.len());
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        assert!(
            driver.poll_event().is_none(),
            "an off-link datagram must not reach the agent at all"
        );

        driver.io_mut().expect("still running").queue(1, CLAIM);
        driver.tick(Now::from_millis(1), &[]);
        assert!(
            matches!(
                driver.poll_event(),
                Some(MdnsEvent::ProtocolViolation { .. })
            ),
            "an on-link datagram is the agent's to judge"
        );
    }

    #[test]
    fn an_oversized_datagram_is_dropped_before_it_is_read() {
        let mut io = FakeIo::with_interfaces(1);
        io.queue_from(
            1,
            Ipv4Addr::new(192, 168, 1, 9),
            CLAIM,
            MAX_DATAGRAM_BYTES + 1,
        );
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        assert!(
            driver.poll_event().is_none(),
            "a truncated claim is not a claim; reading it would judge bytes that never arrived"
        );
        assert!(driver.is_active(), "and dropping one is not a fault");
    }

    #[test]
    fn receiving_stops_at_the_budget_and_says_there_is_more() {
        let mut io = FakeIo::with_interfaces(1);
        for _ in 0..MAX_DATAGRAMS_PER_TICK + 5 {
            io.queue(1, CLAIM);
        }
        let mut driver = driver(io);

        let now = Now::from_millis(7_000);
        driver.tick(now, &[]);
        assert_eq!(
            driver.io().expect("still running").inbound.len(),
            5,
            "a link that keeps talking must not hold the caller inside one tick"
        );
        assert_eq!(
            driver.next_deadline(now),
            Some(now.as_deadline()),
            "what was left over is due now, whatever the timers say"
        );
    }

    #[test]
    fn an_unusable_datagram_still_costs_its_share_of_the_budget() {
        let mut io = FakeIo::with_interfaces(1);
        for _ in 0..MAX_DATAGRAMS_PER_TICK + 5 {
            io.queue_from(1, Ipv4Addr::new(203, 0, 113, 7), CLAIM, CLAIM.len());
        }
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        assert_eq!(driver.io().expect("still running").inbound.len(), 5);
    }

    #[test]
    fn sending_stops_at_the_budget_and_parks_what_is_left() {
        let io = FakeIo::with_interfaces(u32::try_from(MAX_ACTIONS_PER_TICK).expect("fits") + 2);
        let sent = io.sent.clone();
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        assert_eq!(sent.borrow().len(), MAX_ACTIONS_PER_TICK);
        assert!(
            driver.agent.has_actions(),
            "the rest is held, not dropped: a burst is delayed, never lost"
        );
        assert_eq!(
            driver.next_deadline(Now::from_millis(0)),
            Some(Deadline::IMMEDIATE)
        );

        driver.tick(Now::from_millis(1), &[]);
        assert_eq!(sent.borrow().len(), MAX_ACTIONS_PER_TICK + 2);
        assert!(!driver.agent.has_actions());
    }

    #[test]
    fn a_full_carrier_delays_a_datagram_instead_of_ending_mdns() {
        let mut io = FakeIo::with_interfaces(3);
        io.room = Some(1);
        let sent = io.sent.clone();
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        assert!(
            driver.is_active(),
            "mDNS must not end because a device spoke faster than its link could carry"
        );
        assert_eq!(sent.borrow().len(), 1, "what fit went out");
        let parked = driver.parked.clone();
        assert_eq!(parked.len(), 2, "what did not fit is held, not dropped");
        assert_eq!(
            driver.next_deadline(Now::from_millis(0)),
            Some(Deadline::from_millis(MDNS_FAILURE_RETRY)),
            "and tried again shortly, without spinning on a full carrier"
        );

        driver.io_mut().expect("still running").room = None;
        driver.tick(Now::from_millis(1), &[]);
        assert_eq!(sent.borrow()[1..], parked[..]);
        assert!(driver.parked.is_empty());
    }

    #[test]
    fn a_carrier_still_full_on_the_next_turn_keeps_holding_the_datagram() {
        let mut io = FakeIo::with_interfaces(2);
        io.room = Some(0);
        let sent = io.sent.clone();
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        let parked = driver.parked.clone();
        assert_eq!(parked.len(), 2, "nothing fit");
        driver.tick(Now::from_millis(1), &[]);

        assert!(driver.is_active());
        assert!(sent.borrow().is_empty(), "nothing got through");
        assert_eq!(driver.parked, parked, "the same datagrams are still held");
    }

    #[test]
    fn a_datagram_the_carrier_can_never_hold_is_dropped_rather_than_held() {
        let mut io = FakeIo::with_interfaces(2);
        io.max_payload = Some(0);
        let sent = io.sent.clone();
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        assert!(driver.is_active());
        assert!(sent.borrow().is_empty(), "nothing could go");
        assert!(
            driver.parked.is_empty(),
            "an impossible send is dropped, not queued for a drain that cannot help"
        );
        let now = Now::from_millis(0);
        assert!(
            driver
                .next_deadline(now)
                .is_some_and(|deadline| !deadline.is_expired_at(now)),
            "and the tick that dropped it is owed nothing now: holding it would \
             spin on one datagram instead of sleeping until the next word"
        );
    }

    #[test]
    fn a_vanished_interface_takes_its_packet_with_it() {
        let mut io = FakeIo::with_interfaces(2);
        io.vanished.push(InterfaceId::new(1));
        let sent = io.sent.clone();
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        assert!(driver.is_active());
        assert_eq!(
            sent.borrow().len(),
            1,
            "the interface that is still there is served"
        );
    }

    /// An I/O failure the way a carrier would report one.
    fn io_failure(operation: MdnsIoOperation, interface: Option<InterfaceId>) -> MdnsError {
        MdnsError::io(operation, IoErrorKind::Other, interface, "scripted failure")
    }

    /// Drains the driver's events, keeping only its failure-state changes.
    fn failure_states(driver: &mut MdnsDriver<FakeIo>) -> Vec<MdnsEvent> {
        core::iter::from_fn(|| driver.poll_event())
            .filter(|event| matches!(event, MdnsEvent::Failed { .. } | MdnsEvent::Recovered))
            .collect()
    }

    #[test]
    fn a_hard_failure_is_reported_once_until_it_changes() {
        let mut io = FakeIo::with_interfaces(1);
        io.queue(1, CLAIM);
        io.send_fails.push(InterfaceId::new(1));
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        assert!(
            driver.is_active(),
            "a carrier that fails is backed off from, not abandoned"
        );
        assert!(matches!(
            driver.poll_event(),
            Some(MdnsEvent::ProtocolViolation { .. })
        ));
        assert_eq!(
            failure_states(&mut driver),
            vec![MdnsEvent::Failed {
                error: io_failure(MdnsIoOperation::Send, Some(InterfaceId::new(1)))
            }]
        );

        driver.tick(Now::from_millis(MDNS_FAILURE_RETRY), &[]);
        assert_eq!(failure_states(&mut driver), vec![]);

        let io = driver.io_mut().expect("running");
        io.send_fails.clear();
        io.receive_fails.push(InterfaceId::new(1));
        driver.tick(Now::from_millis(3 * MDNS_FAILURE_RETRY), &[]);
        assert_eq!(
            failure_states(&mut driver),
            vec![MdnsEvent::Failed {
                error: io_failure(MdnsIoOperation::Receive, Some(InterfaceId::new(1)))
            }]
        );
    }

    #[test]
    fn a_failure_with_new_wording_is_the_same_failure() {
        let send = |kind, detail| MdnsError::Io {
            operation: MdnsIoOperation::Send,
            kind,
            interface: Some(InterfaceId::new(1)),
            detail: alloc::string::String::from(detail),
        };
        assert!(same_failure(
            &send(IoErrorKind::Other, "down"),
            &send(IoErrorKind::NetworkUnreachable, "unreachable")
        ));
        assert!(!same_failure(
            &send(IoErrorKind::Other, "down"),
            &io_failure(MdnsIoOperation::Send, Some(InterfaceId::new(2)))
        ));
    }

    #[test]
    fn a_failing_interface_leaves_the_others_running() {
        let mut io = FakeIo::with_interfaces(3);
        io.send_fails.push(InterfaceId::new(1));
        io.receive_fails.push(InterfaceId::new(1));
        io.full.push(InterfaceId::new(2));
        io.queue(3, CLAIM);
        io.queue(3, CLAIM);
        let sent = io.sent.clone();
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        assert!(
            driver.io().expect("running").inbound.is_empty(),
            "both datagrams behind the failing socket were read"
        );
        assert_eq!(
            sent.borrow()
                .iter()
                .map(|MdnsAction::Send { interface, .. }| interface.get())
                .collect::<Vec<_>>(),
            [3]
        );
        assert_eq!(
            failure_states(&mut driver),
            [MdnsIoOperation::Receive, MdnsIoOperation::Send].map(|operation| {
                MdnsEvent::Failed {
                    error: io_failure(operation, Some(InterfaceId::new(1))),
                }
            })
        );

        driver.tick(Now::from_millis(MDNS_FAILURE_RETRY), &[]);
        assert_eq!(
            failure_states(&mut driver),
            [],
            "failing at two things is not a failure that keeps changing"
        );
    }

    #[test]
    fn an_interface_that_stays_down_is_retried_ever_less_often() {
        let mut io = FakeIo::with_interfaces(2);
        io.send_fails.push(InterfaceId::new(1));
        let mut driver = driver(io);
        let cap = MdnsConfig::default().interface_refresh_ms;

        let mut now = Now::from_millis(0);
        let mut ticks = 0;
        while now.monotonic_ms < 10 * cap {
            driver.tick(now, &[]);
            ticks += 1;
            let next = driver.next_deadline(now).expect("running");
            assert!(!next.is_expired_at(now), "a wait at {now:?} would spin");
            now = Now::from_millis(next.as_millis());
        }
        assert!(ticks < 50, "{ticks} wake-ups in ten refresh intervals");
        let failure = driver
            .failure(Scope::Send(InterfaceId::new(1)))
            .expect("still down");
        assert_eq!(failure.delay_ms, cap);
        assert_eq!(failure_states(&mut driver).len(), 1);
    }

    #[test]
    fn nothing_is_sent_on_a_failing_interface_before_its_retry() {
        let mut io = FakeIo::with_interfaces(1);
        io.send_fails.push(InterfaceId::new(1));
        let ops = io.ops.clone();
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        assert_eq!(
            driver.next_deadline(Now::from_millis(0)),
            Some(Deadline::from_millis(MDNS_FAILURE_RETRY))
        );
        ops.borrow_mut().clear();

        let addr: Multiaddr = "/ip4/192.168.1.1/udp/4001/quic-v1"
            .parse()
            .expect("test address");
        driver.tick(Now::from_millis(MDNS_FAILURE_RETRY - 1), &[addr]);
        assert!(!ops.borrow().contains(&"send"), "{:?}", ops.borrow());
    }

    #[test]
    fn a_recovered_interface_is_probed_again() {
        let mut io = FakeIo::with_interfaces(2);
        io.send_fails.push(InterfaceId::new(1));
        let sent = io.sent.clone();
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        for interface in [1, 2] {
            driver.agent.settle(InterfaceId::new(interface), 0);
        }
        sent.borrow_mut().clear();

        driver.io_mut().expect("running").send_fails.clear();
        let recovered_at = MDNS_FAILURE_RETRY;
        driver.tick(Now::from_millis(recovered_at), &[]);
        assert_eq!(
            failure_states(&mut driver).last(),
            Some(&MdnsEvent::Recovered)
        );
        assert_eq!(sent.borrow().len(), 1, "the retry is itself a query");

        driver.agent.settle(InterfaceId::new(2), recovered_at);
        let next = recovered_at + RECOVERY_PROBE_GAP_MS;
        assert_eq!(
            driver.next_deadline(Now::from_millis(recovered_at)),
            Some(Deadline::from_millis(next)),
            "neither a steady interval nor an answer on another interface delays it"
        );
        driver.tick(Now::from_millis(next), &[]);
        assert_eq!(sent.borrow().len(), 2);
        assert_eq!(failure_states(&mut driver), []);
    }

    #[test]
    fn a_retry_there_is_no_room_for_leaves_the_interface_failing() {
        let mut io = FakeIo::with_interfaces(1);
        io.send_fails.push(InterfaceId::new(1));
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        assert_eq!(failure_states(&mut driver).len(), 1);

        driver.io_mut().expect("running").full = vec![InterfaceId::new(1)];
        let retry = Now::from_millis(MDNS_FAILURE_RETRY);
        driver.tick(retry, &[]);
        assert_eq!(failure_states(&mut driver), [], "nothing went out yet");
        assert_eq!(
            driver.next_deadline(retry),
            Some(retry.deadline_after(MDNS_FAILURE_RETRY))
        );
    }

    #[test]
    fn a_driver_with_no_interfaces_still_looks_for_them() {
        let mut driver = driver(FakeIo::default());
        let now = Now::from_millis(5);
        assert_eq!(driver.next_deadline(now), Some(Deadline::IMMEDIATE));
        driver.tick(now, &[]);
        let refresh_ms = MdnsConfig::default().interface_refresh_ms;
        assert_eq!(
            driver.next_deadline(now),
            Some(now.deadline_after(refresh_ms))
        );
    }

    #[test]
    fn recovery_is_reported_once_no_interface_is_failing() {
        let mut io = FakeIo::with_interfaces(3);
        io.send_fails = vec![InterfaceId::new(1), InterfaceId::new(2)];
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        assert_eq!(failure_states(&mut driver).len(), 2, "one per interface");

        let io = driver.io_mut().expect("running");
        io.send_fails.retain(|id| *id == InterfaceId::new(2));
        driver.tick(Now::from_millis(MDNS_FAILURE_RETRY), &[]);
        assert_eq!(failure_states(&mut driver), [], "one is still down");

        let io = driver.io_mut().expect("running");
        io.interfaces
            .retain(|snapshot| snapshot.id != InterfaceId::new(2));
        io.refresh_changes = true;
        let refresh_at = MdnsConfig::default().interface_refresh_ms;
        driver.tick(Now::from_millis(refresh_at), &[]);
        assert_eq!(
            failure_states(&mut driver),
            [MdnsEvent::Recovered],
            "an interface that went away is no longer failing"
        );
    }

    #[test]
    fn an_interface_that_cannot_be_set_up_fails_until_a_refresh_sets_it_up() {
        let error = io_failure(MdnsIoOperation::Bind, Some(InterfaceId::new(2)));
        let mut io = FakeIo::with_interfaces(1);
        io.setup_errors.push(error.clone());
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        assert_eq!(
            failure_states(&mut driver),
            [MdnsEvent::Failed { error }],
            "reported from the first tick"
        );

        let refresh_ms = MdnsConfig::default().interface_refresh_ms;
        driver.tick(Now::from_millis(refresh_ms), &[]);
        assert_eq!(failure_states(&mut driver), []);

        let io = driver.io_mut().expect("running");
        io.setup_errors.clear();
        io.interfaces.push(snapshot(2));
        io.refresh_changes = true;
        driver.tick(Now::from_millis(2 * refresh_ms), &[]);
        assert_eq!(failure_states(&mut driver), [MdnsEvent::Recovered]);
    }

    /// A driver over `io` that may use only the interface with `selected`.
    fn selective_driver(io: FakeIo, selected: Ipv4Addr) -> MdnsDriver<FakeIo> {
        let peer = PeerId::from_public_key(&PublicKey::new(KeyType::Ed25519, vec![1; 32]));
        let config = MdnsConfig {
            interfaces: Some(vec![selected.into()]),
            ..MdnsConfig::default()
        };
        let agent = MdnsAgent::new(peer, config.clone(), [7; 32]).expect("a valid config");
        MdnsDriver::new(agent, io, &config)
    }

    fn holding(index: u32, addrs: &[Ipv4Addr]) -> InterfaceSnapshot {
        let net = |addr: &Ipv4Addr| IpNet::new(IpAddr::V4(*addr), 24).expect("prefix");
        InterfaceSnapshot {
            addrs: addrs.iter().map(net).collect(),
            ..snapshot(index)
        }
    }

    const SELECTED: Ipv4Addr = Ipv4Addr::new(10, 0, 0, 1);
    const OTHER: Ipv4Addr = Ipv4Addr::new(192, 168, 1, 1);

    #[test]
    fn a_carrier_that_offers_every_interface_is_used_only_on_the_selected_one() {
        let mut io = FakeIo {
            interfaces: vec![
                holding(1, &[OTHER]),
                holding(2, &[OTHER, SELECTED]),
                holding(3, &[OTHER]),
            ],
            receive_fails: vec![InterfaceId::new(3)],
            ..FakeIo::default()
        };
        let query = encode_query();
        io.queue(1, CLAIM);
        io.queue(1, &query);
        io.queue(2, CLAIM);
        io.queue_from(2, Ipv4Addr::new(10, 0, 0, 9), &query, query.len());
        let sent = io.sent.clone();
        let mut driver = selective_driver(io, SELECTED);
        let listen = "/ip4/0.0.0.0/udp/4001/quic-v1".parse().expect("listen");

        driver.tick(Now::from_millis(0), core::slice::from_ref(&listen));
        driver.tick(Now::from_millis(200), &[listen]);
        driver.shutdown(Now::from_millis(300)).expect("goodbye");
        assert_eq!(driver.poll_event(), None, "the others don't matter");

        let sent = sent.borrow();
        assert_eq!(sent.len(), 3, "a query, an answer and a goodbye: {sent:?}");
        for MdnsAction::Send {
            interface, payload, ..
        } in sent.iter()
        {
            assert_eq!(*interface, InterfaceId::new(2));
            assert!(!payload.windows(11).any(|text| text == b"192.168.1.1"));
        }
        let announced = |MdnsAction::Send { payload, .. }: &&MdnsAction| {
            payload.windows(8).any(|text| text == b"10.0.0.1")
        };
        assert_eq!(sent.iter().filter(announced).count(), 2);
    }

    #[test]
    fn a_selected_address_fails_while_no_interface_holds_it() {
        let mut io = FakeIo {
            interfaces: vec![holding(1, &[OTHER, SELECTED])],
            send_fails: vec![InterfaceId::new(1)],
            ..FakeIo::default()
        };
        io.refresh_changes = true;
        let sent = io.sent.clone();
        let mut driver = selective_driver(io, SELECTED);
        driver.tick(Now::from_millis(0), &[]);
        assert_eq!(failure_states(&mut driver).len(), 1, "only the send");

        let refresh_ms = MdnsConfig::default().interface_refresh_ms;
        let io = driver.io_mut().expect("running");
        io.interfaces = vec![holding(1, &[OTHER])];
        io.send_fails.clear();
        driver.tick(Now::from_millis(refresh_ms), &[]);
        let missing = MdnsEvent::Failed {
            error: MdnsError::SelectedAddressUnavailable {
                address: SELECTED.into(),
            },
        };
        assert_eq!(failure_states(&mut driver), [missing]);
        driver.tick(Now::from_millis(2 * refresh_ms), &[]);
        assert_eq!(failure_states(&mut driver), [], "reported once");
        assert!(
            sent.borrow().is_empty(),
            "an interface left without the address isn't even retried"
        );

        let io = driver.io_mut().expect("running");
        io.interfaces = vec![holding(1, &[SELECTED])];
        driver.tick(Now::from_millis(3 * refresh_ms), &[]);
        assert_eq!(failure_states(&mut driver), [MdnsEvent::Recovered]);
        assert_eq!(sent.borrow().len(), 1);
    }

    #[test]
    fn a_failed_carrier_is_left_alone_until_its_retry_whatever_else_is_overdue() {
        let mut io = FakeIo::with_interfaces(1);
        io.poll_fails = true;
        io.carrier_deadline = Some(Deadline::IMMEDIATE);
        let ops = io.ops.clone();
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        assert_eq!(failure_states(&mut driver).len(), 1);
        ops.borrow_mut().clear();

        let late = Now::from_millis(MDNS_FAILURE_RETRY - 1);
        driver.tick(late, &[]);
        assert!(ops.borrow().is_empty(), "{:?}", ops.borrow());
        assert_eq!(
            driver.next_deadline(late),
            Some(Deadline::from_millis(MDNS_FAILURE_RETRY)),
            "honouring an overdue timer while failed would spin the host"
        );

        driver.io_mut().expect("running").poll_fails = false;
        driver.tick(Now::from_millis(MDNS_FAILURE_RETRY), &[]);
        assert_eq!(failure_states(&mut driver), [MdnsEvent::Recovered]);
        assert!(ops.borrow().contains(&"send"), "and discovery starts over");
    }

    #[test]
    fn a_failed_refresh_stays_due_until_it_is_retried() {
        let mut io = FakeIo::with_interfaces(1);
        io.refresh_fails = true;
        let mut driver = driver(io);
        let refresh_at = MdnsConfig::default().interface_refresh_ms;
        driver.tick(Now::from_millis(0), &[]);

        driver.tick(Now::from_millis(refresh_at), &[]);
        assert_eq!(
            failure_states(&mut driver),
            vec![MdnsEvent::Failed {
                error: io_failure(MdnsIoOperation::EnumerateInterfaces, None)
            }]
        );

        driver.io_mut().expect("running").refresh_fails = false;
        driver.tick(Now::from_millis(refresh_at + MDNS_FAILURE_RETRY), &[]);
        assert_eq!(
            driver.io().expect("running").refreshes,
            2,
            "the retry repeats the refresh rather than waiting out another interval"
        );
        assert_eq!(failure_states(&mut driver), vec![MdnsEvent::Recovered]);
    }

    #[test]
    fn a_goodbye_that_fails_is_a_final_failure() {
        let mut io = FakeIo::with_interfaces(1);
        io.send_fails.push(InterfaceId::new(1));
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        assert_eq!(failure_states(&mut driver).len(), 1);

        let error = driver
            .shutdown(Now::from_millis(10))
            .expect_err("the goodbye failed");
        assert_eq!(
            failure_states(&mut driver),
            vec![MdnsEvent::Failed { error }],
            "reported even though it repeats the failure already active"
        );

        driver.tick(Now::from_millis(10 + MDNS_FAILURE_RETRY), &[]);
        driver
            .shutdown(Now::from_millis(20 + MDNS_FAILURE_RETRY))
            .expect("a second shutdown is a no-op");
        assert_eq!(driver.poll_event(), None, "and nothing follows it");
    }

    #[test]
    fn a_goodbye_that_fails_does_not_keep_the_others_from_going_out() {
        let mut io = FakeIo::with_interfaces(3);
        io.send_fails.push(InterfaceId::new(1));
        let sent = io.sent.clone();
        let mut driver = driver(io);
        driver
            .shutdown(Now::from_millis(0))
            .expect_err("one goodbye failed");
        assert_eq!(sent.borrow().len(), 2);
    }

    #[test]
    fn a_changed_interface_set_is_given_to_the_agent_and_drops_stale_work() {
        let io = FakeIo::with_interfaces(u32::try_from(MAX_ACTIONS_PER_TICK).expect("fits") + 2);
        let sent = io.sent.clone();
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        assert!(driver.agent.has_actions());

        let announced = sent.borrow().len();
        let refresh_at = MdnsConfig::default().interface_refresh_ms;
        let io = driver.io_mut().expect("still running");
        io.refresh_changes = true;
        io.interfaces.clear();
        driver.tick(Now::from_millis(refresh_at), &[]);

        assert!(
            !driver.agent.has_actions(),
            "work encoded against the old snapshot is dropped, not held"
        );
        assert_eq!(sent.borrow().len(), announced, "and not sent either");
        assert_eq!(driver.io().expect("still running").refreshes, 1);
    }

    #[test]
    fn a_changed_listen_address_drops_work_encoded_before_it() {
        let io = FakeIo::with_interfaces(u32::try_from(MAX_ACTIONS_PER_TICK).expect("fits") + 2);
        let sent = io.sent.clone();
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        assert!(driver.agent.has_actions());
        let announced = sent.borrow().len();

        let addr: Multiaddr = "/ip4/192.168.1.1/udp/4001/quic-v1"
            .parse()
            .expect("test address");
        driver.tick(Now::from_millis(1), &[addr]);
        let MdnsAction::Send { interface, .. } = sent.borrow()[announced];
        assert_eq!(
            interface,
            InterfaceId::new(1),
            "work encoded against the old listen addresses must not be sent after they change"
        );
    }

    #[test]
    fn the_carrier_is_driven_before_reading_and_after_writing() {
        let mut io = FakeIo::with_interfaces(1);
        io.queue(1, CLAIM);
        let ops = io.ops.clone();
        let mut driver = driver(io);

        driver.tick(Now::from_millis(0), &[]);
        let ops = ops.borrow();

        assert_eq!(ops.first(), Some(&"poll"), "{ops:?}");
        assert_eq!(ops.last(), Some(&"poll"), "{ops:?}");
        let first_receive = ops.iter().position(|op| *op == "receive").expect("a read");
        let last_send = ops.iter().rposition(|op| *op == "send").expect("a write");
        assert!(first_receive > 0 && last_send < ops.len() - 1, "{ops:?}");
    }

    #[test]
    fn a_carrier_with_its_own_timers_is_on_the_hosts_timeline() {
        let mut io = FakeIo::with_interfaces(1);
        io.carrier_deadline = Some(Deadline::from_millis(5));
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);

        assert_eq!(
            driver.next_deadline(Now::from_millis(0)),
            Some(Deadline::from_millis(5)),
            "the soonest of everything on the timeline, not just mDNS's own"
        );
    }

    #[test]
    fn deadlines_are_on_the_hosts_timeline_from_the_first_tick() {
        let io = FakeIo::with_interfaces(1);
        let mut driver = driver(io);
        let start = Now::from_millis(50_000);
        driver.tick(start, &[]);

        let refresh_ms = MdnsConfig::default().interface_refresh_ms;
        let first_query = driver.agent.next_deadline(start).expect("armed");
        assert!(first_query < Deadline::from_millis(50_000 + refresh_ms));
        assert_eq!(driver.next_deadline(start), Some(first_query));

        let late = Now::from_millis(first_query.as_millis() + 7_000);
        assert_eq!(driver.next_deadline(late), Some(first_query));

        let refresh_at = 50_000 + refresh_ms;
        driver.tick(Now::from_millis(refresh_at - 1), &[]);
        assert_eq!(driver.io().expect("running").refreshes, 0);
        driver.tick(Now::from_millis(refresh_at), &[]);
        assert_eq!(driver.io().expect("running").refreshes, 1);
    }

    #[test]
    fn a_shutdown_says_every_goodbye_once() {
        let io = FakeIo::with_interfaces(3);
        let sent = io.sent.clone();
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        let announced = sent.borrow().len();

        driver.shutdown(Now::from_millis(10)).expect("goodbye");
        let after_goodbye = sent.borrow().len();
        assert_eq!(
            after_goodbye - announced,
            3,
            "one goodbye per interface: {:?}",
            sent.borrow()
        );
        assert!(!driver.is_active());
        assert_eq!(
            driver.next_deadline(Now::from_millis(10)),
            None,
            "a stopped driver drops off the host's timeline"
        );

        driver
            .shutdown(Now::from_millis(20))
            .expect("a second shutdown is a no-op");
        assert_eq!(
            sent.borrow().len(),
            after_goodbye,
            "a goodbye is said once, not once per call"
        );
    }

    #[test]
    fn a_goodbye_is_driven_out_before_the_carrier_is_let_go() {
        let io = FakeIo::with_interfaces(2);
        let ops = io.ops.clone();
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        ops.borrow_mut().clear();

        driver.shutdown(Now::from_millis(10)).expect("goodbye");
        let ops = ops.borrow();
        assert!(ops.contains(&"send"), "{ops:?}");
        assert_eq!(
            ops.last(),
            Some(&"poll"),
            "the goodbyes are driven out after they are queued: {ops:?}"
        );
    }

    #[test]
    fn a_goodbye_that_did_not_fit_is_driven_out_rather_than_lost() {
        let mut io = FakeIo::with_interfaces(3);
        io.room = Some(3);
        io.room_per_poll = 1;
        let sent = io.sent.clone();
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        let announced = sent.borrow().len();

        driver.shutdown(Now::from_millis(10)).expect("goodbye");
        assert_eq!(
            sent.borrow().len() - announced,
            3,
            "every goodbye still went: {:?}",
            sent.borrow()
        );
    }

    #[test]
    fn an_oversized_goodbye_is_dropped_without_failing_shutdown() {
        let mut io = FakeIo::with_interfaces(1);
        io.max_payload = Some(0);
        let mut driver = driver(io);

        driver
            .shutdown(Now::from_millis(10))
            .expect("an unsendable goodbye is a dropped datagram, not a shutdown failure");
        assert!(!driver.is_active());
    }

    #[test]
    fn a_carrier_that_will_not_drain_does_not_hold_a_shutdown_open() {
        let mut io = FakeIo::with_interfaces(2);
        io.room = Some(0);
        io.room_per_poll = 0;
        let ops = io.ops.clone();
        let mut driver = driver(io);

        let error = driver
            .shutdown(Now::from_millis(10))
            .expect_err("the goodbye never got out");
        assert!(matches!(error, MdnsError::Congested { .. }), "{error:?}");
        assert!(!driver.is_active());
        assert_eq!(
            failure_states(&mut driver),
            vec![MdnsEvent::Failed { error }],
            "a goodbye that never left is a final failure"
        );
        let polls = ops.borrow().iter().filter(|op| **op == "poll").count();
        assert!(
            polls <= (SHUTDOWN_DRAIN_ATTEMPTS + 1) * 2 + 1,
            "the drain is bounded, not a spin: {polls} polls"
        );
    }

    #[test]
    fn a_dropped_driver_still_says_goodbye() {
        let io = FakeIo::with_interfaces(2);
        let sent = io.sent.clone();
        let mut driver = driver(io);
        driver.tick(Now::from_millis(0), &[]);
        let announced = sent.borrow().len();

        drop(driver);
        assert_eq!(
            sent.borrow().len() - announced,
            2,
            "the drop says what a shutdown would have"
        );
    }
}
