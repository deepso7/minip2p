use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::{String, ToString};
use alloc::vec::Vec;

use crate::dcutr::{
    DCUTR_PROTOCOL_ID, DcutrError, DcutrResponder, DcutrResponderOutput, ResponderEvent,
};
use minip2p_core::platform::Now;
use minip2p_core::{ConnectId, Multiaddr, PeerAddr, PeerId, Protocol};
use minip2p_relay::{ConnectOutcome, HOP_PROTOCOL_ID, HopConnect, HopConnectOutput, RelayError};
use minip2p_transport::{ConnectionId, StreamId};

use crate::acquire::{self, AcquireError, Acquired};
use crate::agent::{ConnectLegs, Shared, StreamInput, StreamRole, reset, send};
use crate::budget::UpgradeBudget;
use crate::config::MAX_DCUTR_ROUNDS;
use crate::events::{NatAction, NatEvent};
use crate::inbound::select_punch_candidates;
use crate::ledger::{Attribution, Claim, DialPurpose, Owner};
use crate::swarm::{BridgeHandoff, BridgeRole, NatSwarm};
use crate::types::{NatError, Path, PromoteError, RelayStage, UpgradeStop};

/// Progress of the relay leg of a connect attempt.
enum RelayLeg {
    /// No relay configured, or the leg was cancelled after a direct win.
    Inactive,
    /// Waiting out the direct leg's head start.
    WaitStagger { until: u64 },
    /// Relay dial issued and/or waiting for `PeerReady` on the relay.
    WaitRelayReady,
    /// HOP stream allocated on `conn`; waiting for multistream negotiation.
    WaitHopReady {
        conn: ConnectionId,
        stream: StreamId,
        hop: HopConnect,
    },
    /// HOP CONNECT sent; waiting for the relay's STATUS response.
    AwaitHopStatus {
        conn: ConnectionId,
        stream: StreamId,
        hop: HopConnect,
    },
    /// Circuit bridged, and the bridge stream on the relay connection `conn`
    /// handed to the circuit transport (see `ConnectAttempt::promoted`).
    Bridged { conn: ConnectionId },
    /// The leg failed; only the direct leg (if any) can still win.
    Failed,
}

/// Per-target relay-leg arbiter: staggered HOP CONNECT, bridge promotion,
/// and DCUtR. Direct candidate racing belongs to the Connection-attempt
/// engine; this machine only tracks a direct establishment so it can report
/// [`Path::Direct`] and upgrade a relayed path.
///
/// The relay leg tries eligible relays one at a time. Each relay gets
/// [`NatConfig::relay_timeout_ms`](crate::NatConfig::relay_timeout_ms),
/// clipped by the attempt's deadline, to carry a usable Relayed path; a
/// relay listed under several addresses splits that across them. Any
/// relay-scoped failure before the circuit carries a path, including a
/// bridge that fails to promote, is reported as
/// [`NatEvent::RelayFailed`] and moves on to the next relay at once; the leg
/// fails with the last relay's error.
///
/// On the Relayed path the reservation holder drives DCUtR. This side
/// answers each round, dials the holder's addresses for one punch window,
/// and settles on the Relayed path once [`MAX_DCUTR_ROUNDS`] rounds failed
/// or an upgrade budget ran out.
///
/// The holder may win the simultaneous open with its own dial, so SYNC
/// also opens this attempt's punch window in the path ledger until the
/// upgrade deadline: the holder's inbound direct connections in it are
/// Punched, even after a direct upgrade ended the attempt (the holder's
/// punch may still replace ours). An attempt that ends without a direct
/// upgrade closes its window at once.
pub(crate) struct ConnectAttempt {
    id: ConnectId,
    peer: PeerId,
    /// The relay currently being tried.
    relay: Option<PeerAddr>,
    /// Relays still to try after `relay`, in order.
    untried: VecDeque<PeerAddr>,
    leg: RelayLeg,
    /// The caller's deadline for the attempt: it bounds relay acquisition
    /// and caps the upgrade budget.
    attempt_deadline: Option<u64>,
    /// Absolute end of the current relay's budget, across all its addresses.
    relay_budget_deadline: u64,
    /// Absolute deadline for the current relay address: the end of its part
    /// of the relay's budget. Armed until the circuit carries a path.
    relay_deadline: Option<u64>,
    /// When the current relay address was started, for timeout diagnostics.
    relay_started_at: u64,
    /// The current round's DCUtR exchange, on the promoted circuit.
    dcutr: Option<DcutrExchange>,
    /// Circuit connection the host adopted the bridge as. Until it carries
    /// a path (see [`Self::handshaking`]), a relay timeout is a
    /// circuit-handshake timeout.
    promoted: Option<ConnectionId>,
    punch_addrs: Vec<Multiaddr>,
    /// Absolute deadline of the current round's punch window.
    punch_deadline: Option<u64>,
    /// The upgrade's limits and round count, armed once the Relayed path is
    /// usable: the start wait, each exchange until SYNC, the whole upgrade.
    budget: Option<UpgradeBudget>,
    /// The best path reported so far and the connection carrying it.
    best: Option<(Path, ConnectionId)>,
    last_error: Option<NatError>,
    done: bool,
}

/// An inbound DCUtR stream and the responder answering it, or the error
/// that kept the responder from being built, reported once the stream
/// carries input.
struct DcutrExchange {
    conn: ConnectionId,
    stream: StreamId,
    responder: Result<DcutrResponder, DcutrError>,
}

impl ConnectAttempt {
    /// Starts the relay leg of an attempt. Never fails immediately: with no
    /// relay the attempt stays inactive until a direct connection lands or
    /// the caller cancels it.
    pub(crate) fn start(
        id: ConnectId,
        peer: PeerId,
        legs: ConnectLegs,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) -> Option<Self> {
        let untried = if legs.allow_relay {
            relay_order(&shared.config.relays, &legs.target_addrs)
        } else {
            VecDeque::new()
        };

        let mut attempt = Self {
            id,
            peer,
            relay: None,
            untried,
            leg: RelayLeg::Inactive,
            attempt_deadline: legs.deadline_ms,
            relay_budget_deadline: 0,
            relay_deadline: None,
            relay_started_at: 0,
            dcutr: None,
            promoted: None,
            punch_addrs: Vec::new(),
            punch_deadline: None,
            budget: None,
            best: None,
            last_error: None,
            done: false,
        };

        if !attempt.untried.is_empty() {
            let stagger = if shared.config.force_relay || !legs.direct_racing {
                0
            } else {
                shared.config.relay_stagger_ms
            };
            if stagger == 0 {
                attempt.try_next_relay(swarm, shared, now);
            } else {
                attempt.leg = RelayLeg::WaitStagger {
                    until: now.monotonic_ms + stagger,
                };
            }
        }

        if attempt.done {
            return None;
        }
        Some(attempt)
    }

    /// Whether `conn_id` is the circuit this attempt promoted.
    pub(crate) fn promotes(&self, conn_id: ConnectionId) -> bool {
        self.promoted == Some(conn_id)
    }

    /// HOP CONNECT sent, and the circuit not yet adopted by the host (which
    /// then counts it itself) nor given up.
    pub(crate) fn holds_circuit_slot(&self) -> bool {
        !self.done
            && self.promoted.is_none()
            && matches!(
                self.leg,
                RelayLeg::AwaitHopStatus { .. } | RelayLeg::Bridged { .. }
            )
    }

    pub(crate) fn is_done(&self) -> bool {
        self.done
    }

    /// Whether an inbound DCUtR stream on `conn_id` starts this attempt's
    /// next round: the holder may run up to [`MAX_DCUTR_ROUNDS`] on the
    /// circuit this attempt promoted, one at a time.
    pub(crate) fn accepts_dcutr(
        &self,
        peer: &PeerId,
        conn_id: ConnectionId,
        shared: &Shared,
    ) -> bool {
        !self.done
            && shared.config.upgrades()
            && &self.peer == peer
            && self.promoted == Some(conn_id)
            && self.dcutr.is_none()
            && self.budget.as_ref().is_some_and(UpgradeBudget::rounds_left)
    }

    /// The holder opened a DCUtR stream: a new round starts. A punch window
    /// still open from the previous round ends here, failed, and its unfinished
    /// dials are aborted.
    pub(crate) fn on_dcutr_stream_opened(
        &mut self,
        conn: ConnectionId,
        stream: StreamId,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        self.dcutr = Some(DcutrExchange {
            conn,
            stream,
            responder: DcutrResponder::new(&shared.punch_candidates()),
        });
        if self.settle_if_budget_spent(swarm, shared, now) {
            return;
        }
        if self.punch_deadline.take().is_some() {
            shared.abort_attempt_dials(self.id, &self.peer, swarm);
            shared.push_event(NatEvent::HolePunchFailed {
                connect_id: self.id,
                attempt: self.rounds(),
                reason: "the remote started the next round".into(),
            });
        }
        if let Some(budget) = self.budget.as_mut() {
            budget.begin_round(now.monotonic_ms);
        }
    }

    pub(crate) fn on_dcutr_stream_input(
        &mut self,
        stream: StreamId,
        input: StreamInput<'_>,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        let Some(conn) = self
            .dcutr
            .as_ref()
            .filter(|exchange| exchange.stream == stream)
            .map(|exchange| exchange.conn)
        else {
            return;
        };
        if self.settle_if_budget_spent(swarm, shared, now) {
            return;
        }
        let exchange_closed = matches!(input, StreamInput::RemoteWriteClosed | StreamInput::Closed);
        if matches!(input, StreamInput::Ready) {
            return;
        }
        let dcutr = match self.dcutr.as_mut().map(|exchange| &mut exchange.responder) {
            Some(Ok(dcutr)) => dcutr,
            Some(Err(error)) => {
                let reason = error.to_string();
                self.fail_round(reason, swarm, shared, now);
                return;
            }
            None => return,
        };
        let fed = match input {
            StreamInput::Data(data) => dcutr.on_data(data),
            StreamInput::RemoteWriteClosed | StreamInput::Closed => dcutr.on_remote_write_closed(),
            StreamInput::Ready => return,
        };
        if let Err(error) = fed {
            self.fail_round(error.to_string(), swarm, shared, now);
            return;
        }
        let mut outputs = Vec::new();
        while let Some(output) = dcutr.poll_output() {
            outputs.push(output);
        }
        for output in outputs {
            match output {
                DcutrResponderOutput::Outbound(data) => {
                    send(swarm, &self.peer, conn, stream, data, now);
                }
                DcutrResponderOutput::Event(ResponderEvent::ConnectReceived {
                    remote_addrs,
                    ..
                }) => {
                    self.punch_addrs = select_punch_candidates(
                        &remote_addrs,
                        &self.peer,
                        shared.config.allow_private_punch_targets,
                    );
                }
                DcutrResponderOutput::Event(ResponderEvent::SyncReceived) => {
                    if let Some(budget) = self.budget.as_mut() {
                        budget.end_exchange();
                        shared.ledger.expect_punches(
                            self.peer,
                            Owner::Attempt(self.id),
                            budget.deadline(),
                        );
                    }
                    self.teardown_dcutr_stream(swarm, shared, now);
                    if self.punch_addrs.is_empty() {
                        self.round_failed(
                            "no dialable remote addresses in DCUtR CONNECT".into(),
                            swarm,
                            shared,
                            now,
                        );
                    } else {
                        self.issue_punch_dials(swarm, shared);
                        self.punch_deadline = self
                            .budget
                            .as_ref()
                            .map(|budget| budget.punch_window_end(now.monotonic_ms));
                    }
                }
            }
        }
        let still_open = self
            .dcutr
            .as_ref()
            .is_some_and(|exchange| exchange.conn == conn && exchange.stream == stream);
        if exchange_closed && still_open {
            self.fail_round("DCUtR stream closed before SYNC".into(), swarm, shared, now);
        }
    }

    /// The current round's exchange failed before SYNC.
    fn fail_round(
        &mut self,
        reason: String,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        self.teardown_dcutr_stream(swarm, shared, now);
        self.round_failed(reason, swarm, shared, now);
    }

    /// The current round ended without a direct connection. The holder
    /// starts the next one; once it has run them all, or the circuit that
    /// carried them is gone, the attempt settles.
    fn round_failed(
        &mut self,
        reason: String,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if let Some(budget) = self.budget.as_mut() {
            budget.end_exchange();
        }
        self.punch_deadline = None;
        shared.abort_attempt_dials(self.id, &self.peer, swarm);
        shared.push_event(NatEvent::HolePunchFailed {
            connect_id: self.id,
            attempt: self.rounds(),
            reason,
        });
        if self.promoted.is_none() {
            let error = self
                .last_error
                .take()
                .unwrap_or(NatError::DialFailed("promoted circuit closed".into()));
            self.fail(error, swarm, shared, now);
        } else if self.rounds() >= MAX_DCUTR_ROUNDS {
            self.settle_relayed(
                UpgradeStop::PunchFailed {
                    rounds: self.rounds(),
                },
                swarm,
                shared,
                now,
            );
        }
    }

    /// Ends the attempt on its Relayed path: the circuit stays, the
    /// upgrade work goes.
    fn settle_relayed(
        &mut self,
        reason: UpgradeStop,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        shared.push_event(NatEvent::FellBackToRelay {
            connect_id: self.id,
            peer: self.peer,
            reason,
        });
        self.release(swarm, shared, now);
    }

    /// `at`, clipped to the attempt's deadline.
    fn clip(&self, at: u64) -> u64 {
        self.attempt_deadline
            .map_or(at, |deadline| deadline.min(at))
    }

    /// DCUtR rounds the holder started on this attempt's circuit.
    fn rounds(&self) -> u32 {
        self.budget.as_ref().map_or(0, UpgradeBudget::rounds)
    }

    /// Earliest pending absolute deadline, for the driver's timer fold-in.
    pub(crate) fn next_deadline(&self) -> Option<u64> {
        if self.done {
            return None;
        }
        let stagger = match self.leg {
            RelayLeg::WaitStagger { until } => Some(until),
            _ => None,
        };
        [
            stagger,
            self.relay_deadline,
            self.punch_deadline,
            self.budget.as_ref().map(UpgradeBudget::next_deadline),
        ]
        .into_iter()
        .flatten()
        .min()
    }

    /// Abandons the attempt silently, cleaning up any held streams and
    /// closing its circuit and punch window.
    pub(crate) fn cancel(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        self.end_without_upgrade(swarm, shared, now);
    }

    /// The host's engine settled the attempt on `kept`: drop everything the
    /// attempt still owns without closing that connection, and emit nothing
    /// more for it. A circuit the attempt promoted that is not `kept` closes.
    /// A direct `kept` is an upgrade, so the punch window stays open.
    pub(crate) fn settled(
        &mut self,
        kept: ConnectionId,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if self.promoted == Some(kept) {
            self.promoted = None;
        }
        if kept.is_circuit() {
            shared
                .ledger
                .end_punches(self.peer, Owner::Attempt(self.id));
        }
        self.teardown_relay_leg(swarm, shared, now);
        self.done = true;
    }

    /// Ends the attempt keeping its circuit: aborts punch dials, resets the
    /// DCUtR stream, and disarms every timer.
    fn release(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        self.promoted = None;
        self.end_without_upgrade(swarm, shared, now);
    }

    /// Ends the attempt with no direct upgrade: everything the relay leg
    /// holds goes, and so does the punch window.
    fn end_without_upgrade(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        self.teardown_relay_leg(swarm, shared, now);
        shared
            .ledger
            .end_punches(self.peer, Owner::Attempt(self.id));
        self.done = true;
    }

    /// What this attempt claims about the establishing circuit `conn_id`:
    /// that it is the one the attempt promoted, Relayed through its relay.
    pub(crate) fn circuit_claim(&self, conn_id: ConnectionId) -> Option<Claim> {
        if self.done || self.promoted != Some(conn_id) {
            return None;
        }
        Some(Claim::Circuit {
            relay: *self.relay_peer()?,
            owner: Owner::Attempt(self.id),
        })
    }

    /// Whether this attempt takes a direct connection to `peer` as its own:
    /// it still waits for a path, or for a better one than its relay, and
    /// the connection is outbound.
    pub(crate) fn direct_claim(&self, peer: &PeerId, outbound: bool) -> Option<Claim> {
        let waiting = matches!(self.best, None | Some((Path::Relayed { .. }, _)));
        (!self.done && outbound && *peer == self.peer && waiting).then_some(Claim::Direct(self.id))
    }

    /// A connection to the target established, attributed by the ledger
    /// (`None` for a circuit no machine claimed). Returns whether the
    /// attempt took it, announcing its path itself.
    pub(crate) fn on_connection_established(
        &mut self,
        peer: &PeerId,
        conn_id: ConnectionId,
        attribution: Option<&Attribution>,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) -> bool {
        if self.done || *peer != self.peer {
            return false;
        }
        let Some(attribution) = attribution else {
            return false;
        };
        if let Path::Relayed { .. } = attribution.path {
            if self.promoted != Some(conn_id) {
                return false;
            }
            self.relay_deadline = None;
            self.announce_relay_path(conn_id, shared, now);
            if shared.config.force_relay {
                self.done = true;
            }
            return true;
        }
        let path = attribution.path;
        match &self.best {
            None => {
                self.best = Some((path, conn_id));
                shared.push_event(NatEvent::PathEstablished {
                    connect_id: self.id,
                    peer: self.peer,
                    path,
                });
            }
            Some((Path::Relayed { .. }, _)) => {
                let (from, old_conn_id) = self
                    .best
                    .replace((path, conn_id))
                    .expect("checked Some above");
                shared.push_event(NatEvent::PathUpgraded {
                    connect_id: self.id,
                    peer: self.peer,
                    from,
                    to: path,
                    old_conn_id,
                    new_conn_id: conn_id,
                });
            }
            Some(_) => return false,
        }
        self.punch_deadline = None;
        self.teardown_relay_leg(swarm, shared, now);
        self.done = true;
        true
    }

    /// The target's connection `old` was replaced by `new` while the peer
    /// stays connected. Called after `new` was applied, so a direct `new`
    /// already settled the attempt. When `old` was the circuit this attempt
    /// promoted and `new` is another circuit, the attempt carries on over
    /// `new`: a punch in flight may still upgrade it, and otherwise it falls
    /// back to relay as usual. A DCUtR exchange lived on `old` and ends.
    ///
    /// When `new_owned` (another attempt or an inbound circuit promoted
    /// `new`), `new` stays its owner's and this attempt ends on the relayed
    /// path it already reported. Otherwise the ledger already attributed
    /// `new` to this attempt's relayed path (see [`Self::circuit_claim`]),
    /// so adopting it reports no new path event.
    #[expect(
        clippy::too_many_arguments,
        reason = "the replacement's two connections plus the call context"
    )]
    pub(crate) fn on_target_replaced(
        &mut self,
        peer: &PeerId,
        old: ConnectionId,
        new: ConnectionId,
        new_owned: bool,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if self.done || *peer != self.peer || self.promoted != Some(old) {
            return;
        }
        self.promoted = (!new_owned).then_some(new);
        if !new_owned && let Some((_, path_conn)) = self.best.as_mut() {
            *path_conn = new;
        }
        if new_owned {
            let reason = "another attempt's circuit took over the peer's connection".into();
            self.settle_relayed(UpgradeStop::Aborted { reason }, swarm, shared, now);
        } else if self.dcutr.is_some() {
            self.fail_round("DCUtR circuit was replaced".into(), swarm, shared, now);
        }
    }

    pub(crate) fn on_connection_closed(
        &mut self,
        peer: &PeerId,
        conn_id: ConnectionId,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if self.done {
            return;
        }
        if self.promoted == Some(conn_id) {
            let error = NatError::DialFailed("promoted circuit closed".into());
            if self.best.is_none() {
                self.fail_bridge(error, swarm, shared, now);
                return;
            }
            self.promoted = None;
            self.leg = RelayLeg::Failed;
            if self.punch_deadline.is_some() {
                self.last_error = Some(error);
                return;
            }
            self.fail(error, swarm, shared, now);
            return;
        }
        if !self.is_relay_peer(peer) {
            return;
        }
        match self.leg {
            RelayLeg::WaitHopReady { conn, stream, .. }
            | RelayLeg::AwaitHopStatus { conn, stream, .. }
                if conn == conn_id =>
            {
                shared.release_stream(conn, stream);
                self.leg = RelayLeg::Failed;
                self.fail_relay_leg(
                    NatError::DialFailed("relay connection closed".into()),
                    swarm,
                    shared,
                    now,
                );
            }
            RelayLeg::Bridged { conn, .. } if conn == conn_id => self.on_bridge_lost(),
            _ => {}
        }
    }

    /// `PeerReady(conn)` for `peer`: a leg waiting on that relay opens its
    /// HOP stream when `conn` is still the relay's ready connection.
    pub(crate) fn on_peer_ready(
        &mut self,
        peer: &PeerId,
        conn: ConnectionId,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if self.done || !matches!(self.leg, RelayLeg::WaitRelayReady) || !self.is_relay_peer(peer) {
            return;
        }
        if let Some(result) = acquire::on_ready(peer, conn, HOP_PROTOCOL_ID, swarm, now) {
            self.on_acquired(result, swarm, shared, now);
        }
    }

    /// The target identified itself on the circuit carrying the Relayed
    /// path. A target that does not offer DCUtR never starts a round, so
    /// the attempt settles Relayed now rather than at the start timeout.
    pub(crate) fn on_target_ready(
        &mut self,
        peer: &PeerId,
        conn: ConnectionId,
        protocols: &[String],
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        let waiting = !self.done
            && &self.peer == peer
            && self.promoted == Some(conn)
            && self
                .budget
                .as_ref()
                .is_some_and(UpgradeBudget::awaiting_first_round);
        if waiting && !protocols.iter().any(|p| p == DCUTR_PROTOCOL_ID) {
            self.settle_relayed(UpgradeStop::Unsupported, swarm, shared, now);
        }
    }

    /// A shared session dial toward this attempt's relay — owned by another
    /// machine — failed while this attempt was waiting on it. Re-issue the
    /// dial: nothing else re-enters the relay leg, so waiting out the leg
    /// deadline would forfeit the relay path over a dial that already
    /// failed. The pending-dial gate collapses simultaneous re-dials from
    /// several waiters back into one.
    pub(crate) fn on_session_dial_failed(
        &mut self,
        peer: &PeerId,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if self.done || !self.is_relay_peer(peer) {
            return;
        }
        self.redrive_relay_leg(swarm, shared, now);
    }

    /// Re-issues the relay dial when the leg waits on a connection that no
    /// longer has a dial in flight — the shared dial failed, or its owner
    /// stalled and the entry expired. No-op while a dial is still pending,
    /// once the relay is connected, and past the leg's own deadline (the
    /// tick is about to fail the leg; a fresh dial would only gate other
    /// machines on a connection nobody is waiting for).
    fn redrive_relay_leg(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        if self.done || !matches!(self.leg, RelayLeg::WaitRelayReady) {
            return;
        }
        if self
            .relay_deadline
            .is_none_or(|deadline| now.monotonic_ms >= deadline)
        {
            return;
        }
        let Some(relay) = self.relay.clone() else {
            return;
        };
        if acquire::can_become_ready(relay.peer_id(), swarm, shared, now) {
            return;
        }
        let deadline_ms = shared.config.relay_timeout_ms;
        let purpose = DialPurpose::Relay(self.id, relay.clone());
        if let Err(reason) = shared.session_dial(swarm, purpose, relay, now, deadline_ms) {
            self.fail_relay_leg(NatError::DialFailed(reason), swarm, shared, now);
        }
    }

    /// A dial of this attempt failed after it was admitted (or its parked
    /// name could not be resolved).
    pub(crate) fn on_dial_failed(
        &mut self,
        purpose: &DialPurpose,
        reason: String,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if self.done {
            return;
        }
        match purpose {
            DialPurpose::Relay(_, dialed)
                if matches!(self.leg, RelayLeg::WaitRelayReady)
                    && self.relay.as_ref() == Some(dialed)
                    && swarm.connection(dialed.peer_id()).is_none() =>
            {
                self.fail_relay_leg(NatError::DialFailed(reason), swarm, shared, now);
            }
            DialPurpose::Relay(_, dialed) if self.is_relay_peer(dialed.peer_id()) => {
                self.redrive_relay_leg(swarm, shared, now);
            }
            _ => {}
        }
    }

    /// Applies one step of the HOP stream acquisition.
    fn on_acquired(
        &mut self,
        result: Result<Acquired, AcquireError>,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if let Err(error) = self.take_acquired(result, swarm, shared, now) {
            self.fail_relay_leg(error, swarm, shared, now);
        }
    }

    /// Records an acquisition step, returning the leg's error if it failed.
    fn take_acquired(
        &mut self,
        result: Result<Acquired, AcquireError>,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) -> Result<(), NatError> {
        match result {
            Ok(Acquired::Waiting) => self.leg = RelayLeg::WaitRelayReady,
            Ok(Acquired::Opened(conn, stream)) => {
                if let Some(relay_peer) = self.relay_peer().cloned() {
                    match HopConnect::new(self.peer.to_bytes()) {
                        Ok(hop) => {
                            let role = StreamRole::HopConnect(self.id);
                            shared.own_stream(&relay_peer, conn, stream, role);
                            self.leg = RelayLeg::WaitHopReady { conn, stream, hop };
                        }
                        Err(error) => {
                            reset(swarm, &relay_peer, conn, stream, now);
                            return Err(NatError::Protocol(error.to_string()));
                        }
                    }
                }
            }
            Err(AcquireError::Dial(reason)) => return Err(NatError::DialFailed(reason)),
            Err(AcquireError::Unsupported) => {
                return Err(NatError::Protocol(
                    "relay does not advertise the HOP protocol".into(),
                ));
            }
            Err(AcquireError::Open(reason)) => {
                return Err(NatError::Protocol(format!(
                    "opening HOP stream failed: {reason}"
                )));
            }
        }
        Ok(())
    }

    pub(crate) fn on_stream_input(
        &mut self,
        stream: StreamId,
        input: StreamInput<'_>,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if self.done {
            return;
        }
        match (&self.leg, input) {
            (RelayLeg::WaitHopReady { stream: s, .. }, StreamInput::Ready) if *s == stream => {
                self.flush_hop_connect(swarm, shared, now);
            }
            (RelayLeg::AwaitHopStatus { stream: s, .. }, StreamInput::Data(data))
                if *s == stream =>
            {
                self.on_hop_input(|hop| hop.on_data(data), swarm, shared, now);
            }
            (
                RelayLeg::WaitHopReady { stream: s, .. }
                | RelayLeg::AwaitHopStatus { stream: s, .. },
                StreamInput::RemoteWriteClosed,
            ) if *s == stream => {
                self.on_hop_input(HopConnect::on_remote_write_closed, swarm, shared, now);
            }
            (_, StreamInput::Closed) => {
                self.on_stream_closed(stream, swarm, shared, now);
            }
            _ => {}
        }
    }

    pub(crate) fn on_tick(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        if self.done {
            return;
        }

        if let RelayLeg::WaitStagger { until } = self.leg
            && now.monotonic_ms >= until
        {
            self.try_next_relay(swarm, shared, now);
        }

        if let Some(deadline) = self.relay_deadline
            && now.monotonic_ms >= deadline
        {
            self.on_relay_timeout(deadline, swarm, shared, now);
        }

        self.redrive_relay_leg(swarm, shared, now);

        if self.settle_if_budget_spent(swarm, shared, now) {
            return;
        }

        if let Some(deadline) = self.punch_deadline
            && now.monotonic_ms >= deadline
        {
            self.punch_deadline = None;
            self.round_failed(
                "hole punch window elapsed without a direct connection".into(),
                swarm,
                shared,
                now,
            );
        }
    }

    /// Settles on the Relayed path when an upgrade budget ran out by `now`.
    fn settle_if_budget_spent(
        &mut self,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) -> bool {
        if self.done || self.promoted.is_none() {
            return false;
        }
        let Some(stop) = self
            .budget
            .as_ref()
            .and_then(|budget| budget.due(now.monotonic_ms))
        else {
            return false;
        };
        self.settle_relayed(stop, swarm, shared, now);
        true
    }

    /// The current relay address ran out its budget in whatever step it
    /// was in.
    fn on_relay_timeout(
        &mut self,
        deadline: u64,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        let stage = match self.leg {
            RelayLeg::WaitHopReady { .. } => RelayStage::HopNegotiation,
            RelayLeg::AwaitHopStatus { .. } => RelayStage::HopStatus,
            _ if self.handshaking() => RelayStage::CircuitHandshake,
            _ => RelayStage::RelayDial,
        };
        let error = NatError::Timeout {
            stage,
            relay: self.relay_peer().cloned(),
            elapsed_ms: now.monotonic_ms.saturating_sub(self.relay_started_at),
            budget_ms: deadline.saturating_sub(self.relay_started_at),
        };
        if self.handshaking() {
            if let Some(conn_id) = self.promoted.take() {
                shared.push_action(NatAction::CloseConnection { conn_id });
            }
            self.fail_bridge(error, swarm, shared, now);
        } else {
            self.fail_relay_leg(error, swarm, shared, now);
        }
    }

    /// Starts on the next untried relay entry. A relay reached for the first
    /// time gets [`NatConfig::relay_timeout_ms`](crate::NatConfig::relay_timeout_ms)
    /// (clipped by the attempt's deadline); its addresses split what is left
    /// of that. Callers check that one is left.
    ///
    /// Entries that fail at once (a refused dial or open) move straight on
    /// to the next one in this loop, so stack use stays flat however many
    /// relay addresses the host configured.
    fn try_next_relay(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        loop {
            let Some(relay) = self.untried.pop_front() else {
                return;
            };
            let relay_peer = *relay.peer_id();
            if !self.is_relay_peer(&relay_peer) {
                self.relay_budget_deadline =
                    self.clip(now.monotonic_ms + shared.config.relay_timeout_ms);
            }
            let addrs_left = 1 + self
                .untried
                .iter()
                .take_while(|entry| entry.peer_id() == &relay_peer)
                .count() as u64;
            let budget_left = self.relay_budget_deadline.saturating_sub(now.monotonic_ms);
            self.relay_deadline = Some(now.monotonic_ms + budget_left / addrs_left);
            self.relay_started_at = now.monotonic_ms;
            self.relay = Some(relay.clone());

            let purpose = DialPurpose::Relay(self.id, relay.clone());
            let deadline_ms = shared.config.relay_timeout_ms;
            let result = acquire::start(
                &relay,
                HOP_PROTOCOL_ID,
                purpose,
                deadline_ms,
                swarm,
                shared,
                now,
            );
            let Err(error) = self.take_acquired(result, swarm, shared, now) else {
                shared.push_event(NatEvent::RelayStarted {
                    connect_id: self.id,
                    relay,
                });
                return;
            };
            if !self.retire_relay(error, swarm, shared, now) {
                self.fail_if_no_legs_remain(swarm, shared, now);
                return;
            }
        }
    }

    /// The HOP stream finished multistream negotiation: reserve a circuit
    /// slot, then send CONNECT.
    ///
    /// The circuit limit is local, so no other relay would fare better: a
    /// full table fails the whole leg.
    fn flush_hop_connect(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        let Some(relay_peer) = self.relay_peer().cloned() else {
            return;
        };
        if !shared.reserve_circuit(swarm) {
            self.untried.clear();
            let error = NatError::ResourceExhausted {
                resource: "circuits",
            };
            self.fail_relay_leg(error, swarm, shared, now);
            return;
        }
        match core::mem::replace(&mut self.leg, RelayLeg::Inactive) {
            RelayLeg::WaitHopReady {
                conn,
                stream,
                mut hop,
            } => {
                while let Some(output) = hop.poll_output() {
                    if let HopConnectOutput::Outbound(data) = output {
                        send(swarm, &relay_peer, conn, stream, data, now);
                    }
                }
                self.leg = RelayLeg::AwaitHopStatus { conn, stream, hop };
            }
            other => self.leg = other,
        }
    }

    /// Feeds the HOP CONNECT machine (response data or the remote's
    /// half-close) and applies what it decides.
    fn on_hop_input(
        &mut self,
        feed: impl FnOnce(&mut HopConnect) -> Result<(), RelayError>,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        let (RelayLeg::WaitHopReady { conn, stream, hop }
        | RelayLeg::AwaitHopStatus { conn, stream, hop }) = &mut self.leg
        else {
            return;
        };
        let (conn, stream) = (*conn, *stream);
        let fed = feed(hop).map(|()| {
            let mut outputs = Vec::new();
            while let Some(output) = hop.poll_output() {
                outputs.push(output);
            }
            outputs
        });
        let outputs = match fed {
            Ok(outputs) => outputs,
            Err(e) => {
                let reason = e.to_string();
                self.fail_relay_leg(NatError::Protocol(reason), swarm, shared, now);
                return;
            }
        };
        let mut pending_data = Vec::new();
        for output in &outputs {
            if let HopConnectOutput::BridgeData(bytes) = output {
                pending_data.extend_from_slice(bytes);
            }
        }
        for output in outputs {
            match output {
                HopConnectOutput::Outbound(data) => {
                    if let Some(relay_peer) = self.relay_peer().cloned() {
                        send(swarm, &relay_peer, conn, stream, data, now);
                    }
                }
                HopConnectOutput::Outcome(ConnectOutcome::Bridged { .. }) => {
                    let pending_data = core::mem::take(&mut pending_data);
                    self.on_bridged(conn, stream, pending_data, swarm, shared, now);
                }
                HopConnectOutput::Outcome(ConnectOutcome::Refused { status, reason }) => {
                    self.fail_relay_leg(
                        NatError::RelayRefused(format!("{status:?}: {reason}")),
                        swarm,
                        shared,
                        now,
                    );
                    return;
                }
                HopConnectOutput::BridgeData(_) => {}
            }
        }
    }

    /// The relay bridged the circuit: hand the raw pipe to the circuit
    /// transport, with `pending_data` coalesced behind STATUS:OK, for Noise
    /// and Yamux. DCUtR runs later on the established circuit connection.
    fn on_bridged(
        &mut self,
        conn: ConnectionId,
        stream: StreamId,
        pending_data: Vec<u8>,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if !matches!(self.leg, RelayLeg::AwaitHopStatus { .. }) {
            return;
        }
        let Some(relay) = self.relay_peer().cloned() else {
            return;
        };
        shared.release_stream(conn, stream);
        self.leg = RelayLeg::Bridged { conn };
        let handoff = BridgeHandoff {
            inner_conn: conn,
            stream_id: stream,
            relay,
            remote_peer: self.peer,
            role: BridgeRole::Initiator,
            pending_data,
            unsent_data: Vec::new(),
            remote_write_closed: false,
        };
        match swarm.promote_bridge(handoff, now.monotonic_ms) {
            Ok(conn_id) => self.promoted = Some(conn_id),
            Err(PromoteError::PeerAlreadyDirect) => {
                self.leg = RelayLeg::Failed;
                self.relay_deadline = None;
            }
            Err(error) => {
                self.fail_bridge(NatError::Protocol(error.to_string()), swarm, shared, now);
            }
        }
    }

    fn issue_punch_dials(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared) {
        for addr in &self.punch_addrs {
            let Ok(peer_addr) = PeerAddr::new(addr.clone(), self.peer) else {
                continue;
            };
            let _refused = shared.start_dial(swarm, DialPurpose::Punch(self.id), &peer_addr);
        }
    }

    /// The circuit `conn_id` carries the attempt's first path; the upgrade
    /// budgets start counting.
    fn announce_relay_path(&mut self, conn_id: ConnectionId, shared: &mut Shared, now: Now) {
        if self.best.is_some() {
            return;
        }
        let Some(relay) = self.relay_peer().cloned() else {
            return;
        };
        let path = Path::Relayed { relay };
        self.best = Some((path, conn_id));
        if shared.config.upgrades() {
            self.budget = Some(
                UpgradeBudget::arm(now.monotonic_ms, &shared.config, self.attempt_deadline)
                    .awaiting_start(&shared.config),
            );
        }
        shared.push_event(NatEvent::PathEstablished {
            connect_id: self.id,
            peer: self.peer,
            path,
        });
    }

    fn on_stream_closed(
        &mut self,
        stream: StreamId,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        match self.leg {
            RelayLeg::WaitHopReady { stream: s, .. }
            | RelayLeg::AwaitHopStatus { stream: s, .. }
                if s == stream =>
            {
                self.fail_relay_leg(
                    NatError::Protocol("HOP stream closed before the circuit was bridged".into()),
                    swarm,
                    shared,
                    now,
                );
            }
            _ => {}
        }
    }

    /// The relay connection carrying the bridge closed. The adopted circuit
    /// still finishes or times out its handshake, which settles the relay;
    /// if punch windows are already running, the punch itself may still
    /// succeed via `ConnectionEstablished`, and the window deadline settles
    /// the rest.
    fn on_bridge_lost(&mut self) {
        self.leg = RelayLeg::Failed;
        self.last_error = Some(NatError::DialFailed(
            "relay bridge lost before the attempt settled".into(),
        ));
    }

    /// The bridge failed before the circuit carried a path. Forgets the
    /// circuit and fails the relay like any other relay-scoped failure,
    /// so the leg moves on while it has relays and time left.
    fn fail_bridge(
        &mut self,
        error: NatError,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        self.promoted = None;
        self.fail_relay_leg(error, swarm, shared, now);
    }

    /// The current relay failed: move on to the next one while the attempt
    /// has time left, otherwise fail the leg with `error`.
    fn fail_relay_leg(
        &mut self,
        error: NatError,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) {
        if self.retire_relay(error, swarm, shared, now) {
            self.try_next_relay(swarm, shared, now);
        } else {
            self.fail_if_no_legs_remain(swarm, shared, now);
        }
    }

    /// Ends the current relay entry with `error`, reporting it as
    /// [`NatEvent::RelayFailed`]. `true` when another entry is left to try
    /// within the attempt's deadline.
    ///
    /// Other addresses of the same relay stay eligible only while the relay
    /// is unreached: once connected, every entry for it would reuse that
    /// connection and repeat the same failure.
    fn retire_relay(
        &mut self,
        error: NatError,
        swarm: &mut dyn NatSwarm,
        shared: &mut Shared,
        now: Now,
    ) -> bool {
        if let Some(relay_peer) = self.relay_peer().cloned()
            && swarm.connection(&relay_peer).is_some()
        {
            self.untried.retain(|relay| relay.peer_id() != &relay_peer);
        }
        if let RelayLeg::WaitHopReady { conn, stream, .. }
        | RelayLeg::AwaitHopStatus { conn, stream, .. } = self.leg
        {
            shared.reset_owned_stream(swarm, conn, stream, now);
        }
        self.leg = RelayLeg::Failed;
        self.relay_deadline = None;
        if let Some(relay) = self.relay.clone() {
            shared.push_event(NatEvent::RelayFailed {
                connect_id: self.id,
                relay,
                error: error.clone(),
            });
        }
        self.last_error = Some(error);
        !self.untried.is_empty()
            && self
                .attempt_deadline
                .is_none_or(|deadline| now.monotonic_ms < deadline)
    }

    fn fail_if_no_legs_remain(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        let relay_leg_dead = matches!(self.leg, RelayLeg::Failed);
        if self.best.is_none() && relay_leg_dead && !self.done {
            let error = self.last_error.take().unwrap_or(NatError::NoPathAvailable);
            self.fail(error, swarm, shared, now);
        }
    }

    fn fail(&mut self, error: NatError, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        self.end_without_upgrade(swarm, shared, now);
        shared.push_event(NatEvent::ConnectFailed {
            connect_id: self.id,
            peer: self.peer,
            error,
        });
    }

    /// Cancels whatever the relay leg is doing and resets any stream it
    /// still holds (including a bridge the application was told about — the
    /// caller emits the explaining event first).
    fn teardown_relay_leg(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        shared.abort_attempt_dials(self.id, &self.peer, swarm);
        self.teardown_dcutr_stream(swarm, shared, now);
        if let RelayLeg::WaitHopReady { conn, stream, .. }
        | RelayLeg::AwaitHopStatus { conn, stream, .. } = self.leg
        {
            shared.reset_owned_stream(swarm, conn, stream, now);
        }
        self.leg = RelayLeg::Inactive;
        self.relay_deadline = None;
        self.punch_deadline = None;
        if let Some(conn_id) = self.promoted.take() {
            shared.push_action(NatAction::CloseConnection { conn_id });
        }
    }

    fn teardown_dcutr_stream(&mut self, swarm: &mut dyn NatSwarm, shared: &mut Shared, now: Now) {
        if let Some(exchange) = self.dcutr.take() {
            shared.reset_owned_stream(swarm, exchange.conn, exchange.stream, now);
        }
    }

    /// The promoted circuit has not carried a path yet: its secure-mux
    /// handshake is still running under the relay's budget.
    fn handshaking(&self) -> bool {
        self.promoted.is_some() && self.best.is_none()
    }

    fn relay_peer(&self) -> Option<&PeerId> {
        self.relay.as_ref().map(PeerAddr::peer_id)
    }

    fn is_relay_peer(&self, peer: &PeerId) -> bool {
        self.relay_peer() == Some(peer)
    }
}

/// The relay entries a leg tries, in order: configured relays that
/// `target_addrs` name in a `/p2p/<relay>/p2p-circuit` address first, then
/// the rest; each in config order and once. A relay listed under several
/// addresses keeps every entry, grouped at its first position, so an
/// unreachable address falls through to the next one within the relay's
/// share (see [`ConnectAttempt::try_next_relay`]).
fn relay_order(relays: &[PeerAddr], target_addrs: &[Multiaddr]) -> VecDeque<PeerAddr> {
    let reachable_through = |relay: &PeerId| {
        target_addrs.iter().any(|addr| {
            addr.protocols().windows(2).any(
                |pair| matches!(pair, [Protocol::P2p(id), Protocol::P2pCircuit] if id == relay),
            )
        })
    };
    let (hinted, rest): (Vec<_>, Vec<_>) = relays
        .iter()
        .partition(|relay| reachable_through(relay.peer_id()));
    let ordered: Vec<&PeerAddr> = hinted.into_iter().chain(rest).collect();
    let mut order: VecDeque<PeerAddr> = VecDeque::new();
    for relay in &ordered {
        if order.iter().any(|seen| seen.peer_id() == relay.peer_id()) {
            continue;
        }
        for entry in ordered.iter().filter(|e| e.peer_id() == relay.peer_id()) {
            if !order.contains(entry) {
                order.push_back((*entry).clone());
            }
        }
    }
    order
}
