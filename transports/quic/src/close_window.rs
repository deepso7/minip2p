//! A congestion controller that stops limiting a connection once it closes.
//!
//! quinn-proto 0.11 holds a `CONNECTION_CLOSE` back like any other packet
//! while stream data is queued: behind a full congestion window, or the
//! pacer. A closed connection processes no acknowledgements, so a full window
//! never opens again and the peer waits out its idle timeout. RFC 9002
//! section 3 counts only packets with frames besides ACK and
//! `CONNECTION_CLOSE` toward congestion control, so a close is exempt. An
//! unlimited window lifts both checks, and a closed connection sends nothing
//! but closes, so nothing else gains from it.
//!
//! This works around <https://github.com/quinn-rs/quinn/issues/2785>, fixed
//! on quinn's main branch by <https://github.com/quinn-rs/quinn/pull/2787>
//! (0.11.x backport: <https://github.com/quinn-rs/quinn/pull/3062>). Remove
//! this module once the quinn-proto release in use has that fix.

use std::any::Any;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::Instant;

use minip2p_core::Bytes;
use quinn_proto::congestion::{Controller, ControllerFactory, ControllerMetrics};
use quinn_proto::{Connection, RttEstimator, VarInt};

/// Builds `inner`'s controllers, each wrapped in a [`CloseWindow`].
pub(crate) struct CloseWindowFactory {
    inner: Arc<dyn ControllerFactory + Send + Sync>,
}

impl CloseWindowFactory {
    pub(crate) fn new(inner: Arc<dyn ControllerFactory + Send + Sync>) -> Self {
        Self { inner }
    }
}

impl ControllerFactory for CloseWindowFactory {
    fn build(self: Arc<Self>, now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(CloseWindow {
            inner: Arc::clone(&self.inner).build(now, current_mtu),
            closing: Arc::default(),
        })
    }
}

/// `inner`, until its connection closes; then no limit.
pub(crate) struct CloseWindow {
    inner: Box<dyn Controller>,
    /// Shared with every clone: the engine lends its controller only
    /// immutably, so [`lift_limits`] sets this through one.
    closing: Arc<AtomicBool>,
}

impl CloseWindow {
    /// The configured controller.
    #[cfg(test)]
    pub(crate) fn into_inner(self) -> Box<dyn Controller> {
        self.inner
    }
}

/// Closes `conn`, its close exempt from congestion control and pacing. The
/// adapter closes every connection through here.
pub(crate) fn close(conn: &mut Connection, now: Instant, code: VarInt, reason: Bytes) {
    lift_limits(conn);
    conn.close(now, code, reason);
}

/// Exempts what `conn` still sends from congestion control and pacing. Only
/// for a connection that is closing, by [`close`] or by the engine itself.
pub(crate) fn lift_limits(conn: &Connection) {
    if let Ok(window) = conn
        .congestion_state()
        .clone_box()
        .into_any()
        .downcast::<CloseWindow>()
    {
        window.closing.store(true, Ordering::Relaxed);
    }
}

impl Controller for CloseWindow {
    fn on_sent(&mut self, now: Instant, bytes: u64, last_packet_number: u64) {
        self.inner.on_sent(now, bytes, last_packet_number);
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.inner.on_ack(now, sent, bytes, app_limited, rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        self.inner
            .on_end_acks(now, in_flight, app_limited, largest_packet_num_acked);
    }

    fn on_congestion_event(
        &mut self,
        now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.inner
            .on_congestion_event(now, sent, is_persistent_congestion, lost_bytes);
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.inner.on_mtu_update(new_mtu);
    }

    fn window(&self) -> u64 {
        if self.closing.load(Ordering::Relaxed) {
            u64::MAX
        } else {
            self.inner.window()
        }
    }

    fn metrics(&self) -> ControllerMetrics {
        self.inner.metrics()
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(Self {
            inner: self.inner.clone_box(),
            closing: Arc::clone(&self.closing),
        })
    }

    fn initial_window(&self) -> u64 {
        self.inner.initial_window()
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}
