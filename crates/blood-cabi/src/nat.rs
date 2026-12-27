//! AutoNAT, relayed connections and hole punching: keys and operations `0x03xx`, event kinds 48 to 63.

use minip2p::NatEvent;

use crate::batch::Queue;
use crate::lane::Lane;

#[derive(Default)]
pub(crate) struct Nat;

impl Lane for Nat {}

/// Queues what the ABI reports for `event`; nothing yet.
pub(crate) fn push_event(_event: NatEvent, _queue: &mut Queue) {}
