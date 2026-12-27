//! Gossipsub: keys and operations `0x05xx`, event kinds 80 to 95.

use minip2p::GossipsubEvent;

use crate::batch::Queue;
use crate::lane::Lane;

#[derive(Default)]
pub(crate) struct Pubsub;

impl Lane for Pubsub {}

/// Queues what the ABI reports for `event`; nothing yet.
pub(crate) fn push_event(_event: GossipsubEvent, _queue: &mut Queue) {}
