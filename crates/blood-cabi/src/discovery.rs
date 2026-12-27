//! Signed beacons, the peer book and mDNS: keys and operations `0x06xx`, event kinds 96 to 111.

use minip2p::DiscoveryEvent;

use crate::batch::Queue;
use crate::lane::Lane;

#[derive(Default)]
pub(crate) struct Discovery;

impl Lane for Discovery {}

/// Queues what the ABI reports for `event`; nothing yet.
pub(crate) fn push_event(_event: DiscoveryEvent, _queue: &mut Queue) {}
