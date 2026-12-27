//! The relay server and its mesh: keys and operations `0x04xx`, event kinds 64 to 79.

use minip2p::RelayServerEvent;

use crate::batch::Queue;
use crate::lane::Lane;

#[derive(Default)]
pub(crate) struct RelayServer;

impl Lane for RelayServer {}

/// Queues what the ABI reports for `event`; nothing yet.
pub(crate) fn push_event(_event: RelayServerEvent, _queue: &mut Queue) {}
