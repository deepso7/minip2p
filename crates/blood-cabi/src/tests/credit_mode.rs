//! A protocol that turns manual while a stream of it is ready in the endpoint
//! and not reported yet. The test carries the packets and sets the clock.

use super::configured::Config;
use super::portable::deliver;
use super::*;
use crate::control::{ADD_PROTOCOL, PROTOCOL_WITH};
use crate::portable::{ADDRESS, SET_CLOCK};
use crate::transport::LISTEN;
use crate::wire::Encoder;

const AUTO: &str = "/auto/1";

struct Link {
    client: Node,
    server: Node,
    now: u64,
}

impl Link {
    /// A server that takes one inbound stream at a time and acknowledges it.
    fn open() -> Self {
        let node = |address: &str, limit: Option<u32>| {
            let mut protocol = Encoder::default();
            protocol.str(AUTO).bool(true).option(limit, |out, limit| {
                out.u32(limit);
            });
            Config::default()
                .with(ADDRESS, format!("{address}/24"))
                .with(LISTEN, format!("/ip4/{address}/tcp/4001"))
                .with(PROTOCOL_WITH, protocol.as_slice())
                .open()
                .expect("open")
        };
        Self {
            client: node("10.0.0.1", None),
            server: node("10.0.0.2", Some(1)),
            now: 0,
        }
    }

    /// Drives both for a while and returns the events of each.
    fn run(&mut self) -> (Vec<Event>, Vec<Event>) {
        let (mut client, mut server) = (Vec::new(), Vec::new());
        for _ in 0..500 {
            self.now += 1;
            for node in [&self.client, &self.server] {
                node.call(SET_CLOCK, &self.now.to_le_bytes(), 0)
                    .expect("clock");
            }
            client.extend(self.client.drain(4096));
            server.extend(self.server.drain(4096));
            deliver(&self.client, &self.server);
            deliver(&self.server, &self.client);
        }
        (client, server)
    }

    /// Opens a stream, sends on it, and returns its id and the server's events.
    fn stream(&mut self, conn: u64) -> (u64, Vec<Event>) {
        let stream = self.client.open_stream(conn);
        let mut server = self.run().1;
        assert_eq!(host::send(self.client.handle, conn, stream, b"hello"), 5);
        server.extend(self.run().1);
        (stream, server)
    }
}

fn streams(events: &[Event], kind: u32) -> Vec<(u64, u64)> {
    let events = events.iter().filter(|event| event.kind == kind);
    events.map(|event| (event.conn, event.stream)).collect()
}

#[test]
fn a_stream_promoted_by_a_reset_stays_automatic_when_its_protocol_turns_manual() {
    let mut link = Link::open();
    link.client.dial(&link.server.address());
    let (events, _) = link.run();
    let settled = events.iter().find(|event| event.kind == 8);
    let conn = settled.expect("settled").conn;
    let (_, events) = link.stream(conn);
    let first = streams(&events, 2)[0];
    let (_, events) = link.stream(conn);
    assert_eq!(streams(&events, 2), [], "it waits for the first");

    let server = link.server.handle;
    assert_eq!(host::reset(server, first.0, first.1), 0);
    let mut manual = Encoder::default();
    manual.str(AUTO).bool(false);
    let changed = link.server.call(ADD_PROTOCOL, manual.as_slice(), 0);
    assert_eq!(changed, Ok(Vec::new()));

    let (_, events) = link.run();
    let promoted = streams(&events, 2)[0];
    assert_eq!(streams(&events, 3), [promoted]);
    assert_eq!(host::credit_entries(server), Ok((0, 1)), "no debt");

    assert_eq!(host::reset(server, promoted.0, promoted.1), 0);
    assert_eq!(host::credit_entries(server), Ok((0, 0)), "nothing stale");

    let (_, events) = link.stream(conn);
    let later = streams(&events, 2)[0];
    assert_eq!(host::credit_entries(server), Ok((1, 0)), "manual by now");
    assert_eq!(host::consumed(server, later.0, later.1, 5), 0);
    assert_eq!(host::credit_entries(server), Ok((0, 0)));
}
