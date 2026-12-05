//! Scripted housekeeping tests: AutoNAT confidence aggregation and relay
//! reservation lifecycle, with a fake clock and no I/O.

mod common;

use common::*;
use minip2p_swarm::ConnectionCloseReason;

use minip2p_core::{PeerAddr, PeerId};
use minip2p_nat::autonat::{
    AUTONAT_PROTOCOL_ID, AutoNatServer, AutoNatServerOutput, ResponseStatus,
};
use minip2p_nat::{
    Deadline, MAX_RESERVATION_RETRY_BACKOFF_MS, NatConfig, NatEvent, NatSwarm, Now,
    ReachabilityState, ReservationPolicy,
};
use minip2p_relay::{HOP_PROTOCOL_ID, Status};
use minip2p_swarm::SwarmEvent;
use minip2p_transport::{Bytes, ConnectionId, StreamId, TransportError};

const SERVER_ADDR: &str = "/ip4/203.0.113.50/udp/4001/quic-v1";
const RELAY2_TRANSPORT_ADDR: &str = "/ip4/203.0.113.2/udp/4001/quic-v1";

struct Hk {
    agent: Node,
    relay: PeerId,
    relay2: PeerId,
    server: PeerId,
    server2: PeerId,
    /// Every configured AutoNAT server, `server` and `server2` first.
    servers: Vec<PeerId>,
}

/// How a scripted AutoNAT server answers a probe.
enum Answer<'a> {
    Public(&'a [minip2p_core::Multiaddr]),
    DialError,
    DialRefused,
}

/// The `index`th AutoNAT server's peer id and transport address.
fn autonat_server(index: usize) -> (PeerId, String) {
    let peer_id = match index {
        0 => peer(b"autonat-server"),
        1 => peer(b"autonat-server-2"),
        _ => peer(format!("autonat-server-{}", index + 1).as_bytes()),
    };
    (
        peer_id,
        format!("/ip4/203.0.113.{}/udp/4001/quic-v1", 50 + index),
    )
}

fn build(policy: ReservationPolicy, relay_count: usize, server_count: usize) -> Hk {
    build_with_config(policy, relay_count, server_count, |_| {})
}

fn build_with_config(
    policy: ReservationPolicy,
    relay_count: usize,
    server_count: usize,
    configure: impl FnOnce(&mut NatConfig),
) -> Hk {
    let relay = peer(b"relay-peer");
    let relay2 = peer(b"relay-peer-2");
    let servers: Vec<PeerId> = (0..server_count)
        .map(|index| autonat_server(index).0)
        .collect();
    let (server, server2) = (autonat_server(0).0, autonat_server(1).0);

    let mut relays = Vec::new();
    if relay_count >= 1 {
        relays.push(
            PeerAddr::new(maddr(RELAY_TRANSPORT_ADDR), relay).expect("valid relay peer address"),
        );
    }
    if relay_count >= 2 {
        relays.push(
            PeerAddr::new(maddr(RELAY2_TRANSPORT_ADDR), relay2)
                .expect("valid second relay peer address"),
        );
    }
    let autonat_servers = (0..server_count)
        .map(|index| {
            let (peer_id, addr) = autonat_server(index);
            PeerAddr::new(maddr(&addr), peer_id).expect("valid AutoNAT server peer address")
        })
        .collect();

    let mut config = NatConfig {
        reservation_policy: policy,
        relays,
        autonat_servers,
        ..NatConfig::default()
    };
    configure(&mut config);
    let mut agent = Node::new(peer(b"local-peer"), config);
    agent.set_listen_addrs(&[maddr(LISTEN_ADDR)]);
    Hk {
        agent,
        relay,
        relay2,
        server,
        server2,
        servers,
    }
}

impl Hk {
    /// Connection established + PeerReady advertising `protocols`.
    fn session_ready(&mut self, peer: &PeerId, protocols: &[&str], now: Now) {
        self.agent.handle_event(
            &SwarmEvent::ConnectionEstablished {
                conn_id: minip2p_transport::ConnectionId::new(1),
                peer_id: *peer,
                outbound: true,
            },
            false,
            now,
        );
        self.agent.handle_event(
            &SwarmEvent::PeerReady {
                peer_id: *peer,
                conn_id: ConnectionId::new(1),
                protocols: protocols.iter().map(|p| p.to_string()).collect(),
            },
            false,
            now,
        );
    }

    fn stream_ready(&mut self, peer: &PeerId, stream: StreamId, protocol: &str, now: Now) {
        self.agent.handle_event(
            &SwarmEvent::StreamReady {
                conn_id: minip2p_transport::ConnectionId::new(1),
                peer_id: *peer,
                stream_id: stream,
                protocol_id: protocol.to_string(),
                initiated_locally: true,
            },
            false,
            now,
        );
    }

    fn stream_data(&mut self, peer: &PeerId, stream: StreamId, data: Vec<u8>, now: Now) {
        self.agent.handle_event(
            &SwarmEvent::StreamData {
                conn_id: minip2p_transport::ConnectionId::new(1),
                peer_id: *peer,
                stream_id: stream,
                data: Bytes::from(data),
            },
            false,
            now,
        );
    }

    /// Completes a probe exchange whose `OpenStream` is already queued.
    /// Responds public or private and returns the events it produced.
    fn finish_probe_with_addrs(
        &mut self,
        public_addrs: Option<&[minip2p_core::Multiaddr]>,
        t: u64,
    ) -> Vec<NatEvent> {
        let server = self.server;
        let stream = opened_stream_for(&drain_actions(&mut self.agent), &server);
        self.stream_ready(&server.clone(), stream, AUTONAT_PROTOCOL_ID, at(t + 1));
        let actions = drain_actions(&mut self.agent);
        let request = sent_data_on(&actions, stream);
        let response = autonat_response(&request, public_addrs);
        self.stream_data(&server, stream, response, at(t + 2));
        drain_events(&mut self.agent)
    }

    fn finish_probe(&mut self, public: bool, t: u64) -> Vec<NatEvent> {
        let public_addrs = [maddr(LISTEN_ADDR)];
        self.finish_probe_with_addrs(public.then_some(&public_addrs), t)
    }

    /// Ticks at `t` to start the next probe, connecting its server first if
    /// the probe dials it, and answers with `answer`. Returns the server the
    /// probe went to and the events the answer produced.
    fn probe(&mut self, answer: Answer<'_>, t: u64) -> (PeerId, Vec<NatEvent>) {
        self.probe_taking(answer, t, 2)
    }

    /// [`Self::probe`], answered `span` ms after the tick.
    fn probe_taking(&mut self, answer: Answer<'_>, t: u64, span: u64) -> (PeerId, Vec<NatEvent>) {
        let (server, stream, request) = self.start_probe(t, span.min(1));
        let response = match answer {
            Answer::Public(addrs) => autonat_response(&request, Some(addrs)),
            Answer::DialError => autonat_response(&request, None),
            Answer::DialRefused => autonat_error_response(&request, ResponseStatus::DialRefused),
        };
        self.stream_data(&server, stream, response, at(t + span));
        (server, drain_events(&mut self.agent))
    }

    /// Ticks at `t` to start the next probe, connecting its server first if
    /// the probe dials it, and readies its stream `ready_after` ms later.
    /// Returns the server, the stream, and the request the agent wrote.
    fn start_probe(&mut self, t: u64, ready_after: u64) -> (PeerId, StreamId, Vec<u8>) {
        self.agent.handle_tick(at(t));
        let mut actions = drain_actions(&mut self.agent);
        let dialed = self
            .servers
            .iter()
            .find(|server| dial_count_for(&actions, server) == 1)
            .cloned();
        if let Some(server) = dialed {
            self.session_ready(&server, &[AUTONAT_PROTOCOL_ID], at(t));
            actions.extend(drain_actions(&mut self.agent));
        }
        let (server, stream) = actions
            .iter()
            .find_map(|action| match action {
                Out::OpenStream {
                    peer,
                    protocol_id,
                    opened: Some((_, stream)),
                } if protocol_id == AUTONAT_PROTOCOL_ID => Some((*peer, *stream)),
                _ => None,
            })
            .expect("the tick starts a probe");
        self.stream_ready(&server, stream, AUTONAT_PROTOCOL_ID, at(t + ready_after));
        let request = sent_data_on(&drain_actions(&mut self.agent), stream);
        (server, stream, request)
    }

    /// Completes a reservation exchange whose `OpenStream` is already
    /// queued, feeding `response`. Returns (events, stream id).
    fn finish_reserve(&mut self, response: Vec<u8>, now: Now) -> (Vec<NatEvent>, StreamId) {
        let relay = self.relay_for_current();
        let stream = opened_stream_for(&drain_actions(&mut self.agent), &relay);
        self.stream_ready(&relay.clone(), stream, HOP_PROTOCOL_ID, now);
        let actions = drain_actions(&mut self.agent);
        let _request = sent_data_on(&actions, stream);
        self.stream_data(&relay, stream, response, now);
        (drain_events(&mut self.agent), stream)
    }

    fn relay_for_current(&self) -> PeerId {
        self.relay
    }
}

#[test]
fn initial_reservation_policy_arms_only_the_needed_tick() {
    let mut wanted = build(ReservationPolicy::Always, 1, 0);
    assert_eq!(wanted.agent.next_deadline(at(0)), Some(Deadline::IMMEDIATE));
    wanted.agent.handle_tick(at(0));
    let relay = wanted.relay;
    assert_eq!(dial_count_for(&drain_actions(&mut wanted.agent), &relay), 1);

    let not_wanted = build(ReservationPolicy::Never, 1, 0);
    assert_eq!(not_wanted.agent.next_deadline(at(0)), None);
}

#[test]
fn confidence_window_flips_once_and_never_flaps_on_one_probe() {
    let mut hk = build(ReservationPolicy::Never, 0, 3);
    assert_eq!(hk.agent.reachability(), ReachabilityState::Unknown);
    let public = [maddr(LISTEN_ADDR)];

    let (_, events) = hk.probe(Answer::Public(&public), 0);
    assert!(events.is_empty(), "1 vote of 3: no flip");
    assert_eq!(hk.agent.reachability(), ReachabilityState::Unknown);
    let (_, events) = hk.probe(Answer::Public(&public), 6_000);
    assert!(events.is_empty(), "2 votes of 3: no flip");

    let (_, events) = hk.probe(Answer::Public(&public), 12_000);
    assert!(matches!(
        events.as_slice(),
        [NatEvent::ReachabilityChanged {
            old: ReachabilityState::Unknown,
            new: ReachabilityState::Public,
            confirmed_addrs,
        }] if *confirmed_addrs == vec![maddr(LISTEN_ADDR)]
    ));
    assert_eq!(hk.agent.reachability(), ReachabilityState::Public);

    assert!(hk.probe(Answer::Public(&public), 110_000).1.is_empty());

    let (_, events) = hk.probe(Answer::DialError, 210_000);
    assert!(
        events.is_empty(),
        "single private vote among public ones: no flip"
    );
    assert_eq!(hk.agent.reachability(), ReachabilityState::Public);

    assert!(hk.probe(Answer::DialError, 310_000).1.is_empty());
    let (_, events) = hk.probe(Answer::DialError, 410_000);
    assert!(matches!(
        events.as_slice(),
        [NatEvent::ReachabilityChanged {
            old: ReachabilityState::Public,
            new: ReachabilityState::Private,
            confirmed_addrs,
        }] if confirmed_addrs.is_empty()
    ));
    assert_eq!(hk.agent.reachability(), ReachabilityState::Private);
}

/// The addresses an AutoNAT server that sees us at `observed` would accept
/// from `request`: only those on `observed`'s IP.
fn requested_at(request: &[u8], observed: &str) -> Vec<minip2p_core::Multiaddr> {
    let mut server = AutoNatServer::new(peer(b"local-peer"), &maddr(observed));
    server
        .on_data(request)
        .expect("well-formed AutoNAT request");
    match server.poll_output() {
        Some(AutoNatServerOutput::Request(request)) => request.addrs,
        _ => Vec::new(),
    }
}

#[test]
fn probe_asks_about_trusted_observations_but_never_untrusted_ones() {
    let attacker_chosen = "/ip4/198.51.100.200/udp/53/quic-v1";
    let mut hk = build(ReservationPolicy::Never, 0, 2);
    let untrusted = peer(b"untrusted-peer");
    let trusted = hk.server2;
    for (reporter, conn, observed) in [
        (untrusted, 7, attacker_chosen),
        (trusted, 8, OUR_OBSERVED_ADDR),
    ] {
        hk.agent.handle_event(
            &SwarmEvent::ConnectionEstablished {
                peer_id: reporter,
                conn_id: ConnectionId::new(conn),
                outbound: true,
            },
            false,
            at(0),
        );
        identify_observed_on(
            &mut hk.agent,
            &reporter,
            ConnectionId::new(conn),
            &maddr(observed),
            at(0),
        );
    }

    let (_, _, request) = hk.start_probe(1, 1);
    assert_eq!(
        requested_at(&request, OUR_OBSERVED_ADDR),
        [maddr("/ip4/203.0.113.77/udp/4500/quic-v1")],
        "a configured AutoNAT server's observation is probed"
    );
    assert_eq!(
        requested_at(&request, attacker_chosen),
        [],
        "an untrusted peer's observation must not be probed"
    );
}

#[test]
fn confidence_threshold_above_window_clamps_to_unanimity() {
    let mut hk = build_with_config(ReservationPolicy::Never, 0, 3, |config| {
        config.confidence_window = 3;
        config.confidence_threshold = 9;
    });

    let public = [maddr(LISTEN_ADDR)];
    assert!(hk.probe(Answer::Public(&public), 0).1.is_empty());
    assert!(hk.probe(Answer::Public(&public), 6_000).1.is_empty());

    let (_, events) = hk.probe(Answer::Public(&public), 12_000);
    assert!(matches!(
        events.as_slice(),
        [NatEvent::ReachabilityChanged {
            old: ReachabilityState::Unknown,
            new: ReachabilityState::Public,
            ..
        }]
    ));
}

#[test]
fn public_probe_without_a_usable_quic_addr_is_inconclusive() {
    let mut hk = build_with_config(ReservationPolicy::WhenPrivate, 1, 1, |config| {
        config.confidence_window = 1;
        config.confidence_threshold = 1;
    });
    let wildcard = maddr("/ip4/0.0.0.0/udp/4001/quic-v1");
    hk.agent
        .set_listen_addrs(&[maddr(LISTEN_ADDR), wildcard.clone()]);

    hk.agent.handle_tick(at(0));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &hk.relay), 1);
    assert_eq!(dial_count_for(&actions, &hk.server), 1);
    let relay = hk.relay;
    hk.session_ready(&relay, &[HOP_PROTOCOL_ID], at(2));
    let (events, _) = hk.finish_reserve(hop_reserve_ok(None), at(3));
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReserved { .. }]
    ));
    assert!(hk.agent.active_reservation().is_some());

    let server = hk.server;
    hk.session_ready(&server, &[AUTONAT_PROTOCOL_ID], at(4));
    let events = hk.finish_probe_with_addrs(Some(&[wildcard]), 5);

    assert!(
        events.is_empty(),
        "unusable public evidence is inconclusive"
    );
    assert_eq!(hk.agent.reachability(), ReachabilityState::Unknown);
    assert!(
        hk.agent.active_reservation().is_some(),
        "WhenPrivate must retain its only advertised path"
    );
}

#[test]
fn one_server_answering_repeatedly_casts_a_single_vote() {
    let mut hk = build(ReservationPolicy::Never, 0, 1);
    let public = [maddr(LISTEN_ADDR)];
    for round in 0..5 {
        let (server, events) = hk.probe(Answer::Public(&public), round * 6_000);
        assert_eq!(server, hk.server);
        assert!(events.is_empty(), "round {round}: {events:?}");
    }
    assert_eq!(hk.agent.reachability(), ReachabilityState::Unknown);
}

#[test]
fn a_quorum_of_distinct_servers_confirms_each_address() {
    let mut hk = build(ReservationPolicy::Never, 0, 3);
    let (a, b) = (maddr(LISTEN_ADDR), maddr(OUR_OBSERVED_ADDR));
    hk.agent.set_listen_addrs(&[a.clone(), b.clone()]);

    let (first, events) = hk.probe(Answer::Public(std::slice::from_ref(&a)), 0);
    assert!(events.is_empty());
    let (second, events) = hk.probe(Answer::Public(&[a.clone(), b.clone()]), 6_000);
    assert!(events.is_empty());
    let (third, events) = hk.probe(Answer::Public(std::slice::from_ref(&a)), 12_000);
    assert_eq!([first, second, third], hk.servers[..]);

    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::ReachabilityChanged {
                old: ReachabilityState::Unknown,
                new: ReachabilityState::Public,
                confirmed_addrs,
            }] if *confirmed_addrs == vec![a.clone()]
        ),
        "{events:?}"
    );
}

#[test]
fn unrelated_returned_addresses_are_ignored() {
    let mut hk = build(ReservationPolicy::Never, 0, 3);
    let unrelated = [maddr(OUR_OBSERVED_ADDR)];
    for round in 0..3 {
        let (_, events) = hk.probe(Answer::Public(&unrelated), round * 6_000);
        assert!(events.is_empty(), "{events:?}");
    }
    assert_eq!(hk.agent.reachability(), ReachabilityState::Unknown);
}

#[test]
fn servers_dialing_back_our_observed_ip_confirm_the_listen_port_there() {
    let cases = [
        (
            "/ip4/10.0.0.2/tcp/4001",
            "/ip4/203.0.113.77/tcp/51234",
            "/ip4/203.0.113.77/tcp/4001",
        ),
        (
            LISTEN_ADDR,
            OUR_OBSERVED_ADDR,
            "/ip4/203.0.113.77/udp/4500/quic-v1",
        ),
    ];
    for (listen, observed, dialed_back) in cases {
        let mut hk = build(ReservationPolicy::Never, 0, 3);
        hk.agent.set_listen_addrs(&[maddr(listen)]);
        for server in hk.servers.clone() {
            hk.session_ready(&server, &[AUTONAT_PROTOCOL_ID], at(0));
            identify_observed(&mut hk.agent, &server, &maddr(observed), at(0));
        }
        let public = [maddr(dialed_back)];
        let mut events = Vec::new();
        for round in 0..3 {
            events = hk.probe(Answer::Public(&public), round * 6_000).1;
        }
        assert!(
            matches!(
                events.as_slice(),
                [NatEvent::ReachabilityChanged {
                    new: ReachabilityState::Public,
                    confirmed_addrs,
                    ..
                }] if *confirmed_addrs == public
            ),
            "{listen}: {events:?}"
        );
    }
}

#[test]
fn different_reporters_contribute_different_families() {
    let mut hk = build(ReservationPolicy::Never, 1, 3);
    hk.agent.set_listen_addrs(&[
        maddr("/ip4/10.0.0.2/tcp/4001"),
        maddr("/ip6/fd00::2/tcp/4001"),
    ]);
    let server = hk.server;
    hk.session_ready(&server, &[AUTONAT_PROTOCOL_ID], at(0));
    identify_observed(
        &mut hk.agent,
        &server,
        &maddr("/ip4/203.0.113.77/tcp/51234"),
        at(0),
    );
    let relay = hk.relay;
    hk.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            peer_id: relay,
            conn_id: ConnectionId::new(7),
            outbound: true,
        },
        false,
        at(0),
    );
    identify_observed(
        &mut hk.agent,
        &relay,
        &maddr("/ip6/2001:db8::77/tcp/51235"),
        at(0),
    );
    let public = [
        maddr("/ip4/203.0.113.77/tcp/4001"),
        maddr("/ip6/2001:db8::77/tcp/4001"),
    ];
    let mut events = Vec::new();
    for round in 0..3 {
        events = hk.probe(Answer::Public(&public), round * 6_000).1;
    }
    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::ReachabilityChanged {
                new: ReachabilityState::Public,
                confirmed_addrs,
                ..
            }] if *confirmed_addrs == public
        ),
        "{events:?}"
    );
}

#[test]
fn dial_refused_is_never_a_private_vote() {
    let mut hk = build(ReservationPolicy::Never, 0, 3);
    for round in 0..3 {
        let (_, events) = hk.probe(Answer::DialRefused, round * 6_000);
        assert!(events.is_empty(), "{events:?}");
    }
    assert_eq!(hk.agent.reachability(), ReachabilityState::Unknown);

    for round in 3..5 {
        assert!(hk.probe(Answer::DialError, round * 6_000).1.is_empty());
    }
    let (_, events) = hk.probe(Answer::DialError, 30_000);
    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::ReachabilityChanged {
                new: ReachabilityState::Private,
                ..
            }]
        ),
        "{events:?}"
    );
}

#[test]
fn votes_expire_after_fifteen_minutes() {
    let mut hk = build(ReservationPolicy::Never, 0, 3);
    let public = [maddr(LISTEN_ADDR)];
    assert!(hk.probe(Answer::Public(&public), 0).1.is_empty());
    assert!(hk.probe(Answer::Public(&public), 10_000).1.is_empty());

    let (_, events) = hk.probe(Answer::Public(&public), 900_001);
    assert!(events.is_empty(), "{events:?}");
    assert_eq!(hk.agent.reachability(), ReachabilityState::Unknown);

    let (_, events) = hk.probe(Answer::Public(&public), 906_000);
    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::ReachabilityChanged {
                new: ReachabilityState::Public,
                ..
            }]
        ),
        "{events:?}"
    );
}

#[test]
fn a_settled_verdict_lapses_to_unknown_once_its_votes_expire() {
    let mut hk = build(ReservationPolicy::Never, 0, 3);
    let public = [maddr(LISTEN_ADDR)];
    assert!(hk.probe(Answer::Public(&public), 0).1.is_empty());
    assert!(hk.probe(Answer::Public(&public), 6_000).1.is_empty());
    assert_eq!(hk.probe(Answer::Public(&public), 12_000).1.len(), 1);
    assert_eq!(hk.agent.reachability(), ReachabilityState::Public);

    let mut changes = Vec::new();
    for round in 1..=10 {
        changes.extend(hk.probe(Answer::DialRefused, 12_000 + round * 90_100).1);
    }
    assert!(
        matches!(
            changes.as_slice(),
            [NatEvent::ReachabilityChanged {
                old: ReachabilityState::Public,
                new: ReachabilityState::Unknown,
                confirmed_addrs,
            }] if confirmed_addrs.is_empty()
        ),
        "{changes:?}"
    );
}

#[test]
fn a_confirmed_address_needs_a_quorum_to_be_withdrawn() {
    let mut hk = build(ReservationPolicy::Never, 0, 3);
    let (a, b) = (maddr(LISTEN_ADDR), maddr(OUR_OBSERVED_ADDR));
    hk.agent.set_listen_addrs(&[a.clone(), b.clone()]);
    let both = [a.clone(), b.clone()];
    assert!(hk.probe(Answer::Public(&both), 0).1.is_empty());
    assert!(hk.probe(Answer::Public(&both), 6_000).1.is_empty());
    let (_, events) = hk.probe(Answer::Public(&both), 12_000);
    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::ReachabilityChanged { confirmed_addrs, .. }]
                if *confirmed_addrs == both
        ),
        "{events:?}"
    );

    let only_a = std::slice::from_ref(&a);
    assert!(hk.probe(Answer::Public(only_a), 17_100).1.is_empty());
    assert!(hk.probe(Answer::Public(only_a), 107_200).1.is_empty());
    let (_, events) = hk.probe(Answer::Public(only_a), 197_300);
    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::PublicAddressesChanged { addrs }] if *addrs == vec![a.clone()]
        ),
        "{events:?}"
    );

    assert!(hk.probe(Answer::DialError, 287_400).1.is_empty());
    assert!(hk.probe(Answer::DialError, 377_500).1.is_empty());
    let (_, events) = hk.probe(Answer::DialError, 467_600);
    assert!(
        matches!(
            events.as_slice(),
            [NatEvent::ReachabilityChanged {
                new: ReachabilityState::Private,
                ..
            }]
        ),
        "{events:?}"
    );
}

#[test]
fn a_settled_verdict_wakes_the_host_when_its_votes_expire() {
    let mut hk = build_with_config(ReservationPolicy::Never, 0, 3, |config| {
        config.probe_interval_settled_ms = 3_600_000;
    });
    let public = [maddr(LISTEN_ADDR)];
    assert!(hk.probe(Answer::Public(&public), 0).1.is_empty());
    assert!(hk.probe(Answer::Public(&public), 6_000).1.is_empty());
    assert_eq!(hk.probe(Answer::Public(&public), 12_000).1.len(), 1);
    assert!(hk.probe(Answer::Public(&public), 17_002).1.is_empty());
    drain_actions(&mut hk.agent);
    assert_eq!(
        hk.agent.next_deadline(at(20_000)),
        Some(Deadline::from_millis(906_002))
    );
    hk.agent.handle_tick(at(906_002));
    assert!(matches!(
        drain_events(&mut hk.agent).as_slice(),
        [NatEvent::ReachabilityChanged {
            new: ReachabilityState::Unknown,
            ..
        }]
    ));
    assert_eq!(
        hk.agent.next_deadline(at(906_002)),
        Some(Deadline::from_millis(911_002))
    );
}

#[test]
fn the_window_keeps_the_latest_servers_even_at_one_instant() {
    let mut hk = build_with_config(ReservationPolicy::Never, 0, 6, |config| {
        config.probe_interval_unsettled_ms = 0;
        config.probe_interval_settled_ms = 0;
    });
    let public = [maddr(LISTEN_ADDR)];
    assert!(hk.probe_taking(Answer::DialRefused, 0, 0).1.is_empty());
    let mut events = Vec::new();
    for _ in 0..3 {
        events.extend(hk.probe_taking(Answer::DialError, 0, 0).1);
    }
    assert_eq!(hk.agent.reachability(), ReachabilityState::Private);
    for _ in 0..3 {
        events.extend(hk.probe_taking(Answer::Public(&public), 0, 0).1);
    }
    assert_eq!(
        hk.agent.reachability(),
        ReachabilityState::Public,
        "{events:?}"
    );
}

#[test]
fn probe_timeout_rotates_to_the_next_server() {
    let mut hk = build(ReservationPolicy::Never, 0, 2);

    hk.agent.handle_tick(at(0));
    drain_actions(&mut hk.agent);
    let server = hk.server;
    hk.session_ready(&server, &[AUTONAT_PROTOCOL_ID], at(2));
    let stream = opened_stream_for(&drain_actions(&mut hk.agent), &server);
    hk.stream_ready(&server.clone(), stream, AUTONAT_PROTOCOL_ID, at(4));
    drain_actions(&mut hk.agent);

    hk.agent.handle_tick(at(20_004));
    let actions = drain_actions(&mut hk.agent);
    assert!(
        has_reset_for(&actions, stream),
        "stalled probe stream reset"
    );
    assert!(drain_events(&mut hk.agent).is_empty(), "no sample recorded");

    hk.agent.handle_tick(at(25_004));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &hk.server2), 1);
    assert_eq!(dial_count_for(&actions, &hk.server), 0);
}

/// Feeds an asynchronous `DialFailed` for the relay dial on `conn_id`.
fn dial_failed(hk: &mut Hk, conn_id: ConnectionId, reason: &str, now: Now) -> bool {
    let addr = PeerAddr::new(maddr(RELAY_TRANSPORT_ADDR), hk.relay).expect("relay addr");
    hk.agent.handle_event(
        &SwarmEvent::DialFailed {
            conn_id,
            addr,
            reason: reason.into(),
        },
        false,
        now,
    )
}

/// Bootstraps the relay session and completes the first reservation.
fn reserve_via_relay(hk: &mut Hk, response: Vec<u8>, now: Now) -> (Vec<NatEvent>, StreamId) {
    hk.agent.handle_tick(now);
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &hk.relay), 1);
    let relay = hk.relay;
    hk.session_ready(&relay, &[HOP_PROTOCOL_ID], now);
    hk.finish_reserve(response, now)
}

/// The `renew_at_mono_ms` of the single `RelayReserved` event in `events`.
fn reserved_renew_at(events: &[NatEvent]) -> u64 {
    assert_eq!(
        events.len(),
        1,
        "expected one RelayReserved, got {events:?}"
    );
    events
        .iter()
        .find_map(|event| match event {
            NatEvent::RelayReserved {
                renew_at_mono_ms, ..
            } => Some(*renew_at_mono_ms),
            _ => None,
        })
        .expect("a RelayReserved event")
}

/// Reserves with the relay reporting `expire` while our clock reads unix 1000
/// at mono 10, returning the scheduled renewal.
fn renew_at_for_expire(expire: Option<u64>) -> u64 {
    let mut hk = build_with_config(ReservationPolicy::Always, 1, 0, |config| {
        config.reservation_keep_alive_interval_ms = 0;
    });
    let (events, _) = reserve_via_relay(&mut hk, hop_reserve_ok(expire), at_unix(10, 1_000));
    reserved_renew_at(&events)
}

#[test]
fn reservation_renews_at_half_the_reported_lifetime() {
    let mut hk = build_with_config(ReservationPolicy::Always, 1, 0, |config| {
        config.reservation_keep_alive_interval_ms = 0;
    });

    let (events, _) = reserve_via_relay(&mut hk, hop_reserve_ok(Some(1_900)), at_unix(10, 1_000));
    let expected_renew = 10 + 450 * 1_000;
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReserved {
            expires_unix_secs: Some(1_900),
            renew_at_mono_ms,
            ..
        }] if *renew_at_mono_ms == expected_renew
    ));
    let info = hk.agent.active_reservation().expect("reservation held");
    assert_eq!(info.renew_at_mono_ms, expected_renew);
    assert_eq!(
        hk.agent.next_deadline(at(10_000)),
        Some(Deadline::from_millis(expected_renew))
    );
    drain_actions(&mut hk.agent);

    hk.agent.handle_tick(at_unix(expected_renew - 1, 1_449));
    assert!(drain_actions(&mut hk.agent).is_empty());

    hk.agent.handle_tick(at_unix(expected_renew, 1_450));
    let (events, _) = hk.finish_reserve(
        hop_reserve_ok(Some(2_350)),
        at_unix(expected_renew + 5, 1_450),
    );
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReserved {
            expires_unix_secs: Some(2_350),
            ..
        }]
    ));
}

#[test]
fn an_expiry_already_past_falls_back_to_the_default_ttl() {
    assert_eq!(renew_at_for_expire(Some(500)), 10 + 1_800 * 1_000);
    assert_eq!(renew_at_for_expire(Some(1_000)), 10 + 1_800 * 1_000);
}

#[test]
fn a_one_second_reservation_renews_before_it_expires() {
    assert_eq!(renew_at_for_expire(Some(1_001)), 10 + 500);
    assert_eq!(renew_at_for_expire(Some(1_003)), 10 + 1_500);
}

#[test]
fn a_lifetime_just_past_the_old_margin_does_not_renew_every_second() {
    assert_eq!(renew_at_for_expire(Some(1_121)), 10 + 60_500);
}

#[test]
fn renewal_lands_before_expiry_despite_a_relay_clock_ahead_of_ours() {
    let renew_at = renew_at_for_expire(Some(1_800));
    assert_eq!(renew_at, 10 + 400 * 1_000);
    assert!(renew_at < 10 + 600 * 1_000);
}

#[test]
fn an_expiry_beyond_the_default_ttl_is_clamped_to_it() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let (events, _) = reserve_via_relay(&mut hk, hop_reserve_ok(Some(u64::MAX)), at_unix(10, 0));

    let expected_renew = 10 + 1_800 * 1_000;
    assert_eq!(reserved_renew_at(&events), expected_renew);
    assert_eq!(
        hk.agent
            .active_reservation()
            .expect("reservation held")
            .renew_at_mono_ms,
        expected_renew
    );
}

#[test]
fn reservation_without_expire_uses_default_ttl() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let (events, _) = reserve_via_relay(&mut hk, hop_reserve_ok(None), at_unix(10, 1_000));
    let expected_renew = 10 + 1_800 * 1_000;
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReserved {
            expires_unix_secs: None,
            renew_at_mono_ms,
            ..
        }] if *renew_at_mono_ms == expected_renew
    ));
}

#[test]
fn reservation_on_clockless_host_uses_default_ttl() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let (events, _) = reserve_via_relay(&mut hk, hop_reserve_ok(Some(1_900)), at(10));
    let expected_renew = 10 + 1_800 * 1_000;
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReserved {
            expires_unix_secs: Some(1_900),
            renew_at_mono_ms,
            ..
        }] if *renew_at_mono_ms == expected_renew
    ));
}

#[test]
fn reservation_keep_alive_uses_synthetic_time_only_for_quic() {
    let mut quic = build_with_config(ReservationPolicy::Always, 1, 0, |config| {
        config.reservation_keep_alive_interval_ms = 100;
    });
    reserve_via_relay(&mut quic, hop_reserve_ok(None), at(10));
    drain_actions(&mut quic.agent);

    assert_eq!(
        quic.agent.next_deadline(at(10)),
        Some(Deadline::from_millis(110))
    );
    quic.agent.handle_tick(at(109));
    assert!(drain_actions(&mut quic.agent).is_empty());
    quic.agent.handle_tick(at(110));
    assert!(matches!(
        drain_actions(&mut quic.agent).as_slice(),
        [Out::Ping { peer }] if peer == &quic.relay
    ));

    let mut tcp = build_with_config(ReservationPolicy::Always, 1, 0, |config| {
        let relay = *config.relays[0].peer_id();
        config.relays[0] =
            PeerAddr::new(maddr("/ip4/203.0.113.1/tcp/4001"), relay).expect("TCP relay address");
        config.reservation_keep_alive_interval_ms = 100;
    });
    reserve_via_relay(&mut tcp, hop_reserve_ok(None), at(10));
    drain_actions(&mut tcp.agent);

    tcp.agent.handle_tick(at(110));
    assert!(
        drain_actions(&mut tcp.agent).is_empty(),
        "TCP reservations do not schedule liveness traffic"
    );
}

#[test]
fn refused_reservation_rotates_relay_after_backoff() {
    let mut hk = build(ReservationPolicy::Always, 2, 0);

    let (events, stream) =
        reserve_via_relay(&mut hk, hop_status(Status::ReservationRefused), at(10));
    assert!(events.is_empty(), "refusal before holding emits nothing");
    let actions = drain_actions(&mut hk.agent);
    assert!(has_reset_for(&actions, stream));
    assert!(hk.agent.active_reservation().is_none());

    hk.agent.handle_tick(at(400));
    assert!(drain_actions(&mut hk.agent).is_empty());

    hk.agent.handle_tick(at(610));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &hk.relay2), 1);
    assert_eq!(dial_count_for(&actions, &hk.relay), 0);
}

/// Counts HOP `OpenStream` actions targeting `peer`.
fn hop_open_count(actions: &[Out], peer: &PeerId) -> usize {
    actions
        .iter()
        .filter(|action| {
            matches!(
                action,
                Out::OpenStream { peer: p, protocol_id, .. }
                    if p == peer && protocol_id == HOP_PROTOCOL_ID
            )
        })
        .count()
}

#[test]
fn connect_and_reservation_racing_in_one_tick_share_one_dial() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);

    start(&mut hk.agent, 1, peer(b"target-peer"), RELAY_NOW, at(0));
    hk.agent.handle_tick(at(250));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(
        dial_count_for(&actions, &hk.relay),
        1,
        "exactly one shared relay dial"
    );

    let relay = hk.relay;
    hk.session_ready(&relay, &[HOP_PROTOCOL_ID], at(300));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(hop_open_count(&actions, &relay), 2);
}

#[test]
fn lost_relay_connection_emits_lost_and_reacquires() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let (events, _) = reserve_via_relay(&mut hk, hop_reserve_ok(None), at_unix(10, 1_000));
    assert_eq!(events.len(), 1);

    let relay = hk.relay;
    hk.agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            conn_id: minip2p_transport::ConnectionId::new(1),
            peer_id: relay,
            reason: ConnectionCloseReason::Local,
        },
        false,
        at(5_000),
    );
    let events = drain_events(&mut hk.agent);
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReservationLost { relay: r }] if *r == relay
    ));
    assert!(hk.agent.active_reservation().is_none());

    hk.agent.handle_tick(at(5_600));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &hk.relay), 1);
}

#[test]
fn retiring_another_relay_connection_keeps_the_reservation() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let (events, _) = reserve_via_relay(&mut hk, hop_reserve_ok(None), at_unix(10, 1_000));
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReserved { .. }]
    ));
    drain_actions(&mut hk.agent);

    let relay = hk.relay;
    hk.agent.deliver_late(
        &SwarmEvent::ConnectionEstablished {
            conn_id: ConnectionId::new(2),
            peer_id: relay,
            outbound: true,
        },
        false,
        at(20),
    );
    hk.agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            conn_id: ConnectionId::new(2),
            peer_id: relay,
            reason: ConnectionCloseReason::Local,
        },
        false,
        at(21),
    );

    assert!(drain_events(&mut hk.agent).is_empty());
    assert!(hk.agent.active_reservation().is_some());
    hk.agent.handle_tick(at(1_000));
    assert_eq!(
        dial_count_for(&drain_actions(&mut hk.agent), &hk.relay),
        0,
        "a retired duplicate must not trigger reservation reacquisition"
    );
}

/// Replaces the relay connection 1 with 2 and returns the actions the agent
/// queues once the new connection is ready.
fn replace_relay_connection(hk: &mut Hk, now: Now) -> Vec<Out> {
    let relay = hk.relay;
    hk.agent.handle_event(
        &SwarmEvent::ConnectionReplaced {
            peer_id: relay,
            old: ConnectionId::new(1),
            new: ConnectionId::new(2),
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        false,
        now,
    );
    assert!(matches!(
        drain_events(&mut hk.agent).as_slice(),
        [NatEvent::RelayReservationLost { relay: r }] if *r == relay
    ));
    let actions = drain_actions(&mut hk.agent);
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, Out::ResetStream { .. })),
        "the old exchange must not reset a stream id on the new connection"
    );
    assert_eq!(
        hop_open_count(&actions, &relay),
        0,
        "waits for PeerReady(new)"
    );
    hk.agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: relay,
            conn_id: ConnectionId::new(2),
            protocols: vec![HOP_PROTOCOL_ID.to_string()],
        },
        false,
        now,
    );
    drain_actions(&mut hk.agent)
}

#[test]
fn replacing_the_reservation_connection_reacquires_on_the_new_one() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    reserve_via_relay(&mut hk, hop_reserve_ok(None), at_unix(10, 1_000));
    drain_actions(&mut hk.agent);

    let relay = hk.relay;
    let actions = replace_relay_connection(&mut hk, at(20));
    assert_eq!(hop_open_count(&actions, &relay), 1);
    assert_eq!(dial_count_for(&actions, &relay), 0);
}

#[test]
fn replacement_during_a_refresh_starts_exactly_one_exchange_on_new() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    reserve_via_relay(&mut hk, hop_reserve_ok(Some(1_900)), at_unix(10, 1_000));
    drain_actions(&mut hk.agent);

    let renew_at = 10 + 780 * 1_000;
    hk.agent.handle_tick(at_unix(renew_at, 1_790));
    let relay = hk.relay;
    let stream = opened_stream_for(&drain_actions(&mut hk.agent), &relay);

    let actions = replace_relay_connection(&mut hk, at_unix(renew_at + 1, 1_790));
    assert_eq!(hop_open_count(&actions, &relay), 1);
    assert!(
        !hk.agent.owns_stream(ConnectionId::new(1), stream),
        "the old exchange is gone"
    );
}

#[test]
fn reservation_work_started_on_a_replacement_survives_the_replacement_event() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let relay = hk.relay;
    let (old, new) = (ConnectionId::new(1), ConnectionId::new(2));
    hk.agent
        .swarm
        .make_ready(&relay, new, &[HOP_PROTOCOL_ID.to_string()]);
    hk.agent.handle_tick(at(0));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &relay), 0);
    let stream = opened_stream_for(&actions, &relay);

    let hop = || vec![HOP_PROTOCOL_ID.to_string()];
    for event in [
        SwarmEvent::ConnectionEstablished {
            peer_id: relay,
            conn_id: old,
            outbound: true,
        },
        SwarmEvent::PeerReady {
            peer_id: relay,
            conn_id: old,
            protocols: hop(),
        },
        SwarmEvent::ConnectionReplaced {
            peer_id: relay,
            old,
            new,
            old_path: minip2p_core::Path::Direct,
            new_path: minip2p_core::Path::Direct,
            new_outbound: true,
        },
        SwarmEvent::PeerReady {
            peer_id: relay,
            conn_id: new,
            protocols: hop(),
        },
    ] {
        hk.agent.deliver_late(&event, false, at(1));
    }
    let actions = drain_actions(&mut hk.agent);
    assert!(
        actions.is_empty(),
        "no reset and no second exchange: {actions:?}"
    );
    assert!(drain_events(&mut hk.agent).is_empty());
    assert!(hk.agent.owns_stream(new, stream));

    hk.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: new,
            peer_id: relay,
            stream_id: stream,
            protocol_id: HOP_PROTOCOL_ID.to_string(),
            initiated_locally: true,
        },
        false,
        at(2),
    );
    assert!(matches!(
        drain_actions(&mut hk.agent).as_slice(),
        [Out::SendStream { conn, stream_id, .. }] if *conn == new && *stream_id == stream
    ));
}

#[test]
fn when_private_policy_follows_the_reachability_verdict() {
    let mut hk = build(ReservationPolicy::WhenPrivate, 1, 3);
    let public = [maddr(LISTEN_ADDR)];

    hk.agent.handle_tick(at(0));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &hk.relay), 1);
    assert_eq!(dial_count_for(&actions, &hk.server), 1);
    let relay = hk.relay;
    let server = hk.server;
    hk.session_ready(&relay, &[HOP_PROTOCOL_ID], at(2));
    let (events, _) = hk.finish_reserve(hop_reserve_ok(None), at(3));
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReserved { .. }]
    ));

    hk.session_ready(&server, &[AUTONAT_PROTOCOL_ID], at(4));
    assert!(hk.finish_probe(true, 5).is_empty());
    assert!(hk.probe(Answer::Public(&public), 6_000).1.is_empty());

    let (_, events) = hk.probe(Answer::Public(&public), 12_000);
    assert!(matches!(
        events.as_slice(),
        [
            NatEvent::ReachabilityChanged {
                new: ReachabilityState::Public,
                ..
            },
            NatEvent::RelayReservationLost { .. },
        ]
    ));
    assert!(hk.agent.active_reservation().is_none());

    assert!(hk.probe(Answer::Public(&public), 50_000).1.is_empty());
    drain_actions(&mut hk.agent);
    hk.agent.handle_tick(at(100_000));
    let actions = drain_actions(&mut hk.agent);
    assert!(
        actions.is_empty(),
        "no reservation while confidently public: {actions:?}"
    );

    assert!(hk.probe(Answer::DialError, 145_000).1.is_empty());
    assert!(hk.probe(Answer::DialError, 236_000).1.is_empty());
    let (_, events) = hk.probe(Answer::DialError, 330_000);
    assert!(matches!(
        events.as_slice(),
        [NatEvent::ReachabilityChanged {
            new: ReachabilityState::Private,
            ..
        }]
    ));
    let actions = drain_actions(&mut hk.agent);
    assert!(
        actions.iter().any(
            |a| matches!(a, Out::OpenStream { protocol_id, .. } if protocol_id == HOP_PROTOCOL_ID)
        ),
        "reservation reacquired once private: {actions:?}"
    );
}

/// Regression test for a failure first seen against a live relay: the
/// reservation manager and a connect attempt's relay leg both dialed the
/// relay while the first handshake was still in flight (real-network RTT),
/// producing two connections — and the second replaced the first, killing
/// the attempt with "relay connection was replaced".
#[test]
fn concurrent_reservation_and_connect_share_one_relay_dial() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let relay = hk.relay;

    hk.agent.handle_tick(at(0));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &relay), 1);

    let _id = start(&mut hk.agent, 1, peer(b"target-peer"), RELAY_NOW, at(10));
    hk.agent.handle_tick(at(300));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(
        dial_count_for(&actions, &relay),
        0,
        "a second relay dial replaces the first connection: {actions:?}"
    );

    hk.session_ready(&relay, &[HOP_PROTOCOL_ID], at(410));
    let actions = drain_actions(&mut hk.agent);
    let hop_opens = actions
        .iter()
        .filter(
            |a| matches!(a, Out::OpenStream { protocol_id, .. } if protocol_id == HOP_PROTOCOL_ID),
        )
        .count();
    assert_eq!(
        hop_opens, 2,
        "reservation and connect attempt must each open a HOP stream on \
         the shared connection: {actions:?}"
    );
}

/// The in-flight entry must live as long as the owning machine's own flight
/// deadline. A probe dial is legitimate for `probe_deadline_ms` (20s); if
/// the entry expired at the relay-leg deadline (12s) instead, a connect
/// attempt arriving in between would dial the same peer a second time —
/// recreating the replacement this map exists to prevent.
#[test]
fn pending_probe_dial_covers_the_probe_deadline_not_the_relay_legs() {
    let mut hk = build_with_config(ReservationPolicy::Never, 1, 0, |config| {
        config.autonat_servers =
            vec![PeerAddr::new(maddr(RELAY_TRANSPORT_ADDR), peer(b"relay-peer")).unwrap()];
    });
    let relay = hk.relay;

    hk.agent.handle_tick(at(0));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &relay), 1, "{actions:?}");

    start(
        &mut hk.agent,
        1,
        peer(b"target-peer"),
        RELAY_NOW,
        at(15_000),
    );
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(
        dial_count_for(&actions, &relay),
        0,
        "the relay leg must wait on the probe's in-flight dial: {actions:?}"
    );
}

/// When the owner of a shared session dial reports failure, waiting
/// attempts must issue their own dial immediately. Nothing else re-enters
/// a waiting relay leg: without the wake-up the attempt would burn its
/// whole leg deadline on a dial that already failed and could time out
/// without ever trying the relay.
#[test]
fn waiting_attempt_redials_when_the_shared_dial_fails() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let relay = hk.relay;

    hk.agent.handle_tick(at(0));
    let reserve_dial = dial_conn_for(&drain_actions(&mut hk.agent), &relay);

    start(&mut hk.agent, 1, peer(b"target-peer"), RELAY_NOW, at(10));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &relay), 0, "{actions:?}");

    dial_failed(&mut hk, reserve_dial, "connection refused", at(500));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(
        dial_count_for(&actions, &relay),
        1,
        "the waiting attempt must issue its own dial: {actions:?}"
    );
}

/// A driver that defers a dial (to resolve a name) must not echo it into a
/// newer flight: once the owner's deadline passes, the dial is retired and a
/// late result has nowhere to land.
#[test]
fn a_deferred_dial_past_its_flight_is_retired_and_its_late_result_ignored() {
    let mut hk = build_with_config(ReservationPolicy::Always, 1, 0, |config| {
        let relay = *config.relays[0].peer_id();
        config.relays[0] = PeerAddr::new(maddr("/dns4/relay.example/udp/4001/quic-v1"), relay)
            .expect("named relay address");
    });
    hk.agent.swarm.park_named = true;
    let relay = hk.relay;
    hk.agent.handle_tick(at(0));
    let actions = drain_actions(&mut hk.agent);
    let reserve_dial = dial_token_for(&actions, &relay);

    assert!(hk.agent.deferred_dial_wanted(reserve_dial, at(1)));
    assert!(!hk.agent.deferred_dial_wanted(reserve_dial, at(3_600_000)));
    assert!(
        !hk.agent.deferred_dial_wanted(reserve_dial, at(1)),
        "a retired dial stays retired"
    );

    let deadline = hk.agent.next_deadline(at(3_600_000));
    hk.agent
        .dial_result(reserve_dial, Err("lookup failed".into()), at(3_600_000));
    assert!(drain_actions(&mut hk.agent).is_empty());
    assert!(hk.agent.poll_event().is_none());
    assert_eq!(hk.agent.next_deadline(at(3_600_000)), deadline);
}

#[test]
fn reserve_dial_failed_event_schedules_backoff() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let relay = hk.relay;
    hk.agent.handle_tick(at(0));
    let conn_id = dial_conn_for(&drain_actions(&mut hk.agent), &relay);
    assert!(dial_failed(&mut hk, conn_id, "connection refused", at(6)));
    let base = NatConfig::default().reservation_retry_backoff_ms;
    let delay = hk
        .agent
        .next_deadline(at(6))
        .expect("a backoff")
        .millis_until(at(6));
    assert!(
        (base..base + base / 5).contains(&delay),
        "refused reservation dial must back off by the base plus jitter: {delay}"
    );
}

/// Consecutive failures back off exponentially up to the cap, and a held
/// reservation starts the next failure from the base again.
#[test]
fn reservation_retries_back_off_exponentially_and_reset_on_success() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let relay = hk.relay;
    let base = NatConfig::default().reservation_retry_backoff_ms;
    let mut now = 0;
    let mut delays = Vec::new();
    for _ in 0..12 {
        hk.agent.handle_tick(at(now));
        let conn_id = dial_conn_for(&drain_actions(&mut hk.agent), &relay);
        assert!(dial_failed(&mut hk, conn_id, "connection refused", at(now)));
        let delay = hk
            .agent
            .next_deadline(at(now))
            .expect("a backoff")
            .millis_until(at(now));
        delays.push(delay);
        now += delay;
    }
    assert!((base..base + base / 5).contains(&delays[0]), "{delays:?}");
    let capped = |delay: u64| delay >= MAX_RESERVATION_RETRY_BACKOFF_MS * 4 / 5;
    for pair in delays.windows(2) {
        assert!(
            pair[1] > pair[0] || capped(pair[1]),
            "delays grow strictly until the cap: {delays:?}"
        );
    }
    assert!(
        delays
            .iter()
            .all(|delay| *delay <= MAX_RESERVATION_RETRY_BACKOFF_MS)
    );
    let tail = &delays[delays.len() - 4..];
    assert!(tail.iter().all(|delay| capped(*delay)), "{delays:?}");
    assert!(tail.windows(2).any(|pair| pair[0] != pair[1]), "{delays:?}");

    let (events, _) = reserve_via_relay(&mut hk, hop_reserve_ok(None), at(now));
    assert_eq!(events.len(), 1, "{events:?}");
    hk.agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            conn_id: hk.agent.swarm.connection(&relay).expect("relay session"),
            peer_id: relay,
            reason: ConnectionCloseReason::Local,
        },
        false,
        at(now + 1),
    );
    let delay = hk
        .agent
        .next_deadline(at(now + 1))
        .expect("a backoff")
        .millis_until(at(now + 1));
    assert!((base..base + base / 5).contains(&delay), "{delay}");
}

/// When the owner of a shared dial stalls (no result ever arrives), its
/// entry expires at the owner's own flight deadline — and the tick running
/// at that moment must re-drive waiting relay legs. Without the re-drive
/// the attempt idles until its own later deadline and fails without ever
/// dialing the relay itself.
#[test]
fn waiting_attempt_redials_when_the_shared_dial_expires() {
    let mut hk = build_with_config(ReservationPolicy::Never, 1, 0, |config| {
        config.autonat_servers =
            vec![PeerAddr::new(maddr(RELAY_TRANSPORT_ADDR), peer(b"relay-peer")).unwrap()];
    });
    let relay = hk.relay;

    hk.agent.handle_tick(at(0));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &relay), 1, "{actions:?}");

    start(
        &mut hk.agent,
        1,
        peer(b"target-peer"),
        RELAY_NOW,
        at(15_000),
    );
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &relay), 0, "{actions:?}");

    hk.agent.handle_tick(at(20_000));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(
        dial_count_for(&actions, &relay),
        1,
        "the waiting attempt must re-dial when the stalled entry expires: {actions:?}"
    );
}

/// A shared-dial failure arriving after the leg's own deadline (with no
/// tick in between) must not trigger a re-dial: the next tick fails the
/// leg, so a fresh entry would only gate the reservation manager's and
/// prober's dials on a connection nobody is waiting for.
#[test]
fn late_shared_dial_failure_does_not_redial_a_dead_leg() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let relay = hk.relay;

    hk.agent.handle_tick(at(0));
    let reserve_dial = dial_conn_for(&drain_actions(&mut hk.agent), &relay);

    start(&mut hk.agent, 1, peer(b"target-peer"), RELAY_NOW, at(10));
    drain_actions(&mut hk.agent);

    dial_failed(&mut hk, reserve_dial, "timed out", at(12_500));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(
        dial_count_for(&actions, &relay),
        0,
        "no re-dial past the leg deadline: {actions:?}"
    );
}

/// A session dial whose handshake never completes must not suppress dialing
/// forever: once the reservation deadline fails the acquisition, the retry
/// issues a fresh dial (the stale in-flight entry has expired).
#[test]
fn stalled_session_dial_expires_and_the_retry_redials() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let relay = hk.relay;

    hk.agent.handle_tick(at(0));
    let actions = drain_actions(&mut hk.agent);
    assert_eq!(dial_count_for(&actions, &relay), 1);

    hk.agent.handle_tick(at(12_600));
    let mut actions = drain_actions(&mut hk.agent);
    hk.agent.handle_tick(at(13_500));
    actions.extend(drain_actions(&mut hk.agent));
    assert_eq!(
        dial_count_for(&actions, &relay),
        1,
        "the retry must redial the relay: {actions:?}"
    );
}

/// Announces `conn` to `peer` as established and ready for `protocol`.
fn ready_on(hk: &mut Hk, peer: &PeerId, conn: ConnectionId, protocol: &str, now: Now) {
    hk.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: conn,
            peer_id: *peer,
            outbound: true,
        },
        false,
        now,
    );
    hk.agent.handle_event(
        &SwarmEvent::PeerReady {
            peer_id: *peer,
            conn_id: conn,
            protocols: vec![protocol.to_string()],
        },
        false,
        now,
    );
}

#[test]
fn late_probe_dial_failure_after_rotation_keeps_the_new_flight() {
    let mut hk = build(ReservationPolicy::Never, 0, 2);
    let (server, server2) = (hk.server, hk.server2);
    let deadline = NatConfig::default().probe_deadline_ms;

    hk.agent.handle_tick(at(0));
    let old = dial_conn_for(&drain_actions(&mut hk.agent), &server);
    hk.agent.handle_tick(at(deadline));
    hk.agent.handle_tick(at(deadline + 5_000));
    let new = dial_conn_for(&drain_actions(&mut hk.agent), &server2);

    let addr = PeerAddr::new(maddr(SERVER_ADDR), server).expect("server addr");
    let late = SwarmEvent::DialFailed {
        conn_id: old,
        addr,
        reason: "timed out".into(),
    };
    assert!(hk.agent.handle_event(&late, false, at(deadline + 5_001)));

    ready_on(
        &mut hk,
        &server2,
        new,
        AUTONAT_PROTOCOL_ID,
        at(deadline + 5_002),
    );
    opened_stream_for(&drain_actions(&mut hk.agent), &server2);
}

#[test]
fn late_reserve_dial_failure_after_rotation_keeps_the_new_acquisition() {
    let mut hk = build(ReservationPolicy::Always, 2, 0);
    let (relay, relay2) = (hk.relay, hk.relay2);
    let config = NatConfig::default();
    let retry_at = config.relay_timeout_ms + config.reservation_retry_backoff_ms * 6 / 5;

    hk.agent.handle_tick(at(0));
    let old = dial_conn_for(&drain_actions(&mut hk.agent), &relay);
    hk.agent.handle_tick(at(config.relay_timeout_ms));
    hk.agent.handle_tick(at(retry_at));
    let new = dial_conn_for(&drain_actions(&mut hk.agent), &relay2);

    assert!(dial_failed(&mut hk, old, "timed out", at(retry_at + 1)));

    ready_on(&mut hk, &relay2, new, HOP_PROTOCOL_ID, at(retry_at + 2));
    assert_eq!(hop_open_count(&drain_actions(&mut hk.agent), &relay2), 1);
}

#[test]
fn a_held_request_is_resent_and_closed_after_its_exchange_finishes() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    hk.agent.handle_tick(at(0));
    let relay = hk.relay;
    hk.session_ready(&relay, &[HOP_PROTOCOL_ID], at(2));

    hk.agent.swarm.full_sends = true;
    let (events, stream) = hk.finish_reserve(hop_reserve_ok(None), at(3));
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReserved { .. }]
    ));
    hk.agent.swarm.full_sends = false;
    drain_actions(&mut hk.agent);
    assert!(
        !hk.agent.is_idle(),
        "held bytes are work: an idle agent might not be serviced again"
    );

    hk.agent.handle_event(
        &SwarmEvent::StreamWritable {
            peer_id: relay,
            conn_id: hk.agent.swarm.connection(&relay).expect("relay session"),
            stream_id: stream,
        },
        false,
        at(4),
    );
    let actions = drain_actions(&mut hk.agent);
    assert!(!sent_data_on(&actions, stream).is_empty());
    assert!(matches!(
        actions.last(),
        Some(Out::CloseStreamWrite { stream_id, .. }) if *stream_id == stream
    ));
    assert!(hk.agent.is_idle());
}

#[test]
fn a_held_request_whose_resend_fails_resets_instead_of_closing() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    hk.agent.handle_tick(at(0));
    let relay = hk.relay;
    hk.session_ready(&relay, &[HOP_PROTOCOL_ID], at(2));
    hk.agent.swarm.full_sends = true;
    let (_, stream) = hk.finish_reserve(hop_reserve_ok(None), at(3));
    hk.agent.swarm.full_sends = false;
    drain_actions(&mut hk.agent);

    let conn_id = hk.agent.swarm.connection(&relay).expect("relay session");
    hk.agent.swarm.failed_sends = Some(TransportError::StreamSendFailed {
        id: conn_id,
        stream_id: stream,
        reason: "broken".into(),
    });
    hk.agent.handle_event(
        &SwarmEvent::StreamWritable {
            peer_id: relay,
            conn_id,
            stream_id: stream,
        },
        false,
        at(4),
    );
    let actions = drain_actions(&mut hk.agent);
    assert!(
        matches!(
            actions.last(),
            Some(Out::ResetStream { stream_id, .. }) if *stream_id == stream
        ),
        "a truncated request must not end in a clean FIN: {actions:?}"
    );
    assert!(hk.agent.is_idle());
}

#[test]
fn a_partly_accepted_request_is_finished_in_order_before_its_close() {
    let mut reference = build(ReservationPolicy::Always, 1, 0);
    reference.agent.handle_tick(at(0));
    let relay = reference.relay;
    reference.session_ready(&relay, &[HOP_PROTOCOL_ID], at(2));
    let stream = opened_stream_for(&drain_actions(&mut reference.agent), &relay);
    reference.stream_ready(&relay, stream, HOP_PROTOCOL_ID, at(3));
    let request = sent_data_on(&drain_actions(&mut reference.agent), stream);
    assert!(request.len() > 2, "the request must span several writes");

    let mut hk = build(ReservationPolicy::Always, 1, 0);
    hk.agent.handle_tick(at(0));
    hk.session_ready(&relay, &[HOP_PROTOCOL_ID], at(2));
    let stream = opened_stream_for(&drain_actions(&mut hk.agent), &relay);
    let writable = |hk: &mut Hk, t| {
        hk.agent.handle_event(
            &SwarmEvent::StreamWritable {
                peer_id: relay,
                conn_id: ConnectionId::new(1),
                stream_id: stream,
            },
            false,
            at(t),
        );
    };

    hk.agent.swarm.accept_at_most = Some(1);
    hk.stream_ready(&relay, stream, HOP_PROTOCOL_ID, at(3));
    writable(&mut hk, 4);
    hk.stream_data(&relay, stream, hop_reserve_ok(None), at(5));
    hk.agent.swarm.accept_at_most = None;
    writable(&mut hk, 6);

    let actions = drain_actions(&mut hk.agent);
    let sent: Vec<u8> = actions
        .iter()
        .filter_map(|action| match action {
            Out::SendStream {
                stream_id, data, ..
            } if *stream_id == stream => Some(data.clone()),
            _ => None,
        })
        .flatten()
        .collect();
    assert_eq!(sent, request);
    assert!(matches!(
        actions.last(),
        Some(Out::CloseStreamWrite { stream_id, .. }) if *stream_id == stream
    ));
}

/// Fails `count` reservation dials in a row, each when its backoff ends,
/// and returns the time the last backoff ends.
fn fail_reservation_dials(hk: &mut Hk, count: usize) -> u64 {
    let relay = hk.relay;
    let mut now = 0;
    for _ in 0..count {
        hk.agent.handle_tick(at(now));
        let conn_id = dial_conn_for(&drain_actions(&mut hk.agent), &relay);
        assert!(dial_failed(hk, conn_id, "connection refused", at(now)));
        now = hk
            .agent
            .next_deadline(at(now))
            .expect("a backoff")
            .millis_until(at(0));
    }
    now
}

#[test]
fn resume_retries_a_backed_off_reservation_at_once_and_from_the_base() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    let relay = hk.relay;
    let retry_at = fail_reservation_dials(&mut hk, 10);
    let resumed = retry_at - MAX_RESERVATION_RETRY_BACKOFF_MS / 2;

    hk.agent.resume(at(resumed));
    let conn_id = dial_conn_for(&drain_actions(&mut hk.agent), &relay);
    assert!(dial_failed(
        &mut hk,
        conn_id,
        "connection refused",
        at(resumed)
    ));

    let base = NatConfig::default().reservation_retry_backoff_ms;
    let delay = hk
        .agent
        .next_deadline(at(resumed))
        .expect("a backoff")
        .millis_until(at(resumed));
    assert!((base..base + base / 5).contains(&delay), "{delay}");
}

#[test]
fn resume_renews_a_held_reservation_at_once() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    reserve_via_relay(&mut hk, hop_reserve_ok(None), at(10));
    drain_actions(&mut hk.agent);

    hk.agent.resume(at(5_000));
    let (events, _) = hk.finish_reserve(hop_reserve_ok(None), at(5_010));
    assert_eq!(reserved_renew_at(&events), 5_010 + 1_800 * 1_000);
}

#[test]
fn resume_without_a_wanted_reservation_does_nothing() {
    let mut hk = build(ReservationPolicy::Never, 1, 0);
    hk.agent.resume(at(10));
    assert!(drain_actions(&mut hk.agent).is_empty());
    assert!(drain_events(&mut hk.agent).is_empty());
}

/// Whether `actions` close `conn_id`.
fn closes(actions: &[Out], conn_id: ConnectionId) -> bool {
    actions
        .iter()
        .any(|action| matches!(action, Out::CloseConnection { conn_id: c } if *c == conn_id))
}

#[test]
fn a_resumed_renewal_that_times_out_closes_its_connection_and_reacquires_on_a_fresh_one() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    reserve_via_relay(&mut hk, hop_reserve_ok(None), at(10));
    drain_actions(&mut hk.agent);

    hk.agent.resume(at(5_000));
    let relay = hk.relay;
    let stale = ConnectionId::new(1);
    let stream = opened_stream_for(&drain_actions(&mut hk.agent), &relay);
    hk.stream_ready(&relay, stream, HOP_PROTOCOL_ID, at(5_000));
    drain_actions(&mut hk.agent);

    let deadline = 5_000 + NatConfig::default().relay_timeout_ms;
    hk.agent.handle_tick(at(deadline - 1));
    assert!(drain_events(&mut hk.agent).is_empty());
    hk.agent.handle_tick(at(deadline));
    let actions = drain_actions(&mut hk.agent);
    assert!(has_reset_for(&actions, stream));
    assert!(closes(&actions, stale));
    assert!(matches!(
        drain_events(&mut hk.agent).as_slice(),
        [NatEvent::RelayReservationLost { relay: r }] if *r == relay
    ));

    hk.agent.handle_event(
        &SwarmEvent::ConnectionClosed {
            conn_id: stale,
            peer_id: relay,
            reason: ConnectionCloseReason::Local,
        },
        false,
        at(deadline),
    );
    let retry_at = hk
        .agent
        .next_deadline(at(deadline))
        .expect("a backoff")
        .millis_until(at(0));
    hk.agent.handle_tick(at(retry_at));
    let fresh = dial_conn_for(&drain_actions(&mut hk.agent), &relay);
    assert_ne!(fresh, stale);
    assert!(retry_at < 5_000 + 30_000, "before QUIC's idle timeout");

    ready_on(&mut hk, &relay, fresh, HOP_PROTOCOL_ID, at(retry_at));
    let stream = opened_stream_for(&drain_actions(&mut hk.agent), &relay);
    hk.agent.handle_event(
        &SwarmEvent::StreamReady {
            conn_id: fresh,
            peer_id: relay,
            stream_id: stream,
            protocol_id: HOP_PROTOCOL_ID.to_string(),
            initiated_locally: true,
        },
        false,
        at(retry_at),
    );
    drain_actions(&mut hk.agent);
    hk.agent.handle_event(
        &SwarmEvent::StreamData {
            peer_id: relay,
            conn_id: fresh,
            stream_id: stream,
            data: Bytes::from(hop_reserve_ok(None)),
        },
        false,
        at(retry_at),
    );
    assert!(matches!(
        drain_events(&mut hk.agent).as_slice(),
        [NatEvent::RelayReserved { relay: r, .. }] if *r == relay
    ));
}

#[test]
fn a_renewal_whose_stream_never_negotiates_closes_its_connection() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    reserve_via_relay(&mut hk, hop_reserve_ok(None), at(10));
    drain_actions(&mut hk.agent);

    hk.agent.resume(at(5_000));
    drain_actions(&mut hk.agent);

    hk.agent
        .handle_tick(at(5_000 + NatConfig::default().relay_timeout_ms));
    assert!(closes(&drain_actions(&mut hk.agent), ConnectionId::new(1)));
}

#[test]
fn a_timed_out_renewal_closes_its_own_connection_not_a_newer_one() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    reserve_via_relay(&mut hk, hop_reserve_ok(None), at(10));
    drain_actions(&mut hk.agent);

    hk.agent.resume(at(5_000));
    let relay = hk.relay;
    let stream = opened_stream_for(&drain_actions(&mut hk.agent), &relay);
    hk.stream_ready(&relay, stream, HOP_PROTOCOL_ID, at(5_000));
    hk.agent.handle_event(
        &SwarmEvent::ConnectionEstablished {
            conn_id: ConnectionId::new(2),
            peer_id: relay,
            outbound: true,
        },
        false,
        at(5_100),
    );
    drain_actions(&mut hk.agent);

    hk.agent
        .handle_tick(at(5_000 + NatConfig::default().relay_timeout_ms));
    let actions = drain_actions(&mut hk.agent);
    assert!(closes(&actions, ConnectionId::new(1)));
    assert!(!closes(&actions, ConnectionId::new(2)));
}

#[test]
fn a_refused_renewal_keeps_the_relay_connection_open() {
    let mut hk = build(ReservationPolicy::Always, 1, 0);
    reserve_via_relay(&mut hk, hop_reserve_ok(None), at(10));
    drain_actions(&mut hk.agent);

    hk.agent.resume(at(5_000));
    let (events, _) = hk.finish_reserve(hop_status(Status::ReservationRefused), at(5_010));
    assert!(matches!(
        events.as_slice(),
        [NatEvent::RelayReservationLost { relay: r }] if *r == hk.relay
    ));
    let actions = drain_actions(&mut hk.agent);
    assert!(
        !actions
            .iter()
            .any(|action| matches!(action, Out::CloseConnection { .. })),
        "{actions:?}"
    );
}
