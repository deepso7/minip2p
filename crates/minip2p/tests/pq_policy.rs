//! The endpoint-wide post-quantum policy over real loopback transports:
//! strict endpoints (`PqKexPolicy::Require` + `PqAuthPolicy::Require`)
//! refuse classical peers before either side reports a connection, on QUIC,
//! TCP and relayed circuits in both directions, connect to each other, and
//! drop Gossipsub messages a classical author signed even when a hybrid peer
//! forwards them.

#![cfg(all(feature = "pq", feature = "quic"))]
#![expect(
    clippy::unwrap_used,
    reason = "the policy harness uses fixed local operations that must succeed"
)]

use std::time::{Duration, Instant};

use minip2p::{
    ConnectOutcome, Endpoint, EndpointBuilder, EndpointEvent, Keypair, PeerAddr, PqAuthPolicy,
    PqKexPolicy,
};

#[path = "../../../tests/support/endpoint.rs"]
mod endpoint_support;
use endpoint_support::NextEvent;

const QUIC: &str = "/ip4/127.0.0.1/udp/0/quic-v1";
#[cfg(feature = "tcp")]
const TCP: &str = "/ip4/127.0.0.1/tcp/0";

/// A builder under the strict policy, which generates a hybrid identity.
fn strict() -> EndpointBuilder {
    Endpoint::builder()
        .pq_kex_policy(PqKexPolicy::Require)
        .pq_auth_policy(PqAuthPolicy::Require)
}

/// A default (Ed25519, `Prefer`) builder.
fn classical() -> EndpointBuilder {
    Endpoint::builder()
}

/// A builder that refuses classical key exchange but not classical peers.
fn classical_kex_only() -> EndpointBuilder {
    Endpoint::builder().pq_kex_policy(PqKexPolicy::Classical)
}

/// A hybrid identity under the default `Prefer` policy.
fn hybrid_prefer() -> EndpointBuilder {
    Endpoint::builder().identity(Keypair::generate_hybrid())
}

fn bind(builder: EndpointBuilder, listen: &str) -> (Endpoint, PeerAddr) {
    let mut endpoint = builder.listen_on(listen).unwrap().bind().unwrap();
    let addr = endpoint.listen().unwrap();
    (endpoint, addr)
}

/// What one connect attempt left each side with.
#[derive(Debug, PartialEq)]
enum Outcome {
    /// Both sides report the connection.
    Connected,
    /// The dialer's connect failed, and the listener never reported a
    /// connection.
    Refused,
    /// The dialer finished its handshake first (TLS 1.3 clients finish
    /// before the server verifies their certificate), the listener refused
    /// it without ever reporting a connection, and the dialer's connection
    /// closed.
    RefusedByListener,
}

/// Connects `dialer` to `listener` at `target` and drives both until the
/// outcome is settled.
fn connect(dialer: &mut Endpoint, listener: &mut Endpoint, target: PeerAddr) -> Outcome {
    let id = dialer.connect(target).unwrap();
    let deadline = Instant::now() + Duration::from_secs(20);
    let mut listener_connected = false;
    let mut trace = Vec::new();
    let mut step = |dialer: &mut Endpoint, listener: &mut Endpoint, trace: &mut Vec<String>| {
        assert!(
            Instant::now() < deadline,
            "the connect never settled: {trace:#?}"
        );
        if let Some(event) = listener.next_event(Duration::from_millis(5)).unwrap() {
            listener_connected |= matches!(event, EndpointEvent::ConnectionEstablished { .. });
            trace.push(format!("listener: {event:?}"));
        }
        let event = dialer.next_event(Duration::from_millis(5)).unwrap();
        if let Some(event) = &event {
            trace.push(format!("dialer: {event:?}"));
        }
        (event, listener_connected)
    };
    let conn_id = loop {
        if let (
            Some(EndpointEvent::ConnectSettled {
                connect_id,
                outcome,
                ..
            }),
            _,
        ) = step(dialer, listener, &mut trace)
            && connect_id == id
        {
            match outcome {
                ConnectOutcome::Connected { conn_id, .. } => break Some(conn_id),
                _ => break None,
            }
        }
    };
    let Some(conn_id) = conn_id else {
        for _ in 0..20 {
            step(dialer, listener, &mut trace);
        }
        assert!(!listener_connected, "the listener connected: {trace:#?}");
        return Outcome::Refused;
    };
    loop {
        match step(dialer, listener, &mut trace) {
            (_, true) => return Outcome::Connected,
            (
                Some(EndpointEvent::ConnectionClosed {
                    conn_id: closed, ..
                }),
                false,
            ) if closed == conn_id => {
                for _ in 0..20 {
                    step(dialer, listener, &mut trace);
                }
                assert!(!listener_connected, "the listener connected: {trace:#?}");
                return Outcome::RefusedByListener;
            }
            _ => {}
        }
    }
}

/// Makes a builder for one kind of peer.
type Builder = fn() -> EndpointBuilder;

/// Strict endpoints over `listen` refuse every classical peer in both
/// directions, never reporting the connection themselves, and connect to
/// each other and to a hybrid `Prefer` peer.
fn strict_direct(listen: &str) {
    let peers: [(&str, Builder, bool); 4] = [
        ("an Ed25519 Prefer peer", classical, false),
        ("a classical key exchange", classical_kex_only, false),
        ("a hybrid Prefer peer", hybrid_prefer, true),
        ("a strict peer", strict, true),
    ];
    for (name, peer, accepted) in peers {
        let (mut listener, target) = bind(strict(), listen);
        let (mut dialer, _) = bind(peer(), listen);
        let outcome = connect(&mut dialer, &mut listener, target);
        if accepted {
            assert_eq!(outcome, Outcome::Connected, "{name} dialing over {listen}");
        } else {
            assert_ne!(outcome, Outcome::Connected, "{name} dialing over {listen}");
        }
        let (mut listener, target) = bind(peer(), listen);
        let (mut dialer, _) = bind(strict(), listen);
        let outcome = connect(&mut dialer, &mut listener, target);
        let expected = if accepted {
            Outcome::Connected
        } else {
            Outcome::Refused
        };
        assert_eq!(outcome, expected, "dialing {name} over {listen}");
    }
}

#[test]
fn strict_quic_endpoints_refuse_classical_peers_before_connecting() {
    strict_direct(QUIC);
}

#[cfg(feature = "tcp")]
#[test]
fn strict_tcp_endpoints_refuse_classical_peers_before_connecting() {
    strict_direct(TCP);
}

/// The default endpoint still connects to an Ed25519 peer.
#[test]
fn default_endpoints_connect() {
    let (mut listener, target) = bind(classical(), QUIC);
    let (mut dialer, _) = bind(classical(), QUIC);
    assert_eq!(
        connect(&mut dialer, &mut listener, target),
        Outcome::Connected
    );
}

#[cfg(all(feature = "relay", feature = "relay-server"))]
mod circuits {
    use super::*;
    use minip2p::{NatConfig, NatEvent, Path, ReservationPolicy};
    use std::sync::Arc;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::thread;

    /// A relay (hybrid identity, `Prefer` policy, so both strict and
    /// classical clients reach it) driven on its own thread until dropped.
    struct Relay {
        addr: PeerAddr,
        stop: Arc<AtomicBool>,
        thread: Option<thread::JoinHandle<()>>,
    }

    impl Relay {
        fn spawn() -> Self {
            let (mut endpoint, addr) = bind(hybrid_prefer().relay_server(), QUIC);
            let stop = Arc::new(AtomicBool::new(false));
            let flag = Arc::clone(&stop);
            let thread = thread::spawn(move || {
                while !flag.load(Ordering::Relaxed) {
                    drop(endpoint.next_event(Duration::from_millis(20)).unwrap());
                }
            });
            Self {
                addr,
                stop,
                thread: Some(thread),
            }
        }
    }

    impl Drop for Relay {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::Relaxed);
            if let Some(thread) = self.thread.take() {
                drop(thread.join());
            }
        }
    }

    /// A relay-only client of `relay`, reserving there when `reserve`.
    fn client(builder: EndpointBuilder, relay: &Relay, reserve: bool) -> Endpoint {
        let config = NatConfig {
            force_relay: true,
            dcutr: false,
            reservation_policy: if reserve {
                ReservationPolicy::Always
            } else {
                ReservationPolicy::Never
            },
            ..NatConfig::default()
        };
        let (mut endpoint, _) = bind(builder.relay(relay.addr.clone()).nat_config(config), QUIC);
        if reserve {
            let deadline = Instant::now() + Duration::from_secs(15);
            loop {
                assert!(Instant::now() < deadline, "no reservation");
                if let Some(EndpointEvent::Nat(NatEvent::RelayReserved {
                    relay: reserved, ..
                })) = endpoint.next_event(Duration::from_millis(20)).unwrap()
                    && &reserved == relay.addr.peer_id()
                {
                    break;
                }
            }
        }
        endpoint
    }

    /// Connects `dialer` to `responder` through the relay; returns whether
    /// it connected over a relayed path. The responder must report a
    /// connection to the dialer exactly when it does.
    fn relayed(dialer: &mut Endpoint, responder: &mut Endpoint) -> bool {
        let dialer_peer = *dialer.peer_id();
        let id = dialer.connect(*responder.peer_id()).unwrap();
        let deadline = Instant::now() + Duration::from_secs(20);
        let mut responder_connected = false;
        let mut trace = Vec::new();
        let is_dialer = |event: &EndpointEvent| matches!(event, EndpointEvent::ConnectionEstablished { peer_id, .. } if *peer_id == dialer_peer);
        let connected = loop {
            assert!(
                Instant::now() < deadline,
                "the connect never settled: {trace:#?}"
            );
            if let Some(event) = responder.next_event(Duration::from_millis(5)).unwrap() {
                responder_connected |= is_dialer(&event);
                trace.push(format!("responder: {event:?}"));
            }
            if let Some(event) = dialer.next_event(Duration::from_millis(5)).unwrap() {
                if let EndpointEvent::ConnectSettled {
                    connect_id,
                    outcome,
                    ..
                } = &event
                    && *connect_id == id
                {
                    break matches!(
                        outcome,
                        ConnectOutcome::Connected {
                            path: Path::Relayed { .. },
                            ..
                        }
                    );
                }
                trace.push(format!("dialer: {event:?}"));
            }
        };
        if !connected {
            for _ in 0..20 {
                if let Some(event) = responder.next_event(Duration::from_millis(5)).unwrap() {
                    responder_connected |= is_dialer(&event);
                }
            }
            assert!(
                !responder_connected,
                "the responder connected to a dialer that failed: {trace:#?}"
            );
        }
        connected
    }

    #[test]
    fn strict_circuits_refuse_classical_peers_in_both_directions() {
        let relay = Relay::spawn();
        let mut strict_responder = client(strict(), &relay, true);

        let mut classical_dialer = client(classical(), &relay, false);
        assert!(
            !relayed(&mut classical_dialer, &mut strict_responder),
            "an inbound circuit from an Ed25519 peer"
        );

        let mut strict_dialer = client(strict(), &relay, false);
        assert!(
            relayed(&mut strict_dialer, &mut strict_responder),
            "an inbound circuit from a strict peer"
        );

        let mut classical_responder = client(classical(), &relay, true);
        let mut outbound = client(strict(), &relay, false);
        assert!(
            !relayed(&mut outbound, &mut classical_responder),
            "an outbound circuit to an Ed25519 peer"
        );
    }
}

#[cfg(feature = "pubsub")]
mod gossipsub {
    use super::*;
    use minip2p::GossipsubEvent;

    const TOPIC: &str = "strict-authors";

    /// Drives every endpoint once, collecting its Gossipsub events.
    fn drive(endpoints: &mut [&mut Endpoint], seen: &mut [Vec<GossipsubEvent>]) {
        for (endpoint, events) in endpoints.iter_mut().zip(seen.iter_mut()) {
            if let Some(EndpointEvent::Gossipsub(event)) =
                endpoint.next_event(Duration::from_millis(5)).unwrap()
            {
                events.push(event);
            }
        }
    }

    fn drive_until(
        endpoints: &mut [&mut Endpoint],
        seen: &mut [Vec<GossipsubEvent>],
        what: &str,
        mut done: impl FnMut(&[Vec<GossipsubEvent>]) -> bool,
    ) {
        let deadline = Instant::now() + Duration::from_secs(20);
        while !done(seen) {
            assert!(
                Instant::now() < deadline,
                "{what} never happened: {seen:#?}"
            );
            drive(endpoints, seen);
        }
    }

    fn got(events: &[GossipsubEvent], payload: &[u8]) -> bool {
        events
            .iter()
            .any(|event| matches!(event, GossipsubEvent::Message { data, .. } if data == payload))
    }

    fn subscribers(events: &[GossipsubEvent]) -> usize {
        events
            .iter()
            .filter(|event| matches!(event, GossipsubEvent::PeerSubscribed { .. }))
            .count()
    }

    /// A classical author's message reaches the hybrid hub, which forwards
    /// it to its mesh; the strict endpoint drops it, while hybrid authors'
    /// messages forwarded the same way, before and after it, arrive.
    #[test]
    fn strict_gossipsub_drops_a_classical_author_forwarded_by_a_hybrid_peer() {
        let (mut hub, hub_addr) = bind(hybrid_prefer().gossipsub(), QUIC);
        let (mut author, _) = bind(classical().gossipsub(), QUIC);
        let (mut hybrid_author, _) = bind(hybrid_prefer().gossipsub(), QUIC);
        let (mut strict_peer, _) = bind(strict().gossipsub(), QUIC);
        for endpoint in [&mut hub, &mut author, &mut hybrid_author, &mut strict_peer] {
            endpoint.subscribe(TOPIC).unwrap();
        }
        for endpoint in [&mut author, &mut hybrid_author, &mut strict_peer] {
            endpoint.connect(hub_addr.clone()).unwrap();
        }
        let mut endpoints = [&mut hub, &mut author, &mut hybrid_author, &mut strict_peer];
        let mut seen = vec![Vec::new(); 4];
        drive_until(&mut endpoints, &mut seen, "every subscription", |seen| {
            subscribers(&seen[0]) >= 3 && seen[1..].iter().all(|events| subscribers(events) >= 1)
        });

        endpoints[2].publish(TOPIC, b"hybrid before").unwrap();
        drive_until(
            &mut endpoints,
            &mut seen,
            "the first hybrid message",
            |seen| got(&seen[3], b"hybrid before"),
        );

        endpoints[1].publish(TOPIC, b"classical").unwrap();
        drive_until(&mut endpoints, &mut seen, "the hub's copy", |seen| {
            got(&seen[0], b"classical")
        });

        endpoints[2].publish(TOPIC, b"hybrid after").unwrap();
        drive_until(
            &mut endpoints,
            &mut seen,
            "the second hybrid message",
            |seen| got(&seen[3], b"hybrid after"),
        );
        assert!(
            !got(&seen[3], b"classical"),
            "the strict peer delivered a classical author's message: {:#?}",
            seen[3]
        );
    }
}
